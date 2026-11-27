use alloc::vec::Vec;
use alloc::{fmt, format};

use pki_types::{CertificateDer, Der, TrustAnchor};
use webpki::anchor_from_trusted_cert;

use super::pki_error;
use crate::Error;
use crate::error::ApiMisuse;
use crate::tracing::{debug, trace};
use crate::verify::DistinguishedName;

/// A container for root certificates able to provide a root-of-trust
/// for connection authentication.
#[expect(clippy::exhaustive_structs)]
#[derive(Clone, Hash)]
pub struct RootCertStore {
    /// The list of roots.
    pub roots: Vec<TrustAnchor<'static>>,
}

impl RootCertStore {
    /// Make a new, empty `RootCertStore`.
    pub fn empty() -> Self {
        Self { roots: Vec::new() }
    }

    /// Parse the given DER-encoded certificates and add all that can be parsed
    /// in a best-effort fashion.
    ///
    /// This is because large collections of root certificates often
    /// include ancient or syntactically invalid certificates.
    ///
    /// Returns the number of certificates added, and the number that were ignored.
    pub fn add_parsable_certificates<'a>(
        &mut self,
        der_certs: impl IntoIterator<Item = CertificateDer<'a>>,
    ) -> (usize, usize) {
        let mut valid_count = 0;
        let mut invalid_count = 0;

        for der_cert in der_certs {
            match anchor_from_trusted_cert(&der_cert) {
                Ok(anchor) => {
                    self.roots.push(anchor.to_owned());
                    valid_count += 1;
                }
                Err(err) => {
                    trace!("invalid cert der {:?}", der_cert.as_ref());
                    debug!("certificate parsing failed: {err:?}");
                    invalid_count += 1;
                }
            };
        }

        debug!(
            "add_parsable_certificates processed {valid_count} valid and {invalid_count} invalid certs"
        );

        (valid_count, invalid_count)
    }

    /// Add a single DER-encoded certificate to the store.
    ///
    /// This is suitable for a small set of root certificates that are expected to parse
    /// successfully. For large collections of roots (for example from a system store) it
    /// is expected that some of them might not be valid according to the rules rustls
    /// implements. As long as a relatively limited number of certificates are affected,
    /// this should not be a cause for concern. Use [`RootCertStore::add_parsable_certificates`]
    /// in order to add as many valid roots as possible and to understand how many certificates
    /// have been diagnosed as malformed.
    pub fn add(&mut self, der: CertificateDer<'_>) -> Result<(), Error> {
        self.roots.push(
            anchor_from_trusted_cert(&der)
                .map_err(pki_error)?
                .to_owned(),
        );
        Ok(())
    }

    /// Add a single DER-encoded certificate to the store, limiting the DNS names
    /// for which it is trusted to vouch.
    ///
    /// This is like [`RootCertStore::add`], except that the new trust anchor is
    /// additionally restricted to the DNS name subtrees given in
    /// `permitted_dns_names`: certificates that chain to this anchor are only
    /// accepted if every DNS name they carry falls within one of the given
    /// subtrees. A subtree like `"example.com"` covers `example.com` itself and
    /// any name beneath it (for example `www.example.com`); a leading dot (as in
    /// `".example.com"`) is also accepted and has the same meaning.
    ///
    /// This makes it possible to trust several CAs while confining each one to
    /// the part of the DNS namespace it is expected to issue for: a certificate
    /// for a name outside a CA's assigned range is rejected even if its chain is
    /// otherwise valid. When a certificate chain can be built to more than one
    /// trust anchor (for example with cross-signed certificates), each candidate
    /// path is checked against the constraints of the anchor it ends at, and the
    /// chain is accepted if any candidate path satisfies its anchor's
    /// constraints.
    ///
    /// These constraints are enforced in addition to — not instead of — the name
    /// constraints carried by the certificate chain itself, the check that the
    /// certificate is valid for the intended server name, and all other usual
    /// certificate validation.
    ///
    /// # Errors
    ///
    /// This returns an error if `der` cannot be parsed as a trust anchor, if
    /// `permitted_dns_names` is empty or contains a malformed DNS name, or if
    /// the certificate already carries its own `permittedSubtrees` name
    /// constraints (the two sets of permitted subtrees cannot be combined).
    /// Errors are [`Error::ApiMisuse`]-wrapped [`ApiMisuse::InvalidNameConstraints`]
    /// for the latter cases.
    pub fn add_with_dns_name_constraints<'a>(
        &mut self,
        der: CertificateDer<'_>,
        permitted_dns_names: impl IntoIterator<Item = &'a str>,
    ) -> Result<(), Error> {
        let anchor = anchor_from_trusted_cert(&der)
            .map_err(pki_error)?
            .to_owned();
        self.roots
            .push(constrain_anchor_to_dns_names(anchor, permitted_dns_names)?);
        Ok(())
    }

    /// Return the DER encoded [`DistinguishedName`] of each trust anchor subject in the root
    /// cert store.
    ///
    /// Each [`DistinguishedName`] will be a DER-encoded X.500 distinguished name, per
    /// [RFC 5280 A.1], including the outer `SEQUENCE`.
    ///
    /// [RFC 5280 A.1]: https://www.rfc-editor.org/info/rfc5280#appendix-A.1
    pub fn subjects(&self) -> Vec<DistinguishedName> {
        self.roots
            .iter()
            .map(|ta| DistinguishedName::in_sequence(ta.subject.as_ref()))
            .collect()
    }

    /// Return true if there are no certificates.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Say how many certificates are in the container.
    pub fn len(&self) -> usize {
        self.roots.len()
    }
}

impl FromIterator<TrustAnchor<'static>> for RootCertStore {
    fn from_iter<T: IntoIterator<Item = TrustAnchor<'static>>>(iter: T) -> Self {
        Self {
            roots: iter.into_iter().collect(),
        }
    }
}

/// Restrict `anchor` so that it is only trusted for certificates whose DNS
/// names all fall within one of the `permitted_dns_names` subtrees.
///
/// The restriction is expressed as a DER-encoded `NameConstraints` value stored
/// in the anchor itself, so it is applied by the path builder to every
/// candidate chain that terminates at this anchor, together with any name
/// constraints carried by the certificates in the chain.
fn constrain_anchor_to_dns_names<'a>(
    anchor: TrustAnchor<'static>,
    permitted_dns_names: impl IntoIterator<Item = &'a str>,
) -> Result<TrustAnchor<'static>, Error> {
    let names = permitted_dns_names
        .into_iter()
        .collect::<Vec<_>>();
    if names.is_empty()
        || names
            .iter()
            .any(|name| !is_valid_dns_name_constraint(name))
    {
        return Err(ApiMisuse::InvalidNameConstraints.into());
    }

    let permitted_subtrees = permitted_dns_subtrees_der(&names);
    let name_constraints = match &anchor.name_constraints {
        None => Der::from(permitted_subtrees),
        Some(existing) => {
            // The stored value is the contents of a `NameConstraints` SEQUENCE:
            // an optional `permittedSubtrees` (`[0]`) followed by an optional
            // `excludedSubtrees` (`[1]`).
            match existing.as_ref().first() {
                // The anchor already has `permittedSubtrees`: the intersection
                // of two sets of permitted subtrees cannot be expressed as a
                // single `NameConstraints` value.
                Some(0xa0) => return Err(ApiMisuse::InvalidNameConstraints.into()),
                // The anchor only has `excludedSubtrees`: our `permittedSubtrees`
                // simply comes first.
                Some(0xa1) => {
                    let mut combined = permitted_subtrees;
                    combined.extend_from_slice(existing.as_ref());
                    Der::from(combined)
                }
                _ => return Err(ApiMisuse::InvalidNameConstraints.into()),
            }
        }
    };

    Ok(TrustAnchor {
        name_constraints: Some(name_constraints),
        ..anchor
    })
}

/// Encode `names` as the contents of a `NameConstraints` value consisting of a
/// `permittedSubtrees` field with one `dNSName` `GeneralSubtree` per name.
///
/// This is the same representation webpki produces for the name constraints of
/// a trust anchor certificate, and the format it expects in
/// [`TrustAnchor::name_constraints`].
fn permitted_dns_subtrees_der(names: &[&str]) -> Vec<u8> {
    const TAG_SEQUENCE: u8 = 0x30;
    const TAG_PERMITTED_SUBTREES: u8 = 0xa0; // [0], constructed
    const TAG_DNS_NAME: u8 = 0x82; // [2], primitive (IMPLICIT IA5String)

    fn push_tlv(out: &mut Vec<u8>, tag: u8, contents: &[u8]) {
        out.push(tag);
        match contents.len() {
            0..=0x7f => out.push(contents.len() as u8),
            0x80..=0xff => out.extend_from_slice(&[0x81, contents.len() as u8]),
            0x100..=0xffff => {
                out.push(0x82);
                out.extend_from_slice(&(contents.len() as u16).to_be_bytes());
            }
            _ => {
                out.push(0x83);
                out.extend_from_slice(&(contents.len() as u32).to_be_bytes()[1..]);
            }
        }
        out.extend_from_slice(contents);
    }

    let mut subtrees = Vec::new();
    for name in names {
        // `GeneralName::dNSName` is `[2] IA5String`; the implicit tagging
        // replaces the `IA5String` tag with the context-specific one.
        let mut general_name = Vec::with_capacity(name.len() + 2);
        push_tlv(&mut general_name, TAG_DNS_NAME, name.as_bytes());
        // A `GeneralSubtree` is a `SEQUENCE` holding just the base `GeneralName`:
        // the `minimum`/`maximum` fields must be absent (RFC 5280 section 4.2.1.10).
        push_tlv(&mut subtrees, TAG_SEQUENCE, &general_name);
    }

    // `permittedSubtrees` is `[0] GeneralSubtrees`, implicitly tagged.
    let mut out = Vec::with_capacity(subtrees.len() + 4);
    push_tlv(&mut out, TAG_PERMITTED_SUBTREES, &subtrees);
    out
}

/// Test whether `name` is usable as a DNS name constraint subtree.
///
/// This mirrors the rules webpki applies to DNS name constraints (wildcards
/// are not allowed), except that the empty string is rejected: an empty
/// permitted subtree would match every name, which is never a useful
/// configured constraint.
fn is_valid_dns_name_constraint(name: &str) -> bool {
    if name.is_empty() || name.len() > 253 || !name.is_ascii() {
        return false;
    }

    // A single leading dot is allowed (".example.com" and "example.com"
    // constrain the same subtree).
    let name = name.strip_prefix('.').unwrap_or(name);
    let mut last_label_all_numeric = false;
    for label in name.split('.') {
        if label.is_empty() || label.len() > 63 {
            return false;
        }
        if label.starts_with('-') || label.ends_with('-') {
            return false;
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return false;
        }
        last_label_all_numeric = label
            .bytes()
            .all(|b| b.is_ascii_digit());
    }

    // The last label must not be all numeric, to avoid confusion with IP
    // addresses.
    !last_label_all_numeric
}

impl Extend<TrustAnchor<'static>> for RootCertStore {
    fn extend<T: IntoIterator<Item = TrustAnchor<'static>>>(&mut self, iter: T) {
        self.roots.extend(iter);
    }
}

impl fmt::Debug for RootCertStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RootCertStore")
            .field("roots", &format!("({} roots)", self.roots.len()))
            .finish()
    }
}

#[test]
fn root_cert_store_debug() {
    use core::iter;

    use pki_types::Der;

    let ta = TrustAnchor {
        subject: Der::from_slice(&[]),
        subject_public_key_info: Der::from_slice(&[]),
        name_constraints: None,
    };
    let store = RootCertStore::from_iter(iter::repeat_n(ta, 138));

    assert_eq!(
        format!("{store:?}"),
        "RootCertStore { roots: \"(138 roots)\" }"
    );
}

#[cfg(test)]
mod tests {
    use alloc::string::ToString;
    use alloc::vec;
    use alloc::vec::Vec;

    use pki_types::CertificateDer;
    use rcgen::{
        BasicConstraints, CertificateParams, GeneralSubtree, IsCa, KeyPair, NameConstraints,
        PKCS_ECDSA_P256_SHA256,
    };

    use super::*;
    use crate::error::ApiMisuse;

    fn ca_certificate(name_constraints: Option<NameConstraints>) -> CertificateDer<'static> {
        let mut params = CertificateParams::default();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.name_constraints = name_constraints;
        let key_pair = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        params
            .self_signed(&key_pair)
            .unwrap()
            .der()
            .clone()
    }

    fn permitted(dns_names: &[&str]) -> Option<NameConstraints> {
        Some(NameConstraints {
            permitted_subtrees: dns_names
                .iter()
                .map(|name| GeneralSubtree::DnsName(name.to_string()))
                .collect(),
            excluded_subtrees: Vec::new(),
        })
    }

    #[test]
    fn dns_name_constraints_der_matches_rcgen() {
        // The DER we synthesize for a list of permitted DNS names must be identical
        // to the name constraints webpki extracts from a certificate carrying the
        // equivalent `NameConstraints` extension.
        let names = ["example.com", ".example.org", "a"];
        let ca = ca_certificate(permitted(&names));
        let anchor = anchor_from_trusted_cert(&ca).unwrap();
        assert_eq!(
            anchor.name_constraints.as_deref(),
            Some(permitted_dns_subtrees_der(&names).as_slice()),
        );
    }

    #[test]
    fn add_with_dns_name_constraints_stores_constraints() {
        let mut store = RootCertStore::empty();
        store
            .add_with_dns_name_constraints(ca_certificate(None), ["example.com"])
            .unwrap();
        assert_eq!(
            store.roots[0]
                .name_constraints
                .as_deref(),
            Some(permitted_dns_subtrees_der(&["example.com"]).as_slice()),
        );

        // `add()` continues to store trust anchors without constraints.
        let mut store = RootCertStore::empty();
        store.add(ca_certificate(None)).unwrap();
        assert_eq!(store.roots[0].name_constraints, None);
    }

    #[test]
    fn add_with_dns_name_constraints_rejects_invalid_names() {
        for names in [
            vec![],
            vec![""],
            vec!["."],
            vec!["..example.com"],
            vec!["example.com."],
            vec!["*.example.com"],
            vec!["-example.com"],
            vec!["example-.com"],
            vec!["exa mple.com"],
            vec!["exämple.com"],
            vec!["example.123"],
            vec!["example.com", "bad name"],
        ] {
            let mut store = RootCertStore::empty();
            assert_eq!(
                store
                    .add_with_dns_name_constraints(ca_certificate(None), names.clone())
                    .unwrap_err(),
                Error::ApiMisuse(ApiMisuse::InvalidNameConstraints),
                "expected {names:?} to be rejected"
            );
            assert!(store.is_empty());
        }
    }

    #[test]
    fn valid_dns_name_constraints() {
        for name in [
            "com",
            "example.com",
            ".example.com",
            "www.example.com",
            "ex-ample.com",
            "under_score.example.com",
            "123.example.com",
        ] {
            assert!(is_valid_dns_name_constraint(name), "{name}");
        }
    }

    #[test]
    fn add_with_dns_name_constraints_conflicting_permitted_subtrees() {
        // A trust anchor certificate that already carries its own `permittedSubtrees`
        // cannot be combined with application-provided ones.
        let mut store = RootCertStore::empty();
        assert_eq!(
            store
                .add_with_dns_name_constraints(
                    ca_certificate(permitted(&["example.com"])),
                    ["other.example.com"]
                )
                .unwrap_err(),
            Error::ApiMisuse(ApiMisuse::InvalidNameConstraints)
        );
        assert!(store.is_empty());
    }

    #[test]
    fn add_with_dns_name_constraints_combines_with_excluded_subtrees() {
        // A trust anchor certificate that only carries `excludedSubtrees` can be
        // combined with application-provided `permittedSubtrees`.
        let ca = ca_certificate(Some(NameConstraints {
            permitted_subtrees: Vec::new(),
            excluded_subtrees: vec![GeneralSubtree::DnsName("excluded.example.com".to_string())],
        }));
        let existing = anchor_from_trusted_cert(&ca)
            .unwrap()
            .name_constraints
            .unwrap()
            .as_ref()
            .to_vec();

        let mut store = RootCertStore::empty();
        store
            .add_with_dns_name_constraints(ca, ["example.com"])
            .unwrap();

        // The result is the permitted subtrees followed by the original
        // excluded subtrees.
        let mut expected = permitted_dns_subtrees_der(&["example.com"]);
        expected.extend_from_slice(&existing);
        assert_eq!(
            store.roots[0]
                .name_constraints
                .as_deref(),
            Some(expected.as_slice())
        );
    }
}
