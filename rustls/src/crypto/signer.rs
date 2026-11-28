use alloc::boxed::Box;
use alloc::vec::Vec;
use core::fmt::Debug;
use core::hash::{Hash, Hasher};
use core::iter;

#[cfg(feature = "webpki")]
use pki_types::PrivateKeyDer;
use pki_types::{AlgorithmIdentifier, CertificateDer, SubjectPublicKeyInfoDer};

#[cfg(feature = "webpki")]
use super::CryptoProvider;
use crate::client::{ClientCredentialResolver, CredentialRequest};
use crate::crypto::SignatureScheme;
use crate::enums::CertificateType;
use crate::error::{ApiMisuse, Error, InvalidMessage, PeerIncompatible};
use crate::msgs::{Codec, Reader};
use crate::server::{ClientHello, ServerCredentialResolver};
use crate::sync::Arc;
use crate::verify::DistinguishedName;
pub use crate::verify::VerifiedIdentity;
#[cfg(feature = "webpki")]
use crate::webpki::ParsedCertificate;
use crate::{DynHasher, SignerPublicKey, x509};

/// Certificate resolver which always resolves to the same identity and key.
///
/// For use with [`ConfigBuilder::with_server_credential_resolver()`] or
/// [`ConfigBuilder::with_client_credential_resolver()`].
///
/// [`ConfigBuilder::with_server_credential_resolver()`]: crate::ConfigBuilder::with_server_credential_resolver
/// [`ConfigBuilder::with_client_credential_resolver()`]: crate::ConfigBuilder::with_client_credential_resolver
#[derive(Debug, Hash)]
pub struct SingleCredential {
    credentials: Credentials,
    types: &'static [CertificateType],
}

impl From<Credentials> for SingleCredential {
    fn from(credentials: Credentials) -> Self {
        match &*credentials.identity {
            Identity::X509(_) => Self {
                credentials,
                types: &[CertificateType::X509],
            },
            Identity::RawPublicKey(_) => Self {
                credentials,
                types: &[CertificateType::RawPublicKey],
            },
        }
    }
}

impl ClientCredentialResolver for SingleCredential {
    fn resolve(&self, request: &CredentialRequest<'_>) -> Option<SelectedCredential> {
        match (&*self.credentials.identity, request.negotiated_type()) {
            (Identity::X509(_), CertificateType::X509)
            | (Identity::RawPublicKey(_), CertificateType::RawPublicKey) => self
                .credentials
                .signer(request.signature_schemes()),
            _ => None,
        }
    }

    fn supported_certificate_types(&self) -> &'static [CertificateType] {
        self.types
    }

    fn hash_config(&self, h: &mut dyn Hasher) {
        self.hash(&mut DynHasher(h));
    }
}

impl ServerCredentialResolver for SingleCredential {
    fn resolve(&self, client_hello: &ClientHello<'_>) -> Result<SelectedCredential, Error> {
        self.credentials
            .signer(client_hello.signature_schemes())
            .ok_or(Error::PeerIncompatible(
                PeerIncompatible::NoSignatureSchemesInCommon,
            ))
    }

    fn supported_certificate_types(&self) -> &'static [CertificateType] {
        self.types
    }
}

/// Certificate resolver which chooses from multiple client identities.
///
/// Identities are stored in the order they were added, which is the
/// application's order of preference.  When the server requests client
/// authentication, the first identity which satisfies all of the following is
/// used for that connection:
///
/// - it has the [`CertificateType`] the server negotiated,
/// - if the server sent [`certificate_authorities`][] hints, it is issued by
///   (or chains to) one of the authorities named in those hints,
/// - its private key can produce a [`SignatureScheme`] the server accepts.
///
/// The certificate chain (or raw public key) sent in the `Certificate` message
/// and the signature in the `CertificateVerify` message always come from the
/// same identity.
///
/// If no identity satisfies the request, the handshake continues without any
/// client authentication, exactly as [`ClientCredentialResolver::resolve()`]
/// returning `None` does.  Nothing here relaxes the server's own
/// authentication requirements.
///
/// The selection is made afresh for each connection and depends only on the
/// server's request, so connections made in parallel from one configuration can
/// each use a different identity.
///
/// For use with [`ConfigBuilder::with_client_credential_resolver()`].
///
/// # Example
///
/// ```ignore
/// # use std::sync::Arc;
/// # use rustls::ClientConfig;
/// # use rustls::crypto::{Credentials, MultipleCredentials};
/// # use rustls::crypto::TEST_PROVIDER as DEFAULT_PROVIDER;
/// # fn load(provider: &rustls::crypto::CryptoProvider) -> (Credentials, Credentials) {
/// #     todo!()
/// # }
/// # let provider = &DEFAULT_PROVIDER;
/// # let root_certs = rustls::RootCertStore::empty();
/// let (preferred, fallback) = load(provider);
/// let mut credentials = MultipleCredentials::new();
/// credentials.add(preferred);
/// credentials.add(fallback);
/// ClientConfig::builder(Arc::new(provider.clone()))
///     .with_root_certificates(root_certs)
///     .with_client_credential_resolver(Arc::new(credentials))
///     .unwrap();
/// ```
///
/// [`certificate_authorities`]: https://www.rfc-editor.org/info/rfc9846#section-4.3.4
/// [`ConfigBuilder::with_client_credential_resolver()`]: crate::ConfigBuilder::with_client_credential_resolver
#[derive(Debug, Default)]
pub struct MultipleCredentials {
    /// Candidate identities, most-preferred first.
    credentials: Vec<ClientCredential>,

    /// Union of the certificate types of `credentials`.
    types: &'static [CertificateType],
}

impl MultipleCredentials {
    /// Make a new and empty (i.e., containing no identities) resolver.
    pub fn new() -> Self {
        Self {
            credentials: Vec::new(),
            types: &[],
        }
    }

    /// Add a candidate identity, after any already added.
    ///
    /// This is a lower preference than any identity added earlier.
    pub fn add(&mut self, credentials: Credentials) -> &mut Self {
        self.credentials
            .push(ClientCredential::new(credentials));
        self.types = supported_types(&self.credentials);
        self
    }
}

impl FromIterator<Credentials> for MultipleCredentials {
    fn from_iter<T: IntoIterator<Item = Credentials>>(iter: T) -> Self {
        iter.into_iter()
            .fold(Self::new(), |mut acc, credentials| {
                acc.add(credentials);
                acc
            })
    }
}

impl Extend<Credentials> for MultipleCredentials {
    fn extend<T: IntoIterator<Item = Credentials>>(&mut self, iter: T) {
        for credentials in iter {
            self.add(credentials);
        }
    }
}

impl ClientCredentialResolver for MultipleCredentials {
    fn resolve(&self, request: &CredentialRequest<'_>) -> Option<SelectedCredential> {
        for credential in &self.credentials {
            if !credential.is_usable_for(request.negotiated_type(), request.root_hint_subjects()) {
                continue;
            }

            if let Some(selected) = credential
                .credentials
                .signer(request.signature_schemes())
            {
                return Some(selected);
            }
        }

        None
    }

    fn supported_certificate_types(&self) -> &'static [CertificateType] {
        self.types
    }

    fn hash_config(&self, h: &mut dyn Hasher) {
        self.credentials
            .len()
            .hash(&mut DynHasher(h));
        for credential in &self.credentials {
            credential
                .credentials
                .hash(&mut DynHasher(h));
        }
    }
}

/// One candidate identity in a [`MultipleCredentials`].
#[derive(Debug)]
struct ClientCredential {
    credentials: Credentials,

    /// Distinguished names of certificate authorities which could have issued
    /// (some certificate in) `credentials.identity`.
    ///
    /// Empty for raw public keys, and (with the `webpki` feature disabled) for
    /// X.509 identities too.
    issuer_names: Vec<DistinguishedName>,
}

impl ClientCredential {
    fn new(credentials: Credentials) -> Self {
        Self {
            issuer_names: issuer_names(&credentials.identity),
            credentials,
        }
    }

    fn is_usable_for(
        &self,
        negotiated_type: CertificateType,
        root_hint_subjects: &[DistinguishedName],
    ) -> bool {
        match (&*self.credentials.identity, negotiated_type) {
            (Identity::X509(_), CertificateType::X509) => {
                // An empty hint list means "send whatever certificate you have".
                root_hint_subjects.is_empty()
                    || self
                        .issuer_names
                        .iter()
                        .any(|name| root_hint_subjects.contains(name))
            }
            // Raw public keys have no notion of an issuing authority, so
            // certificate authority hints do not apply to them.
            (Identity::RawPublicKey(_), CertificateType::RawPublicKey) => true,
            _ => false,
        }
    }
}

/// Collect the `issuer` names of every certificate in `identity`.
///
/// Together these are the certificate authorities which can vouch for (some
/// prefix of) the chain, and therefore the distinguished names a server is
/// likely to hint in a `certificate_authorities` extension.
fn issuer_names(identity: &Identity<'_>) -> Vec<DistinguishedName> {
    let Identity::X509(x509) = identity else {
        return Vec::new();
    };

    #[cfg(feature = "webpki")]
    {
        let mut names = Vec::new();
        for cert in iter::once(&x509.end_entity).chain(x509.intermediates.iter()) {
            let Ok(parsed) = ParsedCertificate::try_from(cert) else {
                // A certificate we cannot parse cannot be matched against the
                // server's hints; it remains usable when no hints are sent.
                continue;
            };
            let issuer = parsed.issuer();
            if !names.contains(&issuer) {
                names.push(issuer);
            }
        }
        names
    }

    #[cfg(not(feature = "webpki"))]
    {
        let _ = x509;
        Vec::new()
    }
}

fn supported_types(credentials: &[ClientCredential]) -> &'static [CertificateType] {
    const X509_ONLY: &[CertificateType] = &[CertificateType::X509];
    const RAW_PUBLIC_KEY_ONLY: &[CertificateType] = &[CertificateType::RawPublicKey];
    const BOTH: &[CertificateType] = &[CertificateType::X509, CertificateType::RawPublicKey];

    let mut has_x509 = false;
    let mut has_raw_public_key = false;
    for credential in credentials {
        match &*credential.credentials.identity {
            Identity::X509(_) => has_x509 = true,
            Identity::RawPublicKey(_) => has_raw_public_key = true,
        }
    }

    match (has_x509, has_raw_public_key) {
        (true, true) => BOTH,
        (true, false) => X509_ONLY,
        (false, true) => RAW_PUBLIC_KEY_ONLY,
        (false, false) => &[],
    }
}

/// A packaged-together certificate chain, matching `SigningKey` and
/// optional stapled OCSP response.
///
/// Note: this struct is also used to represent an [RFC 7250] raw public key,
/// when the client/server is configured to use raw public keys instead of
/// certificates.
///
/// [RFC 7250]: https://www.rfc-editor.org/info/rfc7250
#[non_exhaustive]
#[derive(Debug)]
pub struct Credentials {
    /// The certificate chain or raw public key.
    pub identity: Arc<Identity<'static>>,
    /// The signing key matching the `identity`.
    pub key: Box<dyn SigningKey>,
    /// An optional OCSP response from the certificate issuer,
    /// attesting to its continued validity.
    pub ocsp: Option<Arc<[u8]>>,
}

impl Credentials {
    /// Create a new [`Credentials`] from a certificate chain and DER-encoded private key.
    ///
    /// Attempt to parse the private key with the given [`CryptoProvider`]'s [`KeyProvider`] and
    /// verify that it matches the public key in the first certificate of the `identity`
    /// if possible (if it is an `X509` identity).
    ///
    /// [`KeyProvider`]: crate::crypto::KeyProvider
    #[cfg(feature = "webpki")]
    pub fn from_der(
        identity: Arc<Identity<'static>>,
        key: PrivateKeyDer<'static>,
        provider: &CryptoProvider,
    ) -> Result<Self, Error> {
        Self::new(
            identity,
            provider
                .key_provider
                .load_private_key(key)?,
        )
    }

    /// Make a new [`Credentials`], with the given identity and key.
    ///
    /// Yields [`Error::InconsistentKeys`] if the public key asserted by `identity` does not match
    /// that derived from `key`, or if the `key` cannot derive its public key.
    ///
    /// Use [`Self::new_unchecked()`] to avoid this consistency check.
    ///
    /// This constructor should be used with all [`SigningKey`] implementations
    /// that can provide a public key.
    #[cfg(feature = "webpki")]
    pub fn new(identity: Arc<Identity<'static>>, key: Box<dyn SigningKey>) -> Result<Self, Error> {
        let id_spki = match &*identity {
            Identity::X509(CertificateIdentity { end_entity, .. }) => {
                let parsed = ParsedCertificate::try_from(end_entity)?;
                &parsed.subject_public_key_info()
            }
            Identity::RawPublicKey(spki) => spki,
        };

        match (key.public_key(), id_spki) {
            (None, _) => return Err(Error::InconsistentKeys(InconsistentKeys::Unknown)),
            (Some(key_spki), id_spki) if key_spki != *id_spki => {
                return Err(Error::InconsistentKeys(InconsistentKeys::KeyMismatch));
            }
            _ => {}
        }

        Ok(Self {
            identity,
            key,
            ocsp: None,
        })
    }

    /// Make a new `Credentials` without a consistency check.
    ///
    /// Unlike [`Credentials::new()`], this does not check if the public key asserted by `identity`
    /// matches that derived from `key`.
    ///
    /// This avoids parsing the end-entity certificate, which is useful when using client
    /// certificates that are not fully standards compliant, but known to be usable by the peer.
    pub fn new_unchecked(identity: Arc<Identity<'static>>, key: Box<dyn SigningKey>) -> Self {
        Self {
            identity,
            key,
            ocsp: None,
        }
    }

    /// Attempt to produce a `SelectedCredential` using one of the given signature schemes.
    ///
    /// Calls [`SigningKey::choose_scheme()`] and propagates `identity` and `ocsp`.
    pub fn signer(&self, sig_schemes: &[SignatureScheme]) -> Option<SelectedCredential> {
        Some(SelectedCredential {
            identity: self.identity.clone(),
            signer: self.key.choose_scheme(sig_schemes)?,
            ocsp: self.ocsp.clone(),
        })
    }
}

impl Hash for Credentials {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.identity.hash(state);
        self.ocsp.hash(state);
    }
}

/// A packaged-together certificate chain and one-time-use signer.
///
/// This is used in the [`ClientCredentialResolver`] and [`ServerCredentialResolver`] traits
/// as the return value of their `resolve()` methods.
#[non_exhaustive]
#[derive(Debug)]
pub struct SelectedCredential {
    /// The certificate chain or raw public key.
    pub identity: Arc<Identity<'static>>,
    /// The signing key matching the `identity`.
    pub signer: Box<dyn Signer>,
    /// An optional OCSP response from the certificate issuer,
    /// attesting to its continued validity.
    pub ocsp: Option<Arc<[u8]>>,
}

/// A peer's identity, depending on the negotiated certificate type.
#[non_exhaustive]
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub enum Identity<'a> {
    /// A standard X.509 certificate chain.
    ///
    /// This is the most common case.
    X509(CertificateIdentity<'a>),
    /// A raw public key, as defined in [RFC 7250](https://www.rfc-editor.org/info/rfc7250).
    RawPublicKey(SubjectPublicKeyInfoDer<'a>),
}

impl<'a> Identity<'a> {
    /// Create a `PeerIdentity::X509` from a certificate chain.
    ///
    /// Returns `Err(ApiMisuse::EmptyCertificateChain)` if `cert_chain` is empty.
    pub fn from_cert_chain(mut cert_chain: Vec<CertificateDer<'a>>) -> Result<Self, ApiMisuse> {
        let mut iter = cert_chain.drain(..);
        let Some(first) = iter.next() else {
            return Err(ApiMisuse::EmptyCertificateChain);
        };

        Ok(Self::X509(CertificateIdentity {
            end_entity: first,
            intermediates: iter.collect(),
        }))
    }

    pub(crate) fn from_peer(
        mut cert_chain: Vec<CertificateDer<'a>>,
        expected: CertificateType,
    ) -> Result<Option<Self>, Error> {
        let mut iter = cert_chain.drain(..);
        let Some(first) = iter.next() else {
            return Ok(None);
        };

        match expected {
            CertificateType::X509 => Ok(Some(Self::X509(CertificateIdentity {
                end_entity: first,
                intermediates: iter.collect(),
            }))),
            CertificateType::RawPublicKey => match iter.count() {
                0 => Ok(Some(Self::RawPublicKey(
                    SubjectPublicKeyInfoDer::from(first.as_ref()).into_owned(),
                ))),
                _ => Err(PeerIncompatible::MultipleRawKeys.into()),
            },
            CertificateType(ty) => Err(PeerIncompatible::UnknownCertificateType(ty).into()),
        }
    }

    /// Convert this `PeerIdentity` into an owned version.
    pub fn into_owned(self) -> Identity<'static> {
        match self {
            Self::X509(id) => Identity::X509(id.into_owned()),
            Self::RawPublicKey(spki) => Identity::RawPublicKey(spki.into_owned()),
        }
    }

    pub(crate) fn as_certificates(&'a self) -> impl Iterator<Item = CertificateDer<'a>> + 'a {
        match self {
            Self::X509(cert) => IdentityCertificateIterator::X509(
                iter::once(CertificateDer::from(cert.end_entity.as_ref())).chain(
                    cert.intermediates
                        .iter()
                        .map(|c| CertificateDer::from(c.as_ref())),
                ),
            ),
            Self::RawPublicKey(spki) => IdentityCertificateIterator::RawPublicKey(iter::once(
                CertificateDer::from(spki.as_ref()),
            )),
        }
    }

    /// Get the public key of this identity as a `SignerPublicKey`.
    pub fn as_signer(&self) -> SignerPublicKey<'_> {
        match self {
            Self::X509(cert) => SignerPublicKey::X509(&cert.end_entity),
            Self::RawPublicKey(spki) => SignerPublicKey::RawPublicKey(spki),
        }
    }
}

impl<'a> Codec<'a> for Identity<'a> {
    fn encode(&self, bytes: &mut Vec<u8>) {
        match self {
            Self::X509(certificates) => {
                0u8.encode(bytes);
                certificates.end_entity.encode(bytes);
                certificates.intermediates.encode(bytes);
            }
            Self::RawPublicKey(spki) => {
                1u8.encode(bytes);
                spki.encode(bytes);
            }
        }
    }

    fn read(reader: &mut Reader<'a>) -> Result<Self, InvalidMessage> {
        match u8::read(reader)? {
            0 => Ok(Self::X509(CertificateIdentity {
                end_entity: CertificateDer::read(reader)?.into_owned(),
                intermediates: Vec::<CertificateDer<'_>>::read(reader)?
                    .into_iter()
                    .collect(),
            })),
            1 => Ok(Self::RawPublicKey(
                SubjectPublicKeyInfoDer::read(reader)?.into_owned(),
            )),
            _ => Err(InvalidMessage::UnexpectedMessage(
                "invalid PeerIdentity discriminant",
            )),
        }
    }
}

impl<'a> From<VerifiedIdentity<'a>> for Identity<'a> {
    fn from(val: VerifiedIdentity<'a>) -> Self {
        val.into_inner()
    }
}

enum IdentityCertificateIterator<C, R> {
    X509(C),
    RawPublicKey(R),
}

impl<'a, C, R> Iterator for IdentityCertificateIterator<C, R>
where
    C: Iterator<Item = CertificateDer<'a>>,
    R: Iterator<Item = CertificateDer<'a>>,
{
    type Item = CertificateDer<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::X509(iter) => iter.next(),
            Self::RawPublicKey(iter) => iter.next(),
        }
    }
}

/// Data required to verify the peer's identity.
#[non_exhaustive]
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct CertificateIdentity<'a> {
    /// Certificate for the entity being verified.
    pub end_entity: CertificateDer<'a>,
    /// All certificates other than `end_entity` received in the peer's `Certificate` message.
    ///
    /// It is in the same order that the peer sent them and may be empty.
    pub intermediates: Vec<CertificateDer<'a>>,
}

impl<'a> CertificateIdentity<'a> {
    /// Create a new `CertificateIdentity` from an end-entity certificate and intermediates.
    pub fn new(end_entity: CertificateDer<'a>, intermediates: Vec<CertificateDer<'a>>) -> Self {
        Self {
            end_entity,
            intermediates,
        }
    }

    /// Convert this `CertificateIdentity` into an owned version.
    pub fn into_owned(self) -> CertificateIdentity<'static> {
        CertificateIdentity {
            end_entity: self.end_entity.into_owned(),
            intermediates: self
                .intermediates
                .into_iter()
                .map(|cert| cert.into_owned())
                .collect(),
        }
    }
}

/// An abstract signing key.
///
/// This interface is used by rustls to use a private signing key
/// for authentication.  This includes server and client authentication.
///
/// Objects of this type are always used within Rustls as `Box<dyn SigningKey>`.
///
/// You can obtain a `SigningKey` by calling the [`KeyProvider::load_private_key()`]
/// method, which is usually referenced via [`CryptoProvider::key_provider`].
///
/// The `KeyProvider` method `load_private_key()` is called under the hood by
/// [`ConfigBuilder::with_single_cert()`],
/// [`ConfigBuilder::with_client_auth_cert()`], and
/// [`ConfigBuilder::with_single_cert_with_ocsp()`].
///
/// A signing key created outside of the `KeyProvider` extension trait can be used
/// to create a [`Credentials`], which in turn can be used to create a
/// [`ServerNameResolver`]. Alternately, a `SelectedCredential` can be returned from a
/// custom implementation of the [`ServerCredentialResolver`] or [`ClientCredentialResolver`] traits.
///
/// [`KeyProvider::load_private_key()`]: crate::crypto::KeyProvider::load_private_key
/// [`ConfigBuilder::with_single_cert()`]: crate::ConfigBuilder::with_single_cert
/// [`ConfigBuilder::with_single_cert_with_ocsp()`]: crate::ConfigBuilder::with_single_cert_with_ocsp
/// [`ConfigBuilder::with_client_auth_cert()`]: crate::ConfigBuilder::with_client_auth_cert
/// [`ServerNameResolver`]: crate::server::ServerNameResolver
/// [`ServerCredentialResolver`]: crate::server::ServerCredentialResolver
/// [`ClientCredentialResolver`]: crate::client::ClientCredentialResolver
pub trait SigningKey: Debug + Send + Sync {
    /// Choose a `SignatureScheme` from those offered.
    ///
    /// Expresses the choice by returning something that implements `Signer`,
    /// using the chosen scheme.
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>>;

    /// Get the RFC 5280-compliant SubjectPublicKeyInfo (SPKI) of this [`SigningKey`].
    ///
    /// If an implementation does not have the ability to derive this,
    /// it can return `None`.
    fn public_key(&self) -> Option<SubjectPublicKeyInfoDer<'_>>;
}

/// A thing that can sign a message.
pub trait Signer: Debug + Send + Sync {
    /// Signs `message` using the selected scheme.
    ///
    /// `message` is not hashed; the implementer must hash it using the hash function
    /// implicit in [`Self::scheme()`].
    ///
    /// The returned signature format is also defined by [`Self::scheme()`].
    fn sign(self: Box<Self>, message: &[u8]) -> Result<Vec<u8>, Error>;

    /// Reveals which scheme will be used when you call [`Self::sign()`].
    fn scheme(&self) -> SignatureScheme;
}

/// Convert a public key and algorithm identifier into [`SubjectPublicKeyInfoDer`].
///
/// In the returned encoding, `alg_id` is used as the `algorithm` field, and `public_key` is
/// wrapped inside an ASN.1 `BIT STRING` and then used as the `subjectPublicKey` field.
pub fn public_key_to_spki(
    alg_id: &AlgorithmIdentifier,
    public_key: impl AsRef<[u8]>,
) -> SubjectPublicKeyInfoDer<'static> {
    // SubjectPublicKeyInfo  ::=  SEQUENCE  {
    //    algorithm            AlgorithmIdentifier,
    //    subjectPublicKey     BIT STRING  }
    //
    // AlgorithmIdentifier  ::=  SEQUENCE  {
    //    algorithm               OBJECT IDENTIFIER,
    //    parameters              ANY DEFINED BY algorithm OPTIONAL  }
    //
    // note that the `pki_types::AlgorithmIdentifier` type is the
    // concatenation of `algorithm` and `parameters`, but misses the
    // outer `Sequence`.

    let mut spki_inner = x509::wrap_in_sequence(alg_id.as_ref());
    spki_inner.extend(&x509::wrap_in_bit_string(public_key.as_ref()));

    let spki = x509::wrap_in_sequence(&spki_inner);

    SubjectPublicKeyInfoDer::from(spki)
}

/// Specific failure cases from [`Credentials::new()`] or a [`crate::crypto::SigningKey`] that cannot produce a corresponding public key.
///
/// [`Credentials::new()`]: crate::crypto::Credentials::new()
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InconsistentKeys {
    /// The public key returned by the [`SigningKey`] does not match the public key asserted by the identity.
    ///
    /// [`SigningKey`]: crate::crypto::SigningKey
    KeyMismatch,

    /// The [`SigningKey`] cannot produce its corresponding public key.
    ///
    /// [`SigningKey`]: crate::crypto::SigningKey
    Unknown,
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use pki_types::pem::PemObject;

    use super::*;
    use crate::crypto::test_provider::TEST_PROVIDER;
    use crate::enums::CertificateType;

    fn test_credentials(identity: &[u8]) -> Credentials {
        Credentials::new_unchecked(
            Arc::from(
                Identity::from_cert_chain(vec![CertificateDer::from(identity.to_vec())]).unwrap(),
            ),
            TEST_PROVIDER
                .key_provider
                .load_private_key(PrivateKeyDer::Pkcs8(pki_types::PrivatePkcs8KeyDer::from(
                    vec![0u8],
                )))
                .unwrap(),
        )
    }

    fn request<'a>(
        root_hint_subjects: &'a [DistinguishedName],
        signature_schemes: &'a [SignatureScheme],
    ) -> CredentialRequest<'a> {
        CredentialRequest::new(CertificateType::X509, root_hint_subjects, signature_schemes)
    }

    #[test]
    fn multiple_credentials_empty_resolves_to_none() {
        let resolver = MultipleCredentials::new();
        assert!(
            resolver
                .supported_certificate_types()
                .is_empty()
        );
        assert!(
            resolver
                .resolve(&request(&[], &[SignatureScheme::ECDSA_NISTP256_SHA256]))
                .is_none()
        );
    }

    #[test]
    fn multiple_credentials_with_empty_hints_sends_first_identity() {
        let mut resolver = MultipleCredentials::new();
        resolver.add(test_credentials(b"first"));
        resolver.add(test_credentials(b"second"));

        assert_eq!(
            resolver.supported_certificate_types(),
            &[CertificateType::X509]
        );

        // With no hints, the first identity is chosen (the test provider's
        // signing key accepts any requested scheme).
        let selected = resolver
            .resolve(&request(&[], &[SignatureScheme::ECDSA_NISTP256_SHA256]))
            .expect("first identity is usable");
        assert_eq!(
            selected.identity,
            test_credentials(b"first").identity,
            "expected the first identity to be selected"
        );
    }

    #[test]
    fn multiple_credentials_without_any_matching_hint_resolves_to_none() {
        // The dummy test certificate does not parse as X.509, so no issuer
        // names are known for it.  A non-empty hint list therefore cannot match.
        let mut resolver = MultipleCredentials::new();
        resolver.add(test_credentials(b"unparseable"));

        let hints = [DistinguishedName::in_sequence(b"some-ca")];
        assert!(
            resolver
                .resolve(&request(&hints, &[SignatureScheme::ECDSA_NISTP256_SHA256]))
                .is_none()
        );
    }

    #[cfg(feature = "webpki")]
    #[test]
    fn issuer_names_are_taken_from_each_certificate_in_the_chain() {
        // `client.fullchain` is: client cert, intermediate, root.
        let names = issuer_names(&client_fullchain_identity());

        // The full chain is walked, not just the leaf: the root CA (issuer of
        // the intermediate) is among the names, which it would not be if only
        // the client certificate's own issuer (the intermediate) were used.
        assert!(
            names.contains(&issuer_name(CA_CERT)),
            "expected the root CA name (issuer of the intermediate) in {names:?}"
        );
        assert!(
            names.contains(&issuer_name(CLIENT_CERT)),
            "expected the intermediate name in {names:?}"
        );
        assert!(
            !names.contains(&issuer_name(ECDSA_CA_CERT)),
            "an unrelated CA must not appear in {names:?}"
        );
    }

    #[cfg(feature = "webpki")]
    #[test]
    fn multiple_credentials_matches_a_hinted_issuer() {
        let mut resolver = MultipleCredentials::new();
        resolver.add(Credentials::new_unchecked(
            Arc::from(client_fullchain_identity()),
            TEST_PROVIDER
                .key_provider
                .load_private_key(PrivateKeyDer::Pkcs8(pki_types::PrivatePkcs8KeyDer::from(
                    vec![0u8],
                )))
                .unwrap(),
        ));
        let schemes = [SignatureScheme::ECDSA_NISTP256_SHA256];

        // A hint naming the root CA matches: it issued the intermediate in
        // the presented chain.
        let root_hint = [issuer_name(CA_CERT)];
        assert!(
            resolver
                .resolve(&request(&root_hint, &schemes))
                .is_some(),
            "the identity chains to the hinted authority"
        );

        // A hint naming an unrelated authority does not match.
        let unrelated_hint = [issuer_name(ECDSA_CA_CERT)];
        assert!(
            resolver
                .resolve(&request(&unrelated_hint, &schemes))
                .is_none(),
            "the identity does not chain to the hinted authority"
        );
    }

    #[cfg(feature = "webpki")]
    const CLIENT_CERT: &[u8] = include_bytes!("../../../test-ca/rsa-2048/client.cert");
    #[cfg(feature = "webpki")]
    const CA_CERT: &[u8] = include_bytes!("../../../test-ca/rsa-2048/ca.cert");
    #[cfg(feature = "webpki")]
    const ECDSA_CA_CERT: &[u8] = include_bytes!("../../../test-ca/ecdsa-p256/ca.cert");

    #[cfg(feature = "webpki")]
    fn client_fullchain_identity() -> Identity<'static> {
        const FULLCHAIN: &[u8] = include_bytes!("../../../test-ca/rsa-2048/client.fullchain");
        Identity::from_cert_chain(
            CertificateDer::pem_slice_iter(FULLCHAIN)
                .map(|cert| cert.unwrap())
                .collect(),
        )
        .unwrap()
    }

    /// The name that `cert` is issued by.
    #[cfg(feature = "webpki")]
    fn issuer_name(cert: &[u8]) -> DistinguishedName {
        let der = CertificateDer::pem_slice_iter(cert)
            .next()
            .unwrap()
            .unwrap();
        ParsedCertificate::try_from(&der)
            .unwrap()
            .issuer()
    }
}
