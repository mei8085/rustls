//! Tests for per-trust-anchor DNS name constraints, configured with
//! `RootCertStore::add_with_dns_name_constraints`.
//!
//! When a client trusts several CAs, each CA can be confined to the DNS name
//! range the application assigns to it. The configured constraints are combined
//! with any name constraints carried by the certificate chain itself, and are
//! evaluated per candidate path when cross-signed certificates allow a chain to
//! be built to more than one trust anchor.

#![allow(clippy::duplicate_mod)]

use std::sync::Arc;

use pki_types::UnixTime;
use rcgen::string::Ia5String;
use rcgen::{
    BasicConstraints, Certificate, CertificateParams, DistinguishedName, DnType,
    ExtendedKeyUsagePurpose, GeneralSubtree, IsCa, Issuer, KeyPair, KeyUsagePurpose,
    NameConstraints, PKCS_ECDSA_P256_SHA256, SanType, SigningKey,
};
use rustls::RootCertStore;
use rustls::client::danger::{ServerIdentity, ServerVerifier};
use rustls::client::{
    WebPkiServerVerifier, verify_identity_signed_by_trust_anchor, verify_server_name,
};
use rustls::crypto::{CertificateIdentity, Identity};
use rustls::error::{CertificateError, Error};
use rustls::server::ParsedCertificate;
use rustls_test::server_name;

use super::provider;

struct TestCa {
    issuer: Issuer<'static, KeyPair>,
    cert: Certificate,
}

fn distinguished_name(common_name: &str) -> DistinguishedName {
    let mut distinguished_name = DistinguishedName::new();
    distinguished_name.push(DnType::CommonName, common_name.to_owned());
    distinguished_name
}

fn issuer_key_usages() -> Vec<KeyUsagePurpose> {
    vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign]
}

fn ca(common_name: &str, name_constraints: Option<NameConstraints>) -> TestCa {
    let mut params = CertificateParams::default();
    params.distinguished_name = distinguished_name(common_name);
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = issuer_key_usages();
    params.name_constraints = name_constraints;
    let key_pair = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let cert = params.self_signed(&key_pair).unwrap();
    TestCa {
        issuer: Issuer::new(params, key_pair),
        cert,
    }
}

/// An intermediate CA, cross-signed on demand by several trust anchors.
struct TestIntermediate {
    params: CertificateParams,
    key_pair: KeyPair,
}

fn intermediate(common_name: &str, name_constraints: Option<NameConstraints>) -> TestIntermediate {
    let mut params = CertificateParams::default();
    params.distinguished_name = distinguished_name(common_name);
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = issuer_key_usages();
    params.name_constraints = name_constraints;
    let key_pair = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    TestIntermediate { params, key_pair }
}

impl TestIntermediate {
    fn issuer(&self) -> Issuer<'_, &KeyPair> {
        Issuer::from_params(&self.params, &self.key_pair)
    }

    /// Produce a certificate for this intermediate issued by `issuer`.
    ///
    /// Every certificate produced for the same `TestIntermediate` has the same
    /// subject and public key, so they are interchangeable for path building.
    fn cross_sign(&self, issuer: &Issuer<'_, impl SigningKey>) -> Certificate {
        self.params
            .signed_by(&self.key_pair, issuer)
            .unwrap()
    }
}

fn end_entity(
    common_name: &str,
    dns_names: &[&str],
    issuer: &Issuer<'_, impl SigningKey>,
) -> Certificate {
    let mut params = CertificateParams::default();
    params.distinguished_name = distinguished_name(common_name);
    params.is_ca = IsCa::NoCa;
    params.subject_alt_names = dns_names
        .iter()
        .map(|name| SanType::DnsName(Ia5String::try_from(name.to_string()).unwrap()))
        .collect();
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let key_pair = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    params
        .signed_by(&key_pair, issuer)
        .unwrap()
}

fn verify_chain(
    roots: &RootCertStore,
    end_entity: &Certificate,
    intermediates: &[&Certificate],
) -> Result<(), Error> {
    let intermediates = intermediates
        .iter()
        .map(|cert| cert.der().clone())
        .collect::<Vec<_>>();
    verify_identity_signed_by_trust_anchor(
        &ParsedCertificate::try_from(end_entity.der()).unwrap(),
        roots,
        &intermediates,
        UnixTime::now(),
        provider::ALL_VERIFICATION_ALGS,
    )
}

fn assert_name_constraint_violation(result: Result<(), Error>) {
    assert!(
        matches!(
            result,
            Err(Error::InvalidCertificate(CertificateError::Other(_)))
        ),
        "expected a name constraint violation, got {result:?}"
    );
}

#[test]
fn trust_anchor_name_constraints_limit_dns_names() {
    let ca_a = ca("Root A", None);
    let ca_b = ca("Root B", None);

    let mut roots = RootCertStore::empty();
    roots
        .add_with_dns_name_constraints(ca_a.cert.der().clone(), ["a.com"])
        .unwrap();
    roots
        .add_with_dns_name_constraints(ca_b.cert.der().clone(), ["b.com"])
        .unwrap();

    // A certificate for a name within its issuer's assigned scope verifies.
    let ee = end_entity("www.a.com", &["www.a.com"], &ca_a.issuer);
    verify_chain(&roots, &ee, &[]).unwrap();
    verify_server_name(
        &ParsedCertificate::try_from(ee.der()).unwrap(),
        &server_name("www.a.com"),
    )
    .unwrap();

    // The same name issued by the CA scoped to `b.com` is rejected.
    let ee = end_entity("www.a.com", &["www.a.com"], &ca_b.issuer);
    assert_name_constraint_violation(verify_chain(&roots, &ee, &[]));

    // ... but verifies fine against the same CA without configured constraints.
    let mut unconstrained_roots = RootCertStore::empty();
    unconstrained_roots
        .add(ca_b.cert.der().clone())
        .unwrap();
    verify_chain(&unconstrained_roots, &ee, &[]).unwrap();
}

#[test]
fn cross_signed_chain_uses_path_satisfying_anchor_constraints() {
    let ca_a = ca("Root A", None);
    let ca_b = ca("Root B", None);

    let mut roots = RootCertStore::empty();
    roots
        .add_with_dns_name_constraints(ca_a.cert.der().clone(), ["a.com"])
        .unwrap();
    roots
        .add_with_dns_name_constraints(ca_b.cert.der().clone(), ["b.com"])
        .unwrap();

    // A single intermediate (one key, one subject) cross-signed by both roots,
    // so a chain can be built to either trust anchor.
    let intermediate = intermediate("Intermediate", None);
    let intermediate_by_a = intermediate.cross_sign(&ca_a.issuer);
    let intermediate_by_b = intermediate.cross_sign(&ca_b.issuer);

    let ee = end_entity("www.a.com", &["www.a.com"], &intermediate.issuer());

    // The path via root B does not satisfy B's constraints, but that must not
    // mask the valid path via root A -- even when the failing candidate
    // certificate is presented first.
    verify_chain(&roots, &ee, &[&intermediate_by_b, &intermediate_by_a]).unwrap();
    verify_chain(&roots, &ee, &[&intermediate_by_a, &intermediate_by_b]).unwrap();

    // With only the cross-certificate for root B available, no acceptable path
    // exists.
    assert_name_constraint_violation(verify_chain(&roots, &ee, &[&intermediate_by_b]));

    // A name outside both anchors' scopes is rejected whichever path is tried.
    let ee = end_entity("www.c.com", &["www.c.com"], &intermediate.issuer());
    assert_name_constraint_violation(verify_chain(
        &roots,
        &ee,
        &[&intermediate_by_a, &intermediate_by_b],
    ));
}

#[test]
fn chain_name_constraints_combine_with_trust_anchor_constraints() {
    let root = ca("Root", None);
    // The intermediate constrains the chain to `example.com` and below.
    let intermediate = intermediate(
        "Intermediate",
        Some(NameConstraints {
            permitted_subtrees: vec![GeneralSubtree::DnsName("example.com".to_owned())],
            excluded_subtrees: vec![],
        }),
    );
    let intermediate_cert = intermediate.cross_sign(&root.issuer);

    // The application further restricts the trust anchor to `sub.example.com`.
    let mut roots = RootCertStore::empty();
    roots
        .add_with_dns_name_constraints(root.cert.der().clone(), ["sub.example.com"])
        .unwrap();

    // A name within both the anchor's scope and the chain's constraints verifies.
    let ee = end_entity(
        "www.sub.example.com",
        &["www.sub.example.com"],
        &intermediate.issuer(),
    );
    verify_chain(&roots, &ee, &[&intermediate_cert]).unwrap();

    // A name allowed by the chain's constraints but outside the anchor's scope
    // is rejected.
    let ee = end_entity(
        "www.example.com",
        &["www.example.com"],
        &intermediate.issuer(),
    );
    assert_name_constraint_violation(verify_chain(&roots, &ee, &[&intermediate_cert]));

    // Conversely, with the anchor scoped to all of `example.com`, a name allowed
    // by the anchor's scope but outside the chain's own constraints is rejected.
    let mut roots = RootCertStore::empty();
    roots
        .add_with_dns_name_constraints(root.cert.der().clone(), ["example.com"])
        .unwrap();
    let ee = end_entity(
        "www.example.org",
        &["www.example.org"],
        &intermediate.issuer(),
    );
    assert_name_constraint_violation(verify_chain(&roots, &ee, &[&intermediate_cert]));
}

#[test]
fn name_constraints_do_not_replace_server_name_check() {
    let root = ca("Root", None);
    let mut roots = RootCertStore::empty();
    roots
        .add_with_dns_name_constraints(root.cert.der().clone(), ["example.com"])
        .unwrap();

    let verifier = WebPkiServerVerifier::builder(Arc::new(roots), &provider::DEFAULT_PROVIDER)
        .build()
        .unwrap();

    let ee = end_entity("www.example.com", &["www.example.com"], &root.issuer);
    let identity = Identity::X509(CertificateIdentity::new(ee.der().clone(), vec![]));

    // Within the anchor's scope and matching the requested server name: accepted.
    verifier
        .verify_identity(&ServerIdentity::new(
            &identity,
            &server_name("www.example.com"),
            UnixTime::now(),
        ))
        .unwrap();

    // The chain satisfies the anchor's scope, but the certificate is not valid
    // for the requested server name: still rejected.
    assert!(
        matches!(
            verifier.verify_identity(&ServerIdentity::new(
                &identity,
                &server_name("other.example.com"),
                UnixTime::now(),
            )),
            Err(Error::InvalidCertificate(
                CertificateError::NotValidForNameContext { .. }
            ))
        ),
        "name constraints must not replace the server name check"
    );
}

#[test]
fn new_connections_use_current_name_constraints() {
    let root = ca("Root", None);
    let ee = end_entity("www.example.com", &["www.example.com"], &root.issuer);
    let identity = Identity::X509(CertificateIdentity::new(ee.der().clone(), vec![]));
    let name = server_name("www.example.com");

    // A verifier built while `example.com` is authorized accepts the certificate.
    let mut roots = RootCertStore::empty();
    roots
        .add_with_dns_name_constraints(root.cert.der().clone(), ["example.com"])
        .unwrap();
    let verifier = WebPkiServerVerifier::builder(Arc::new(roots), &provider::DEFAULT_PROVIDER)
        .build()
        .unwrap();
    verifier
        .verify_identity(&ServerIdentity::new(&identity, &name, UnixTime::now()))
        .unwrap();

    // After the authorization changes, a verifier built from the updated store
    // (used by new connections) rejects the same certificate.
    let mut roots = RootCertStore::empty();
    roots
        .add_with_dns_name_constraints(root.cert.der().clone(), ["other.example.com"])
        .unwrap();
    let verifier = WebPkiServerVerifier::builder(Arc::new(roots), &provider::DEFAULT_PROVIDER)
        .build()
        .unwrap();
    assert_name_constraint_violation(
        verifier
            .verify_identity(&ServerIdentity::new(&identity, &name, UnixTime::now()))
            .map(|_| ()),
    );
}
