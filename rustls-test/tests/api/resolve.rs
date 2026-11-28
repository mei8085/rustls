//! Tests for choosing a certificate/key during the handshake.

#![allow(clippy::disallowed_types, clippy::duplicate_mod)]

use core::hash::Hasher;
use core::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use pki_types::{CertificateDer, DnsName};
use rustls::client::{ClientCredentialResolver, CredentialRequest};
use rustls::crypto::{
    CipherSuite, Credentials, CryptoProvider, Identity, MultipleCredentials, SelectedCredential,
    SignatureScheme,
};
use rustls::enums::{ApplicationProtocol, CertificateType, ProtocolVersion};
use rustls::error::{CertificateError, Error, PeerMisbehaved};
use rustls::server::{ClientHello, ServerCredentialResolver, ServerNameResolver};
use rustls::{
    ClientConfig, Connection, DistinguishedName, RootCertStore, ServerConfig, SupportedCipherSuite,
    VecInput,
};
use rustls_test::{
    ClientConfigExt, ErrorFromPeer, HandshakeBuffers, KeyType, MockClientVerifier, MultiTest,
    ServerCheckCertResolve, certificate_error_expecting_name, make_client_config,
    make_pair_for_arc_configs, make_pair_for_configs, make_server_config,
    make_server_config_with_client_verifier, make_server_config_with_mandatory_client_auth,
    provider_with_one_suite, server_name, transfer, webpki_client_verifier_builder,
};

use super::{provider, provider_is_aws_lc_rs};

#[test]
fn server_cert_resolve_with_sni() {
    let provider = provider::DEFAULT_PROVIDER;
    for kt in KeyType::all_for_provider(&provider) {
        let client_config = Arc::new(make_client_config(*kt, &provider));
        let mut server_config = make_server_config(*kt, &provider);

        server_config.cert_resolver = Arc::new(ServerCheckCertResolve {
            expected_sni: Some(DnsName::try_from("the.value.from.sni").unwrap()),
            ..Default::default()
        });

        let mut buf = HandshakeBuffers::default();
        let mut client = client_config
            .connect(server_name("the.value.from.sni"))
            .build(&mut buf.client_output)
            .unwrap();
        let mut server = Connection::new(Arc::new(server_config)).unwrap();

        let err = buf.handshake_until_error(&mut client, &mut server);
        assert_eq!(
            err.err(),
            Some(ErrorFromPeer::Server(Error::NoSuitableCertificate))
        );
    }
}

#[test]
fn server_cert_resolve_with_alpn() {
    let provider = provider::DEFAULT_PROVIDER;
    for kt in KeyType::all_for_provider(&provider) {
        let mut client_config = make_client_config(*kt, &provider);
        client_config.alpn_protocols = vec![
            ApplicationProtocol::from(b"foo"),
            ApplicationProtocol::from(b"bar"),
        ];

        let mut server_config = make_server_config(*kt, &provider);
        server_config.cert_resolver = Arc::new(ServerCheckCertResolve {
            expected_alpn: Some(vec![b"foo".to_vec(), b"bar".to_vec()]),
            ..Default::default()
        });

        let mut buf = HandshakeBuffers::default();
        let mut client = Arc::new(client_config)
            .connect(server_name("sni-value"))
            .build(&mut buf.client_output)
            .unwrap();

        let mut server = Connection::new(Arc::new(server_config)).unwrap();
        let err = buf.handshake_until_error(&mut client, &mut server);
        assert_eq!(
            err.err(),
            Some(ErrorFromPeer::Server(Error::NoSuitableCertificate))
        );
    }
}

#[test]
fn server_cert_resolve_with_named_groups() {
    let provider = provider::DEFAULT_PROVIDER;
    for kt in KeyType::all_for_provider(&provider) {
        let client_config = make_client_config(*kt, &provider);

        let mut server_config = make_server_config(*kt, &provider);
        server_config.cert_resolver = Arc::new(ServerCheckCertResolve {
            expected_named_groups: Some(
                provider
                    .kx_groups
                    .iter()
                    .map(|kx| kx.name())
                    .collect(),
            ),
            ..Default::default()
        });

        let (mut client, mut server, mut buf) = make_pair_for_configs(client_config, server_config);
        let err = buf.handshake_until_error(&mut client, &mut server);
        assert_eq!(
            err.err(),
            Some(ErrorFromPeer::Server(Error::NoSuitableCertificate))
        );
    }
}

#[test]
fn client_trims_terminating_dot() {
    let provider = provider::DEFAULT_PROVIDER;
    for kt in KeyType::all_for_provider(&provider) {
        let client_config = Arc::new(make_client_config(*kt, &provider));
        let mut server_config = make_server_config(*kt, &provider);

        server_config.cert_resolver = Arc::new(ServerCheckCertResolve {
            expected_sni: Some(DnsName::try_from("some-host.com").unwrap()),
            ..Default::default()
        });

        let mut buf = HandshakeBuffers::default();
        let mut client = client_config
            .connect(server_name("some-host.com."))
            .build(&mut buf.client_output)
            .unwrap();
        let mut server = Connection::new(Arc::new(server_config)).unwrap();

        let err = buf.handshake_until_error(&mut client, &mut server);
        assert_eq!(
            err.err(),
            Some(ErrorFromPeer::Server(Error::NoSuitableCertificate))
        );
    }
}

fn check_sigalgs_reduced_by_ciphersuite(
    kt: KeyType,
    suite: CipherSuite,
    expected_sigalgs: Vec<SignatureScheme>,
) {
    let client_config = ClientConfig::builder(
        provider_with_one_suite(&provider::DEFAULT_PROVIDER, find_suite(suite)).into(),
    )
    .finish(kt);

    let mut server_config = make_server_config(kt, &provider::DEFAULT_PROVIDER);

    server_config.cert_resolver = Arc::new(ServerCheckCertResolve {
        expected_sigalgs: Some(expected_sigalgs),
        expected_cipher_suites: Some(vec![suite, CipherSuite::TLS_EMPTY_RENEGOTIATION_INFO_SCSV]),
        ..Default::default()
    });

    let mut buf = HandshakeBuffers::default();
    let mut client = Arc::new(client_config)
        .connect(server_name("localhost"))
        .build(&mut buf.client_output)
        .unwrap();
    let mut server = Connection::new(Arc::new(server_config)).unwrap();

    let err = buf.handshake_until_error(&mut client, &mut server);
    assert_eq!(
        Some(ErrorFromPeer::Server(Error::NoSuitableCertificate)),
        err.err()
    );
}

fn find_suite(suite: CipherSuite) -> SupportedCipherSuite {
    if let Some(found) = provider::ALL_TLS12_CIPHER_SUITES
        .iter()
        .find(|cs| cs.common.suite == suite)
    {
        return SupportedCipherSuite::Tls12(found);
    }

    if let Some(found) = provider::ALL_TLS13_CIPHER_SUITES
        .iter()
        .find(|cs| cs.common.suite == suite)
    {
        return SupportedCipherSuite::Tls13(found);
    }

    panic!("find_suite given unsupported suite {suite:?}");
}

#[test]
fn server_cert_resolve_reduces_sigalgs_for_rsa_ciphersuite() {
    check_sigalgs_reduced_by_ciphersuite(
        KeyType::Rsa2048,
        CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
        vec![
            SignatureScheme::RSA_PSS_SHA512,
            SignatureScheme::RSA_PSS_SHA384,
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::RSA_PKCS1_SHA512,
            SignatureScheme::RSA_PKCS1_SHA384,
            SignatureScheme::RSA_PKCS1_SHA256,
        ],
    );
}

#[test]
fn server_cert_resolve_reduces_sigalgs_for_ecdsa_ciphersuite() {
    check_sigalgs_reduced_by_ciphersuite(
        KeyType::EcdsaP256,
        CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
        if provider_is_aws_lc_rs() {
            vec![
                SignatureScheme::ECDSA_NISTP384_SHA384,
                SignatureScheme::ECDSA_NISTP256_SHA256,
                SignatureScheme::ECDSA_NISTP521_SHA512,
                SignatureScheme::ED25519,
            ]
        } else {
            vec![
                SignatureScheme::ECDSA_NISTP384_SHA384,
                SignatureScheme::ECDSA_NISTP256_SHA256,
                SignatureScheme::ED25519,
            ]
        },
    );
}

#[test]
fn client_with_sni_disabled_does_not_send_sni() {
    for (client_config, server_config, _) in MultiTest::new(provider::DEFAULT_PROVIDER) {
        let mut server_config = Arc::unwrap_or_clone(server_config);
        server_config.cert_resolver = Arc::new(ServerCheckNoSni {});
        let server_config = Arc::new(server_config);

        let mut client_config = Arc::unwrap_or_clone(client_config);
        client_config.enable_sni = false;

        let mut buf = HandshakeBuffers::default();
        let mut client = Arc::new(client_config)
            .connect(server_name("value-not-sent"))
            .build(&mut buf.client_output)
            .unwrap();

        let mut server = Connection::new(server_config).unwrap();
        let err = buf.handshake_until_error(&mut client, &mut server);
        dbg!(&err);
        assert_eq!(
            err.err(),
            Some(ErrorFromPeer::Server(Error::NoSuitableCertificate))
        );
    }
}

#[derive(Debug)]
struct ServerCheckNoSni {}

impl ServerCredentialResolver for ServerCheckNoSni {
    fn resolve(&self, client_hello: &ClientHello<'_>) -> Result<SelectedCredential, Error> {
        // We expect the client to not send SNI.
        assert!(client_hello.server_name().is_none());
        Err(Error::NoSuitableCertificate)
    }
}

#[derive(Debug)]
struct ClientCheckCertResolve {
    query_count: AtomicUsize,
    expect_queries: usize,
    expect_root_hint_subjects: Vec<DistinguishedName>,
    expect_sigschemes: Vec<SignatureScheme>,
}

impl ClientCheckCertResolve {
    fn new(
        expect_queries: usize,
        expect_root_hint_subjects: Vec<DistinguishedName>,
        expect_sigschemes: Vec<SignatureScheme>,
    ) -> Self {
        Self {
            query_count: AtomicUsize::new(0),
            expect_queries,
            expect_root_hint_subjects,
            expect_sigschemes,
        }
    }
}

impl Drop for ClientCheckCertResolve {
    fn drop(&mut self) {
        if !std::thread::panicking() {
            let count = self.query_count.load(Ordering::SeqCst);
            assert_eq!(count, self.expect_queries);
        }
    }
}

impl ClientCredentialResolver for ClientCheckCertResolve {
    fn resolve(&self, request: &CredentialRequest<'_>) -> Option<SelectedCredential> {
        self.query_count
            .fetch_add(1, Ordering::SeqCst);

        if request.signature_schemes().is_empty() {
            panic!("no signature schemes shared by server");
        }

        assert_eq!(request.signature_schemes(), self.expect_sigschemes);
        assert_eq!(
            request.root_hint_subjects(),
            &self.expect_root_hint_subjects
        );

        None
    }

    fn supported_certificate_types(&self) -> &'static [CertificateType] {
        &[CertificateType::X509]
    }

    fn hash_config(&self, _: &mut dyn Hasher) {}
}

fn test_client_cert_resolve(
    key_type: KeyType,
    server_config: Arc<ServerConfig>,
    expected_root_hint_subjects: Vec<DistinguishedName>,
) {
    for (version, version_provider) in [
        (ProtocolVersion::TLSv1_3, &provider::DEFAULT_TLS13_PROVIDER),
        (ProtocolVersion::TLSv1_2, &provider::DEFAULT_TLS12_PROVIDER),
    ] {
        println!("{version:?} {key_type:?}:");

        let client_config = ClientConfig::builder(version_provider.clone().into())
            .add_root_certs(key_type)
            .with_client_credential_resolver(Arc::new(ClientCheckCertResolve::new(
                1,
                expected_root_hint_subjects.clone(),
                default_signature_schemes(version),
            )))
            .unwrap();

        let (mut client, mut server, mut buf) =
            make_pair_for_arc_configs(&Arc::new(client_config), &server_config);

        assert_eq!(
            buf.handshake_until_error(&mut client, &mut server),
            Err(ErrorFromPeer::Server(Error::PeerMisbehaved(
                PeerMisbehaved::NoCertificatesPresented
            )))
        );
    }
}

fn default_signature_schemes(version: ProtocolVersion) -> Vec<SignatureScheme> {
    let mut v = vec![];

    v.extend_from_slice(&[
        SignatureScheme::ECDSA_NISTP384_SHA384,
        SignatureScheme::ECDSA_NISTP256_SHA256,
        SignatureScheme::ED25519,
        SignatureScheme::RSA_PSS_SHA512,
        SignatureScheme::RSA_PSS_SHA384,
        SignatureScheme::RSA_PSS_SHA256,
    ]);

    if provider_is_aws_lc_rs() {
        v.insert(2, SignatureScheme::ECDSA_NISTP521_SHA512);
    }

    if version == ProtocolVersion::TLSv1_2 {
        v.extend_from_slice(&[
            SignatureScheme::RSA_PKCS1_SHA512,
            SignatureScheme::RSA_PKCS1_SHA384,
            SignatureScheme::RSA_PKCS1_SHA256,
        ]);
    } else if provider_is_aws_lc_rs() {
        v.extend_from_slice(&[
            SignatureScheme::ML_DSA_44,
            SignatureScheme::ML_DSA_65,
            SignatureScheme::ML_DSA_87,
        ]);
    }

    v
}

#[test]
fn client_cert_resolve_default() {
    // Test that in the default configuration that a client cert resolver gets the expected
    // CA subject hints, and supported signature algorithms.
    let provider = provider::DEFAULT_PROVIDER;
    for key_type in KeyType::all_for_provider(&provider) {
        let server_config = Arc::new(make_server_config_with_mandatory_client_auth(
            *key_type, &provider,
        ));

        // In a default configuration we expect that the verifier's trust anchors are used
        // for the hint subjects.
        let expected_root_hint_subjects = vec![key_type.ca_distinguished_name()];

        test_client_cert_resolve(*key_type, server_config, expected_root_hint_subjects);
    }
}

#[test]
fn client_cert_resolve_server_no_hints() {
    // Test that a server can provide no hints and the client cert resolver gets the expected
    // arguments.
    let provider = provider::DEFAULT_PROVIDER;
    for key_type in KeyType::all_for_provider(&provider) {
        // Build a verifier with no hint subjects.
        let verifier = webpki_client_verifier_builder(key_type.client_root_store(), &provider)
            .clear_root_hint_subjects();
        let server_config = make_server_config_with_client_verifier(*key_type, verifier, &provider);
        let expected_root_hint_subjects = Vec::default(); // no hints expected.
        test_client_cert_resolve(*key_type, server_config.into(), expected_root_hint_subjects);
    }
}

#[test]
fn client_cert_resolve_server_added_hint() {
    // Test that a server can add an extra subject above/beyond those found in its trust store
    // and the client cert resolver gets the expected arguments.
    let provider = provider::DEFAULT_PROVIDER;
    let extra_name = DistinguishedName::from(
        b"0\x1a1\x180\x16\x06\x03U\x04\x03\x0c\x0fponyland IDK CA".to_vec(),
    );
    for key_type in KeyType::all_for_provider(&provider) {
        let expected_hint_subjects = vec![key_type.ca_distinguished_name(), extra_name.clone()];
        // Create a verifier that adds the extra_name as a hint subject in addition to the ones
        // from the root cert store.
        let verifier = webpki_client_verifier_builder(key_type.client_root_store(), &provider)
            .add_root_hint_subjects([extra_name.clone()]);
        let server_config = make_server_config_with_client_verifier(*key_type, verifier, &provider);
        test_client_cert_resolve(*key_type, server_config.into(), expected_hint_subjects);
    }
}

#[test]
fn server_exposes_offered_sni_even_if_resolver_fails() {
    let resolver = Arc::new(ServerNameResolver::new());

    for (client_config, server_config, _) in MultiTest::new(provider::DEFAULT_PROVIDER) {
        let mut server_config = Arc::unwrap_or_clone(server_config);
        server_config.cert_resolver = resolver.clone();
        let server_config = Arc::new(server_config);

        let mut server = Connection::new(server_config).unwrap();
        let mut client_output = Vec::new();
        let mut server_output = Vec::new();
        let _client = client_config
            .connect(server_name("thisdoesNOTexist.com"))
            .build(&mut client_output)
            .unwrap();

        let mut server_input = VecInput::default();
        assert_eq!(None, server.side().server_name());
        transfer(&mut client_output, &mut server_input);
        assert_eq!(
            server
                .read_tls(&mut server_input, &mut server_output)
                .handle_all(&mut Vec::new())
                .unwrap_err(),
            Error::NoSuitableCertificate,
        );
        assert_eq!(
            Some(&DnsName::try_from("thisdoesnotexist.com").unwrap()),
            server.side().server_name()
        );
    }
}

#[test]
fn sni_resolver_works() {
    let kt = KeyType::default();
    let provider = provider::DEFAULT_PROVIDER;
    let mut resolver = ServerNameResolver::new();
    let signing_key = kt.load_key(&provider);
    resolver
        .add(
            DnsName::try_from("localhost").unwrap(),
            Credentials::new(kt.identity(), signing_key).expect("keys match"),
        )
        .unwrap();

    let mut server_config = make_server_config(kt, &provider);
    server_config.cert_resolver = Arc::new(resolver);
    let server_config = Arc::new(server_config);

    let mut server1 = Connection::new(server_config.clone()).unwrap();
    let mut buf = HandshakeBuffers::default();
    let mut client1 = Arc::new(make_client_config(kt, &provider))
        .connect(server_name("localhost"))
        .build(&mut buf.client_output)
        .unwrap();
    buf.handshake(&mut client1, &mut server1);

    let mut server2 = Connection::new(server_config).unwrap();
    let mut buf = HandshakeBuffers::default();
    let mut client2 = Arc::new(make_client_config(kt, &provider))
        .connect(server_name("notlocalhost"))
        .build(&mut buf.client_output)
        .unwrap();
    let err = buf.handshake_until_error(&mut client2, &mut server2);
    assert_eq!(
        err,
        Err(ErrorFromPeer::Server(Error::NoSuitableCertificate))
    );
}

#[test]
fn sni_resolver_rejects_wrong_names() {
    let kt = KeyType::default();
    let mut resolver = ServerNameResolver::new();

    assert_eq!(
        Ok(()),
        resolver.add(
            DnsName::try_from("localhost").unwrap(),
            Credentials::new(kt.identity(), kt.load_key(&provider::DEFAULT_PROVIDER))
                .expect("keys match")
        )
    );
    assert_eq!(
        Err(Error::InvalidCertificate(certificate_error_expecting_name(
            "not-localhost"
        ))),
        resolver.add(
            DnsName::try_from("not-localhost").unwrap(),
            Credentials::new(kt.identity(), kt.load_key(&provider::DEFAULT_PROVIDER))
                .expect("keys match")
        )
    );
}

#[test]
fn sni_resolver_lower_cases_configured_names() {
    let kt = KeyType::default();
    let provider = provider::DEFAULT_PROVIDER;
    let mut resolver = ServerNameResolver::new();
    let signing_key = kt.load_key(&provider);

    assert_eq!(
        Ok(()),
        resolver.add(
            DnsName::try_from("LOCALHOST").unwrap(),
            Credentials::new(kt.identity(), signing_key).expect("keys match")
        )
    );

    let mut server_config = make_server_config(kt, &provider);
    server_config.cert_resolver = Arc::new(resolver);
    let server_config = Arc::new(server_config);

    let mut server1 = Connection::new(server_config).unwrap();
    let mut buf = HandshakeBuffers::default();
    let mut client1 = Arc::new(make_client_config(kt, &provider))
        .connect(server_name("localhost"))
        .build(&mut buf.client_output)
        .unwrap();
    buf.handshake(&mut client1, &mut server1);
}

#[test]
fn sni_resolver_lower_cases_queried_names() {
    // actually, the handshake parser does this, but the effect is the same.
    let kt = KeyType::default();
    let provider = provider::DEFAULT_PROVIDER;
    let mut resolver = ServerNameResolver::new();
    let signing_key = kt.load_key(&provider);

    assert_eq!(
        Ok(()),
        resolver.add(
            DnsName::try_from("localhost").unwrap(),
            Credentials::new(kt.identity(), signing_key).expect("keys match")
        )
    );

    let mut server_config = make_server_config(kt, &provider);
    server_config.cert_resolver = Arc::new(resolver);
    let server_config = Arc::new(server_config);

    let mut server1 = Connection::new(server_config).unwrap();
    let mut buf = HandshakeBuffers::default();
    let mut client1 = Arc::new(make_client_config(kt, &provider))
        .connect(server_name("LOCALHOST"))
        .build(&mut buf.client_output)
        .unwrap();
    buf.handshake(&mut client1, &mut server1);
}

#[test]
fn sni_resolver_rejects_bad_certs() {
    let kt = KeyType::default();
    let mut resolver = ServerNameResolver::new();

    let bad_chain =
        Arc::from(Identity::from_cert_chain(vec![CertificateDer::from(vec![0xa0])]).unwrap());
    assert_eq!(
        Err(Error::InvalidCertificate(CertificateError::BadEncoding)),
        resolver.add(
            DnsName::try_from("localhost").unwrap(),
            Credentials::new_unchecked(bad_chain, kt.load_key(&provider::DEFAULT_PROVIDER))
        )
    );
}

// --- Multiple client identities -------------------------------------------

/// Credentials for `kt`'s client certificate.
fn client_credentials(kt: KeyType, provider: &CryptoProvider) -> Credentials {
    Credentials::new(kt.client_identity(), kt.load_client_key(provider)).unwrap()
}

/// A server which requires client auth, trusting only `kt`'s CA, for `version`.
fn mandatory_client_auth_server(kt: KeyType, version: ProtocolVersion) -> Arc<ServerConfig> {
    Arc::new(make_server_config_with_mandatory_client_auth(
        kt,
        &provider_for(version),
    ))
}

/// The single-version provider used to force a particular protocol version.
fn provider_for(version: ProtocolVersion) -> CryptoProvider {
    match version {
        ProtocolVersion::TLSv1_3 => provider::DEFAULT_TLS13_PROVIDER,
        _ => provider::DEFAULT_TLS12_PROVIDER,
    }
}

/// Handshake `client_config` against `server_config`, returning the server's
/// view of the authenticated client identity.
fn handshake_identity(
    client_config: Arc<ClientConfig>,
    server_config: Arc<ServerConfig>,
) -> Result<Identity<'static>, ErrorFromPeer> {
    let (mut client, mut server, mut buf) =
        make_pair_for_arc_configs(&client_config, &server_config);
    buf.handshake_until_error(&mut client, &mut server)?;
    Ok(server
        .peer_identity()
        .expect("client authenticated")
        .identity()
        .clone())
}

fn multiple_credentials(
    credentials: impl IntoIterator<Item = Credentials>,
) -> Arc<MultipleCredentials> {
    Arc::new(credentials.into_iter().collect())
}

fn client_config_with(
    provider: &CryptoProvider,
    root_key_types: &[KeyType],
    resolver: Arc<MultipleCredentials>,
) -> Arc<ClientConfig> {
    let mut root_store = RootCertStore::empty();
    for key_type in root_key_types {
        root_store
            .add(key_type.ca_cert().to_owned())
            .unwrap();
    }

    Arc::new(
        ClientConfig::builder(provider.clone().into())
            .with_root_certificates(root_store)
            .with_client_credential_resolver(resolver)
            .unwrap(),
    )
}

#[test]
fn multiple_credentials_prefers_first_matching_identity() {
    for version in [ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_2] {
        let provider = provider_for(version);

        // A server which accepts any client certificate (the mock verifier
        // does not check roots), so both candidate identities are usable.  It
        // sends no issuer hints, so neither identity is filtered out by them.
        let mut verifier = MockClientVerifier::new(|| Ok(()), KeyType::Rsa2048, &provider);
        verifier.subjects = Arc::from([]);
        let server_config = Arc::new(
            ServerConfig::builder(provider.clone().into())
                .with_client_cert_verifier(Arc::new(verifier))
                .with_single_cert(KeyType::Rsa2048.identity(), KeyType::Rsa2048.key())
                .unwrap(),
        );

        for (first, second) in [
            (KeyType::Rsa2048, KeyType::EcdsaP256),
            (KeyType::EcdsaP256, KeyType::Rsa2048),
        ] {
            let resolver = multiple_credentials([
                client_credentials(first, &provider),
                client_credentials(second, &provider),
            ]);
            let client_config =
                client_config_with(&provider, &[KeyType::Rsa2048, KeyType::EcdsaP256], resolver);

            let used = handshake_identity(client_config, server_config.clone()).unwrap();
            assert_eq!(used, *first.client_identity());
        }
    }
}

#[test]
fn multiple_credentials_skips_identity_with_unacceptable_issuer() {
    let provider = provider::DEFAULT_PROVIDER;

    for version in [ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_2] {
        // The server trusts only `rsa-2048`'s CA and hints its subject.  The
        // preferred identity is issued by a different CA, so it must be
        // skipped in favour of the matching one.
        let server_key_type = KeyType::Rsa2048;
        let resolver = multiple_credentials([
            client_credentials(KeyType::Ed25519, &provider),
            client_credentials(server_key_type, &provider),
        ]);

        let client_config = client_config_with(&provider, &[server_key_type], resolver);
        let server_config = mandatory_client_auth_server(server_key_type, version);
        let used = handshake_identity(client_config, server_config).unwrap();
        assert_eq!(used, *server_key_type.client_identity());
    }
}

#[test]
fn multiple_credentials_with_no_matching_identity_sends_nothing() {
    let provider = provider::DEFAULT_PROVIDER;

    for version in [ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_2] {
        // The server trusts only `rsa-2048`'s CA; the client only has an
        // `eddsa` identity.  Selection must not relax the issuer hints, so the
        // handshake proceeds without a client certificate and the server --
        // requiring auth -- rejects it with the usual error.
        let server_key_type = KeyType::Rsa2048;
        let resolver = multiple_credentials([client_credentials(KeyType::Ed25519, &provider)]);

        let client_config = client_config_with(&provider, &[server_key_type], resolver);
        let server_config = mandatory_client_auth_server(server_key_type, version);
        assert_eq!(
            handshake_identity(client_config, server_config),
            Err(ErrorFromPeer::Server(Error::PeerMisbehaved(
                PeerMisbehaved::NoCertificatesPresented
            )))
        );
    }
}

#[test]
fn multiple_credentials_with_no_hints_uses_first_identity() {
    for version in [ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_2] {
        let provider = provider_for(version);

        // A server which accepts any client certificate signed by `rsa-2048`'s
        // CA, but sends no `certificate_authorities` hints.  An empty hint list
        // means "send whatever you have", so the preferred identity is used.
        let server_key_type = KeyType::Rsa2048;
        let server_config = Arc::new(make_server_config_with_client_verifier(
            server_key_type,
            webpki_client_verifier_builder(server_key_type.client_root_store(), &provider)
                .clear_root_hint_subjects(),
            &provider,
        ));

        let resolver = multiple_credentials([client_credentials(server_key_type, &provider)]);
        let client_config = client_config_with(&provider, &[server_key_type], resolver);

        let used = handshake_identity(client_config, server_config).unwrap();
        assert_eq!(used, *server_key_type.client_identity());
    }
}

#[test]
fn multiple_credentials_selects_per_connection() {
    let provider = provider::DEFAULT_PROVIDER;

    for version in [ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_2] {
        // A single configuration holding two identities...
        let client_config = client_config_with(
            &provider,
            &[KeyType::Rsa2048, KeyType::EcdsaP256],
            multiple_credentials([
                client_credentials(KeyType::Rsa2048, &provider),
                client_credentials(KeyType::EcdsaP256, &provider),
            ]),
        );

        // ...connects to a server that wants RSA-issued certs, then to one
        // that wants ECDSA-issued certs.  Each connection picks its own.
        let used_rsa = handshake_identity(
            client_config.clone(),
            mandatory_client_auth_server(KeyType::Rsa2048, version),
        )
        .unwrap();
        assert_eq!(used_rsa, *KeyType::Rsa2048.client_identity());

        let used_ecdsa = handshake_identity(
            client_config,
            mandatory_client_auth_server(KeyType::EcdsaP256, version),
        )
        .unwrap();
        assert_eq!(used_ecdsa, *KeyType::EcdsaP256.client_identity());
    }
}

#[test]
fn multiple_credentials_parallel_connections_keep_their_own_selection() {
    let provider = provider::DEFAULT_PROVIDER;

    for version in [ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_2] {
        let client_config = client_config_with(
            &provider,
            &[KeyType::Rsa2048, KeyType::EcdsaP256],
            multiple_credentials([
                client_credentials(KeyType::Rsa2048, &provider),
                client_credentials(KeyType::EcdsaP256, &provider),
            ]),
        );

        // Start both connections before either has completed its handshake.
        let rsa_server = mandatory_client_auth_server(KeyType::Rsa2048, version);
        let ecdsa_server = mandatory_client_auth_server(KeyType::EcdsaP256, version);
        let (mut rsa_client, mut rsa_server, mut rsa_buf) =
            make_pair_for_arc_configs(&client_config, &rsa_server);
        let (mut ecdsa_client, mut ecdsa_server, mut ecdsa_buf) =
            make_pair_for_arc_configs(&client_config, &ecdsa_server);

        // Interleave the handshakes: alternate which connection makes progress.
        loop {
            let rsa_done = !rsa_client.is_handshaking() && !rsa_server.is_handshaking();
            let ecdsa_done = !ecdsa_client.is_handshaking() && !ecdsa_server.is_handshaking();
            if rsa_done && ecdsa_done {
                break;
            }

            if !rsa_done {
                rsa_buf
                    .handshake_until_error(&mut rsa_client, &mut rsa_server)
                    .unwrap();
            }
            if !ecdsa_done {
                ecdsa_buf
                    .handshake_until_error(&mut ecdsa_client, &mut ecdsa_server)
                    .unwrap();
            }
        }

        assert_eq!(
            rsa_server
                .peer_identity()
                .unwrap()
                .identity(),
            &*KeyType::Rsa2048.client_identity()
        );
        assert_eq!(
            ecdsa_server
                .peer_identity()
                .unwrap()
                .identity(),
            &*KeyType::EcdsaP256.client_identity()
        );
    }
}

#[test]
fn multiple_credentials_skips_identity_whose_key_cannot_meet_the_signature_schemes() {
    for version in [ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_2] {
        let provider = provider_for(version);

        // A server that requires client auth and accepts only ED25519
        // signatures.  The preferred identity is an RSA certificate, whose key
        // cannot produce an ED25519 signature; only the second (Ed25519)
        // identity can, so it is chosen even though it is listed later.
        let server_key_type = KeyType::Rsa2048;
        let mut verifier = MockClientVerifier::new(|| Ok(()), server_key_type, &provider);
        verifier.offered_schemes = Some(vec![SignatureScheme::ED25519]);
        // Send no issuer hints, so that only the signature schemes decide which
        // identity can be used.
        verifier.subjects = Arc::from([]);
        let server_config = Arc::new(
            ServerConfig::builder(provider.clone().into())
                .with_client_cert_verifier(Arc::new(verifier))
                .with_single_cert(server_key_type.identity(), server_key_type.key())
                .unwrap(),
        );

        let resolver = multiple_credentials([
            client_credentials(KeyType::Rsa2048, &provider),
            client_credentials(KeyType::Ed25519, &provider),
        ]);
        let client_config =
            client_config_with(&provider, &[KeyType::Rsa2048, KeyType::Ed25519], resolver);

        let used = handshake_identity(client_config, server_config).unwrap();
        assert_eq!(used, *KeyType::Ed25519.client_identity());
    }
}

#[test]
fn multiple_credentials_empty_sends_nothing() {
    let provider = provider::DEFAULT_PROVIDER;

    // An empty resolver offers no certificate types, and so does not even
    // enable client auth in the transcript; connecting to a server that
    // requires client auth fails the same way as `with_no_client_auth()`.
    let resolver = Arc::new(MultipleCredentials::new());
    assert!(
        resolver
            .supported_certificate_types()
            .is_empty()
    );

    for version in [ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_2] {
        let client_config = client_config_with(&provider, &[KeyType::Rsa2048], resolver.clone());

        let server_config = mandatory_client_auth_server(KeyType::Rsa2048, version);
        assert_eq!(
            handshake_identity(client_config, server_config),
            Err(ErrorFromPeer::Server(Error::PeerMisbehaved(
                PeerMisbehaved::NoCertificatesPresented
            )))
        );
    }
}

#[test]
fn multiple_credentials_supported_certificate_types_are_the_union() {
    let provider = provider::DEFAULT_PROVIDER;

    let x509 = client_credentials(KeyType::Rsa2048, &provider);
    let raw_public_key = Credentials::new_unchecked(
        Arc::new(Identity::RawPublicKey(KeyType::EcdsaP256.client_spki())),
        KeyType::EcdsaP256.load_client_key(&provider),
    );

    let mut resolver = MultipleCredentials::new();
    assert_eq!(resolver.supported_certificate_types(), &[]);

    resolver.add(x509);
    assert_eq!(
        resolver.supported_certificate_types(),
        &[CertificateType::X509]
    );

    resolver.add(raw_public_key);
    assert_eq!(
        resolver.supported_certificate_types(),
        &[CertificateType::X509, CertificateType::RawPublicKey]
    );
}
