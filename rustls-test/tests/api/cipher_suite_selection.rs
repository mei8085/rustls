//! Tests for the interaction between cipher suite selection and the
//! credentials, protocol version and key exchange groups a server actually has
//! available.
//!
//! A configured cipher suite is only negotiable when it also suits the
//! certificate's signing key and one of the key exchange groups that the
//! connection can use. `CipherSuiteSelector` implementations are only advisory:
//! they may not introduce a suite that the client did not offer, or that this
//! connection cannot use.

#![allow(clippy::disallowed_types, clippy::duplicate_mod)]

use core::fmt;

use rustls::crypto::CipherSuite;
use rustls::enums::ProtocolVersion;
use rustls::error::PeerIncompatible;
use rustls::server::{CipherSuiteSelector, PreferClientOrder, PreferServerOrder};
use rustls::{
    ClientConfig, ServerConfig, SupportedCipherSuite, Tls12CipherSuite, Tls13CipherSuite,
};
use rustls_test::{
    ClientConfigExt, ErrorFromPeer, KeyType, ServerConfigExt, make_client_config,
    make_pair_for_configs, provider_with_suites,
};

use super::provider;

fn tls12_suite(suite: CipherSuite) -> SupportedCipherSuite {
    let found = provider::ALL_TLS12_CIPHER_SUITES
        .iter()
        .find(|cs| cs.common.suite == suite)
        .expect("suite is provided");
    SupportedCipherSuite::Tls12(found)
}

fn tls13_suite(suite: CipherSuite) -> SupportedCipherSuite {
    let found = provider::ALL_TLS13_CIPHER_SUITES
        .iter()
        .find(|cs| cs.common.suite == suite)
        .expect("suite is provided");
    SupportedCipherSuite::Tls13(found)
}

/// A selector that always returns a fixed cipher suite, regardless of what the
/// client offered or what this connection can use.
#[derive(Clone, Copy)]
struct AlwaysSelect {
    suite: CipherSuite,
}

impl fmt::Debug for AlwaysSelect {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AlwaysSelect")
            .field("suite", &self.suite)
            .finish()
    }
}

macro_rules! always_select {
    ($tls12:ty, $tls13:ty) => {
        impl CipherSuiteSelector for AlwaysSelect {
            fn select_tls12_cipher_suite(
                &self,
                _client: &mut dyn Iterator<Item = &'static $tls12>,
                server: &[&'static $tls12],
            ) -> Option<&'static $tls12> {
                // Deliberately consult the server list, which may contain suites
                // the client never offered.
                server
                    .iter()
                    .find(|suite| suite.common.suite == self.suite)
                    .copied()
            }

            fn select_tls13_cipher_suite(
                &self,
                _client: &mut dyn Iterator<Item = &'static $tls13>,
                server: &[&'static $tls13],
            ) -> Option<&'static $tls13> {
                server
                    .iter()
                    .find(|suite| suite.common.suite == self.suite)
                    .copied()
            }
        }
    };
}

always_select!(Tls12CipherSuite, Tls13CipherSuite);

static SELECT_ECDSA_256: AlwaysSelect = AlwaysSelect {
    suite: CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
};
static SELECT_ECDSA_128: AlwaysSelect = AlwaysSelect {
    suite: CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
};
static SELECT_RSA_128: AlwaysSelect = AlwaysSelect {
    suite: CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
};
static SELECT_TLS13_128: AlwaysSelect = AlwaysSelect {
    suite: CipherSuite::TLS13_AES_128_GCM_SHA256,
};

/// A TLS 1.2 server honours a selector that names the suite the client offered:
/// the resulting handshake uses exactly that suite.
#[test]
fn tls12_selector_may_choose_an_offered_suite() {
    let offered = tls12_suite(CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384);
    let other = tls12_suite(CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256);

    let mut server_config = ServerConfig::builder(
        provider_with_suites(&provider::DEFAULT_TLS12_PROVIDER, &[offered, other]).into(),
    )
    .finish(KeyType::EcdsaP256);
    server_config.cipher_suite_selector = &SELECT_ECDSA_256;

    let client_config = ClientConfig::builder(
        provider_with_suites(&provider::DEFAULT_TLS12_PROVIDER, &[other, offered]).into(),
    )
    .finish(KeyType::EcdsaP256);

    let (mut client, mut server, mut buf) = make_pair_for_configs(client_config, server_config);
    buf.handshake(&mut client, &mut server);
    assert_eq!(server.protocol_version(), Some(ProtocolVersion::TLSv1_2));
    assert_eq!(
        server
            .negotiated_cipher_suite()
            .map(|s| s.suite()),
        Some(offered.suite())
    );
}

/// A TLS 1.2 server must not be overridden into a suite the client never
/// offered, even if the selector names it from the server list.
#[test]
fn tls12_selector_refuses_an_unoffered_suite() {
    let offered = tls12_suite(CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384);
    let unoffered = tls12_suite(CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256);

    let mut server_config = ServerConfig::builder(
        provider_with_suites(&provider::DEFAULT_TLS12_PROVIDER, &[offered, unoffered]).into(),
    )
    .finish(KeyType::EcdsaP256);
    server_config.cipher_suite_selector = &SELECT_ECDSA_128;

    let client_config = ClientConfig::builder(
        provider_with_suites(&provider::DEFAULT_TLS12_PROVIDER, &[offered]).into(),
    )
    .finish(KeyType::EcdsaP256);

    let (mut client, mut server, mut buf) = make_pair_for_configs(client_config, server_config);
    assert_eq!(
        buf.handshake_until_error(&mut client, &mut server)
            .err(),
        Some(ErrorFromPeer::Server(
            PeerIncompatible::NoCipherSuitesInCommon.into()
        ))
    );
}

/// A TLS 1.3 server must not be overridden into a suite the client never
/// offered either.
#[test]
fn tls13_selector_refuses_an_unoffered_suite() {
    let offered = tls13_suite(CipherSuite::TLS13_AES_256_GCM_SHA384);
    let unoffered = tls13_suite(CipherSuite::TLS13_AES_128_GCM_SHA256);

    let mut server_config = ServerConfig::builder(
        provider_with_suites(&provider::DEFAULT_TLS13_PROVIDER, &[offered, unoffered]).into(),
    )
    .finish(KeyType::EcdsaP256);
    server_config.cipher_suite_selector = &SELECT_TLS13_128;

    let client_config = ClientConfig::builder(
        provider_with_suites(&provider::DEFAULT_TLS13_PROVIDER, &[offered]).into(),
    )
    .finish(KeyType::EcdsaP256);

    let (mut client, mut server, mut buf) = make_pair_for_configs(client_config, server_config);
    assert_eq!(
        buf.handshake_until_error(&mut client, &mut server)
            .err(),
        Some(ErrorFromPeer::Server(
            PeerIncompatible::NoCipherSuitesInCommon.into()
        ))
    );
}

/// A selector cannot resurrect a TLS 1.2 suite that is offerable by neither
/// side, but when a legal combination exists the handshake still completes
/// using it in preference order.
#[test]
fn selector_falls_back_within_the_legal_combination() {
    let ecdsa = tls12_suite(CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256);
    let rsa = tls12_suite(CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256);

    // Server has an ECDSA certificate, so only the ECDSA suite is usable even
    // though both suites are configured.
    let mut server_config = ServerConfig::builder(
        provider_with_suites(&provider::DEFAULT_TLS12_PROVIDER, &[rsa, ecdsa]).into(),
    )
    .finish(KeyType::EcdsaP256);
    server_config.cipher_suite_selector = &PreferServerOrder;

    let client_config = ClientConfig::builder(
        provider_with_suites(&provider::DEFAULT_TLS12_PROVIDER, &[ecdsa, rsa]).into(),
    )
    .finish(KeyType::EcdsaP256);

    let (mut client, mut server, mut buf) = make_pair_for_configs(client_config, server_config);
    buf.handshake(&mut client, &mut server);
    assert_eq!(
        server
            .negotiated_cipher_suite()
            .map(|s| s.suite()),
        Some(ecdsa.suite())
    );
}

/// A selector that names a suite which does not fit the certificate's signing
/// key must be rejected, even if the client offered it: the offered set was
/// already narrowed to suites this certificate can sign for, so the selection
/// cannot widen it again.
#[test]
fn selector_refuses_a_suite_the_certificate_cannot_sign() {
    let ecdsa = tls12_suite(CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256);
    let rsa = tls12_suite(CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256);

    // ECDSA certificate, but the selector insists on the RSA suite that the
    // client also offered.
    let mut server_config = ServerConfig::builder(
        provider_with_suites(&provider::DEFAULT_TLS12_PROVIDER, &[rsa, ecdsa]).into(),
    )
    .finish(KeyType::EcdsaP256);
    server_config.cipher_suite_selector = &SELECT_RSA_128;

    let client_config = ClientConfig::builder(
        provider_with_suites(&provider::DEFAULT_TLS12_PROVIDER, &[rsa, ecdsa]).into(),
    )
    .finish(KeyType::EcdsaP256);

    let (mut client, mut server, mut buf) = make_pair_for_configs(client_config, server_config);
    assert_eq!(
        buf.handshake_until_error(&mut client, &mut server)
            .err(),
        Some(ErrorFromPeer::Server(
            PeerIncompatible::NoCipherSuitesInCommon.into()
        ))
    );
}

/// The default selectors (`PreferClientOrder`, `PreferServerOrder`) must agree
/// on what is negotiable: if the client's first choice is unusable for this
/// connection, both pick the first suite that is actually usable rather than
/// failing or escaping the offered set.
#[test]
fn default_selectors_respect_the_same_boundary() {
    let ecdsa = tls12_suite(CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384);
    let rsa = tls12_suite(CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384);

    for selector in [
        &PreferClientOrder as &dyn CipherSuiteSelector,
        &PreferServerOrder,
    ] {
        let client_config = ClientConfig::builder(
            provider_with_suites(&provider::DEFAULT_TLS12_PROVIDER, &[rsa, ecdsa]).into(),
        )
        .finish(KeyType::EcdsaP256);

        // Server order puts the usable ECDSA suite first; client order leads
        // with the unusable RSA suite, which must simply be skipped.
        let mut server_config = ServerConfig::builder(
            provider_with_suites(&provider::DEFAULT_TLS12_PROVIDER, &[ecdsa, rsa]).into(),
        )
        .finish(KeyType::EcdsaP256);
        server_config.cipher_suite_selector = selector;

        let (mut client, mut server, mut buf) = make_pair_for_configs(client_config, server_config);
        buf.handshake(&mut client, &mut server);
        assert_eq!(
            server
                .negotiated_cipher_suite()
                .map(|s| s.suite()),
            Some(ecdsa.suite())
        );
    }
}

/// A TLS 1.2-only server keeps refusing TLS 1.3 clients: disabling a version by
/// removing its suites must not be undone by a selector or a compatible
/// certificate.
#[test]
fn disabled_tls13_is_not_restored_by_selection() {
    let tls12 = tls12_suite(CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256);

    let mut server_config = ServerConfig::builder(
        provider_with_suites(&provider::DEFAULT_TLS12_PROVIDER, &[tls12]).into(),
    )
    .finish(KeyType::EcdsaP256);
    server_config.cipher_suite_selector = &PreferServerOrder;

    // A client that offers both versions still ends up on TLS 1.2.
    let client_config = make_client_config(KeyType::EcdsaP256, &provider::DEFAULT_PROVIDER);

    let (mut client, mut server, mut buf) = make_pair_for_configs(client_config, server_config);
    buf.handshake(&mut client, &mut server);
    assert_eq!(server.protocol_version(), Some(ProtocolVersion::TLSv1_2));
    assert_eq!(
        server
            .negotiated_cipher_suite()
            .map(|s| s.suite()),
        Some(tls12.suite())
    );
}

/// A TLS 1.3-only server with a client that only offers TLS 1.2 must be
/// rejected, and that rejection is not softened by any usable TLS 1.2 suite.
#[test]
fn disabled_tls12_is_not_restored_by_selection() {
    let tls13 = tls13_suite(CipherSuite::TLS13_AES_128_GCM_SHA256);

    let mut server_config = ServerConfig::builder(
        provider_with_suites(&provider::DEFAULT_TLS13_PROVIDER, &[tls13]).into(),
    )
    .finish(KeyType::EcdsaP256);
    server_config.cipher_suite_selector = &PreferServerOrder;

    let tls12_client = ClientConfig::builder(
        provider_with_suites(
            &provider::DEFAULT_TLS12_PROVIDER,
            &[tls12_suite(
                CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
            )],
        )
        .into(),
    )
    .finish(KeyType::EcdsaP256);

    let (mut client, mut server, mut buf) = make_pair_for_configs(tls12_client, server_config);
    assert_eq!(
        buf.handshake_until_error(&mut client, &mut server)
            .err(),
        Some(ErrorFromPeer::Server(
            PeerIncompatible::Tls12NotOfferedOrEnabled.into()
        ))
    );
}
