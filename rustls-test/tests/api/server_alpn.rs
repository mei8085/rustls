//! Integration tests for connection-level ALPN preferences on the server.
//!
//! A [`ServerConfig`] is normally shared by many connections, and its
//! `alpn_protocols` list fixes the server's preference order for all of them.  These
//! tests exercise the per-connection override: a connection may supply its own
//! preference order without mutating the shared configuration or changing what other
//! connections negotiate.  The allowed set of protocols stays the intersection of the
//! connection's configuration and the protocols offered by the peer; the preference
//! only reorders it.

#![allow(clippy::disallowed_types, clippy::duplicate_mod)]

use std::sync::Arc;

use rustls::client::Resumption;
use rustls::enums::{ApplicationProtocol, ProtocolVersion};
use rustls::error::Error;
use rustls::server::ServerHandshake;
use rustls::{ClientConfig, ClientSide, Connection, ServerConfig, ServerSide, Tcp};
use rustls_test::{
    ErrorFromPeer, HandshakeBuffers, KeyType, make_client_config, make_server_config, server_name,
};

use super::provider;

fn proto(bytes: &[u8]) -> ApplicationProtocol<'static> {
    ApplicationProtocol::from(bytes.to_vec())
}

/// Build a server connection that shares `server_config` but prefers `preference`.
fn server_with_preference(
    server_config: &Arc<ServerConfig>,
    preference: &[ApplicationProtocol<'static>],
) -> Connection<ServerSide, Tcp> {
    server_config
        .connection()
        .with_alpn_preference(preference.to_vec())
        .build()
        .unwrap()
}

/// Complete a handshake between `client` (over `client_config`) and a server using
/// `server_config` with the given connection-level `preference`.
fn handshake_with_preference(
    client_config: &Arc<ClientConfig>,
    server_config: &Arc<ServerConfig>,
    preference: &[ApplicationProtocol<'static>],
    buffered: &mut HandshakeBuffers,
) -> (Connection<ClientSide, Tcp>, Connection<ServerSide, Tcp>) {
    let client = client_config
        .connect(server_name("localhost"))
        .build(&mut buffered.client_output)
        .unwrap();
    let server = server_with_preference(server_config, preference);
    (client, server)
}

fn alpn_configs(
    provider: &rustls::crypto::CryptoProvider,
    configured: &[&[u8]],
    offered: &[&[u8]],
) -> (Arc<ClientConfig>, Arc<ServerConfig>) {
    let kt = KeyType::default();

    let mut server_config = make_server_config(kt, provider);
    server_config.alpn_protocols = configured
        .iter()
        .map(|p| proto(p))
        .collect();

    let mut client_config = make_client_config(kt, provider);
    client_config.alpn_protocols = offered
        .iter()
        .map(|p| proto(p))
        .collect();

    (Arc::new(client_config), Arc::new(server_config))
}

/// A per-connection preference changes the protocol chosen for that one connection,
/// but leaves the shared configuration and other connections untouched.
#[test]
fn connection_alpn_preference_is_local_to_one_connection() {
    let (client_config, server_config) = alpn_configs(
        &provider::DEFAULT_PROVIDER,
        &[b"h2", b"http/1.1"],
        &[b"h2", b"http/1.1"],
    );

    // Preferred connection chooses `http/1.1` even though `h2` is first in the config.
    let mut buffered = HandshakeBuffers::default();
    let (mut client, mut server) = handshake_with_preference(
        &client_config,
        &server_config,
        &[proto(b"http/1.1"), proto(b"h2")],
        &mut buffered,
    );
    buffered.handshake(&mut client, &mut server);
    assert_eq!(client.alpn_protocol(), Some(&ApplicationProtocol::Http11));
    assert_eq!(server.alpn_protocol(), Some(&ApplicationProtocol::Http11));

    // The configuration itself is unchanged.
    assert_eq!(
        server_config.alpn_protocols,
        vec![ApplicationProtocol::Http2, ApplicationProtocol::Http11]
    );

    // A later connection using the same shared configuration and no preference still
    // follows the configured server order.
    let mut buffered = HandshakeBuffers::default();
    let mut client = client_config
        .connect(server_name("localhost"))
        .build(&mut buffered.client_output)
        .unwrap();
    let mut server = Connection::new(server_config.clone()).unwrap();
    buffered.handshake(&mut client, &mut server);
    assert_eq!(client.alpn_protocol(), Some(&ApplicationProtocol::Http2));
    assert_eq!(server.alpn_protocol(), Some(&ApplicationProtocol::Http2));
}

/// The preference cannot widen the set of negotiable protocols: entries that are not
/// configured in [`ServerConfig::alpn_protocols`] are ignored.
#[test]
fn connection_alpn_preference_ignores_unconfigured_protocols() {
    // `http/1.1` is preferred but not configured, so only `h2` may be selected.
    let (client_config, server_config) =
        alpn_configs(&provider::DEFAULT_PROVIDER, &[b"h2"], &[b"http/1.1", b"h2"]);

    let mut buffered = HandshakeBuffers::default();
    let (mut client, mut server) = handshake_with_preference(
        &client_config,
        &server_config,
        &[proto(b"http/1.1")],
        &mut buffered,
    );
    buffered.handshake(&mut client, &mut server);
    assert_eq!(client.alpn_protocol(), Some(&ApplicationProtocol::Http2));
    assert_eq!(server.alpn_protocol(), Some(&ApplicationProtocol::Http2));

    // If the peer only offers the unconfigured protocol, nothing can be selected and
    // the existing failure behaviour is kept: no protocol is reported as selected.
    let (client_config, server_config) =
        alpn_configs(&provider::DEFAULT_PROVIDER, &[b"h2"], &[b"http/1.1"]);

    let mut buffered = HandshakeBuffers::default();
    let (mut client, mut server) = handshake_with_preference(
        &client_config,
        &server_config,
        &[proto(b"http/1.1"), proto(b"h2")],
        &mut buffered,
    );
    assert_eq!(
        buffered.handshake_until_error(&mut client, &mut server),
        Err(ErrorFromPeer::Server(Error::NoApplicationProtocol))
    );
    assert_eq!(client.alpn_protocol(), None);
    assert_eq!(server.alpn_protocol(), None);

    // A preference cannot enable ALPN where the configuration disables it: with no
    // configured protocols the handshake succeeds without any selected protocol.
    let (client_config, server_config) =
        alpn_configs(&provider::DEFAULT_PROVIDER, &[], &[b"h2", b"http/1.1"]);

    let mut buffered = HandshakeBuffers::default();
    let (mut client, mut server) = handshake_with_preference(
        &client_config,
        &server_config,
        &[proto(b"h2")],
        &mut buffered,
    );
    buffered.handshake(&mut client, &mut server);
    assert_eq!(client.alpn_protocol(), None);
    assert_eq!(server.alpn_protocol(), None);
}

/// The preference cannot select a protocol the peer did not offer: the remaining
/// configured protocols stay selectable in their configured order.
#[test]
fn connection_alpn_preference_falls_back_to_offered_protocols() {
    let (client_config, server_config) =
        alpn_configs(&provider::DEFAULT_PROVIDER, &[b"h2", b"http/1.1"], &[b"h2"]);

    let mut buffered = HandshakeBuffers::default();
    let (mut client, mut server) = handshake_with_preference(
        &client_config,
        &server_config,
        &[proto(b"http/1.1")],
        &mut buffered,
    );
    buffered.handshake(&mut client, &mut server);
    // `http/1.1` was preferred but not offered; `h2` remains selectable.
    assert_eq!(client.alpn_protocol(), Some(&ApplicationProtocol::Http2));
    assert_eq!(server.alpn_protocol(), Some(&ApplicationProtocol::Http2));

    // When the peer omits ALPN entirely, no success is exposed.
    let (client_config, server_config) =
        alpn_configs(&provider::DEFAULT_PROVIDER, &[b"h2", b"http/1.1"], &[]);

    let mut buffered = HandshakeBuffers::default();
    let (mut client, mut server) = handshake_with_preference(
        &client_config,
        &server_config,
        &[proto(b"http/1.1")],
        &mut buffered,
    );
    buffered.handshake(&mut client, &mut server);
    assert_eq!(client.alpn_protocol(), None);
    assert_eq!(server.alpn_protocol(), None);
}

/// The same preference produces the same application protocol conclusion in TLS 1.2
/// and TLS 1.3.
#[test]
fn connection_alpn_preference_is_consistent_across_versions() {
    let cases: [(&str, rustls::crypto::CryptoProvider, ProtocolVersion); 2] = [
        (
            "tls12",
            provider::DEFAULT_TLS12_PROVIDER,
            ProtocolVersion::TLSv1_2,
        ),
        (
            "tls13",
            provider::DEFAULT_TLS13_PROVIDER,
            ProtocolVersion::TLSv1_3,
        ),
    ];

    for (name, provider, expected_version) in cases {
        let (client_config, server_config) =
            alpn_configs(&provider, &[b"h2", b"http/1.1"], &[b"h2", b"http/1.1"]);

        let mut buffered = HandshakeBuffers::default();
        let (mut client, mut server) = handshake_with_preference(
            &client_config,
            &server_config,
            &[proto(b"http/1.1")],
            &mut buffered,
        );
        buffered.handshake(&mut client, &mut server);

        assert_eq!(
            server.protocol_version(),
            Some(expected_version),
            "{name}: unexpected version"
        );
        assert_eq!(
            client.protocol_version(),
            Some(expected_version),
            "{name}: unexpected version"
        );
        assert_eq!(
            server.alpn_protocol(),
            Some(&ApplicationProtocol::Http11),
            "{name}: server ALPN"
        );
        assert_eq!(
            client.alpn_protocol(),
            Some(&ApplicationProtocol::Http11),
            "{name}: client ALPN"
        );

        // Both versions agree with each other, and disagree with the config-order
        // result for the same inputs.
        let mut buffered = HandshakeBuffers::default();
        let (mut client, mut server) =
            handshake_with_preference(&client_config, &server_config, &[], &mut buffered);
        buffered.handshake(&mut client, &mut server);
        assert_eq!(
            server.alpn_protocol(),
            Some(&ApplicationProtocol::Http2),
            "{name}: default order"
        );
    }
}

/// The lazy accept path (`ServerHandshake::start()` / `Accepted`) supports the same
/// per-connection preference without touching the shared configuration.
#[test]
fn connection_alpn_preference_on_acceptor() {
    use rustls::{SliceInput, VecInput};

    let (client_config, server_config) = alpn_configs(
        &provider::DEFAULT_PROVIDER,
        &[b"h2", b"http/1.1"],
        &[b"h2", b"http/1.1"],
    );

    // Client first flight: the ClientHello.
    let mut client_output = Vec::new();
    let mut client = client_config
        .connect(server_name("localhost"))
        .build(&mut client_output)
        .unwrap();
    assert_eq!(client.alpn_protocol(), None);

    // The acceptor reads the ClientHello and is asked to prefer `http/1.1`.
    let mut acceptor_input = VecInput::default();
    acceptor_input
        .read(&mut client_output.as_slice())
        .unwrap();
    client_output.clear();

    let mut server_output = Vec::new();
    let ServerHandshake::Accepted(accepted) = ServerHandshake::start()
        .process(&mut acceptor_input, &mut server_output)
        .unwrap()
    else {
        panic!("expected an accepted ClientHello");
    };
    let server = accepted
        .choose_config_with_alpn(
            server_config.clone(),
            &[proto(b"http/1.1")],
            &mut server_output,
        )
        .unwrap();

    // Client receives the server flight, producing its second flight.
    client_output.clear();
    client
        .read_tls(&mut SliceInput::new(&mut server_output), &mut client_output)
        .handle_all(&mut Vec::new())
        .unwrap();

    // Server receives the client's second flight and completes.
    server_output.clear();
    let mut client_input = SliceInput::new(&mut client_output);
    let ServerHandshake::NeedsInput(server) = server else {
        panic!("expected the handshake to continue");
    };
    let server = server
        .process(&mut client_input, &mut server_output)
        .unwrap();

    let ServerHandshake::Complete(server) = server else {
        panic!("expected the handshake to complete");
    };
    assert_eq!(server.alpn_protocol(), Some(&ApplicationProtocol::Http11));
    // The client sees what the server sent: the server flight was produced before the
    // client's second flight, so drive the client once more to observe it.
    let mut client_output = Vec::new();
    client
        .read_tls(&mut SliceInput::new(&mut server_output), &mut client_output)
        .handle_all(&mut Vec::new())
        .unwrap();
    assert!(!client.is_handshaking());
    assert_eq!(client.alpn_protocol(), Some(&ApplicationProtocol::Http11));

    // A second connection over the same shared configuration, with no preference,
    // still follows the configured order.
    let mut buffered = HandshakeBuffers::default();
    let (mut client, mut server) =
        handshake_with_preference(&client_config, &server_config, &[], &mut buffered);
    buffered.handshake(&mut client, &mut server);
    assert_eq!(server.alpn_protocol(), Some(&ApplicationProtocol::Http2));
}

/// The QUIC server constructor supports the same per-connection preference, and QUIC
/// still requires that some application protocol is negotiated.
#[test]
fn connection_alpn_preference_for_quic() {
    use rustls::quic::{Quic, Version};

    let provider = provider::DEFAULT_TLS13_PROVIDER;
    let kt = KeyType::default();

    let mut server_config = make_server_config(kt, &provider);
    server_config.alpn_protocols = vec![proto(b"h3"), proto(b"http/1.1")];
    let server_config = Arc::new(server_config);

    // A preference that names only an unconfigured protocol leaves `h3` selectable.
    let mut client_config = make_client_config(kt, &provider);
    client_config.alpn_protocols = vec![proto(b"h3"), proto(b"http/1.1")];
    let client_config = Arc::new(client_config);

    let mut client = client_config
        .connect(server_name("localhost"))
        .build_quic(Version::V1, b"client params".to_vec())
        .unwrap();
    let mut server = Connection::new_quic_with_alpn(
        server_config.clone(),
        Version::V1,
        &[proto(b"http/1.1")],
        b"server params".to_vec(),
    )
    .unwrap();

    // Drive enough of the handshake for both sides to learn the selected protocol.
    for _ in 0..6 {
        quic_pump(&mut client, &mut server);
        quic_pump(&mut server, &mut client);
    }

    assert_eq!(client.alpn_protocol(), Some(&ApplicationProtocol::Http11));
    assert_eq!(server.alpn_protocol(), Some(&ApplicationProtocol::Http11));
    assert_eq!(
        server_config.alpn_protocols,
        vec![ApplicationProtocol::Http3, ApplicationProtocol::Http11]
    );

    // With no mutually supported protocol, QUIC fails to negotiate any application
    // protocol, exactly as before: no success is exposed on either side.  Here the
    // connection is configured with `h3` only, and the peer offers `http/1.1`.
    let mut strict_config = make_server_config(kt, &provider);
    strict_config.alpn_protocols = vec![proto(b"h3")];

    let mut client_config = make_client_config(kt, &provider);
    client_config.alpn_protocols = vec![proto(b"http/1.1")];
    let client_config = Arc::new(client_config);
    let mut client = client_config
        .connect(server_name("localhost"))
        .build_quic(Version::V1, b"client params".to_vec())
        .unwrap();
    let mut server = Connection::new_quic_with_alpn(
        Arc::new(strict_config),
        Version::V1,
        &[proto(b"http/1.1")],
        b"server params".to_vec(),
    )
    .unwrap();

    let mut client_events = Vec::new();
    for event in client.events() {
        client_events.push(event);
    }
    let mut failure = None;
    for event in client_events {
        let rustls::quic::QuicEvent::Message(mut m) = event else {
            continue;
        };
        let result = server.read_hs(
            &mut rustls::SliceInput::new(&mut m),
            rustls::quic::Space::Initial,
        );
        if let Err(err) = result {
            failure = Some(err);
            break;
        }
    }
    assert_eq!(failure, Some(Error::NoApplicationProtocol));
    assert_eq!(server.alpn_protocol(), None);
    assert_eq!(client.alpn_protocol(), None);

    fn quic_pump(
        sender: &mut Connection<impl rustls::SideData, Quic>,
        receiver: &mut Connection<impl rustls::SideData, Quic>,
    ) {
        let events = sender.events().collect::<Vec<_>>();
        for event in events {
            if let rustls::quic::QuicEvent::Message(mut m) = event {
                let space = rustls::quic::Space::Initial;
                let _ = receiver.read_hs(&mut rustls::SliceInput::new(&mut m), space);
            }
        }
    }
}

/// Settings for a resumed TLS 1.3 connection that may send early data.
fn early_data_configs() -> (Arc<ClientConfig>, Arc<ServerConfig>) {
    let provider = provider::DEFAULT_PROVIDER;
    let kt = KeyType::default();

    let mut server_config = make_server_config(kt, &provider);
    server_config.alpn_protocols = vec![proto(b"h2"), proto(b"http/1.1")];
    server_config.max_early_data_size = 1234;

    let mut client_config = make_client_config(kt, &provider);
    client_config.alpn_protocols = vec![proto(b"h2"), proto(b"http/1.1")];
    client_config.enable_early_data = true;
    client_config.resumption =
        Resumption::store(Arc::new(rustls::client::ClientSessionMemoryCache::new(8)));

    (Arc::new(client_config), Arc::new(server_config))
}

/// Changing the negotiated protocol on a resumed connection must not cause early data
/// sent under the previous protocol to be accepted as content of the new one.
#[test]
fn connection_alpn_preference_rejects_early_data_for_other_protocol() {
    let (client_config, server_config) = early_data_configs();

    // Warm up: full handshake selects `h2`, and the session is stored with that ALPN.
    let mut buffered = HandshakeBuffers::default();
    let (mut client, mut server) =
        handshake_with_preference(&client_config, &server_config, &[], &mut buffered);
    buffered.handshake(&mut client, &mut server);
    assert_eq!(server.alpn_protocol(), Some(&ApplicationProtocol::Http2));

    // Resume with a preference for `http/1.1`: the session's protocol differs from the
    // one now selected, so any early data must be rejected rather than treated as
    // `http/1.1` content.
    let mut buffered = HandshakeBuffers::default();
    let (mut client, mut server) = handshake_with_preference(
        &client_config,
        &server_config,
        &[proto(b"http/1.1")],
        &mut buffered,
    );
    assert!(client.early_data().is_some());
    let written = client
        .early_data()
        .unwrap()
        .write(b"early".into(), &mut buffered.client_output)
        .unwrap();
    assert_eq!(written, 5);

    let mut early_data = Vec::new();
    buffered.handshake_collecting_early_data(&mut client, &mut server, &mut early_data);

    assert_eq!(server.protocol_version(), Some(ProtocolVersion::TLSv1_3));
    assert_eq!(
        server.handshake_kind(),
        Some(rustls::HandshakeKind::Resumed)
    );
    assert_eq!(server.alpn_protocol(), Some(&ApplicationProtocol::Http11));
    assert_eq!(client.alpn_protocol(), Some(&ApplicationProtocol::Http11));
    // The early data was encrypted under `h2` and must not be surfaced.
    assert!(early_data.is_empty());
    assert!(!client.side().is_early_data_accepted());
}

/// Without a connection-level preference, the existing server order and the existing
/// failure on complete disagreement are preserved.
#[test]
fn connection_alpn_default_behaviour_is_unchanged() {
    let (client_config, server_config) = alpn_configs(
        &provider::DEFAULT_PROVIDER,
        &[b"h2", b"http/1.1"],
        &[b"http/1.1", b"h2"],
    );

    let mut buffered = HandshakeBuffers::default();
    let (mut client, mut server) =
        handshake_with_preference(&client_config, &server_config, &[], &mut buffered);
    buffered.handshake(&mut client, &mut server);
    assert_eq!(server.alpn_protocol(), Some(&ApplicationProtocol::Http2));

    let (client_config, server_config) =
        alpn_configs(&provider::DEFAULT_PROVIDER, &[b"h2"], &[b"http/1.1"]);
    let mut buffered = HandshakeBuffers::default();
    let (mut client, mut server) =
        handshake_with_preference(&client_config, &server_config, &[], &mut buffered);
    assert_eq!(
        buffered.handshake_until_error(&mut client, &mut server),
        Err(ErrorFromPeer::Server(Error::NoApplicationProtocol))
    );
    assert_eq!(server.alpn_protocol(), None);
}
