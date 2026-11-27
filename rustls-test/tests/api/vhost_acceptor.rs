//! Integration tests for lazy, per-connection server configuration selection
//! (`ServerHandshake::start()` / `Accepted::choose_config()`).
//!
//! A parsed server name only identifies which virtual host *may* be selected: it
//! does not authenticate anything by itself.  These tests drive full handshakes
//! through the lazy selection path and assert that the peer-visible identity of
//! the completed connection matches the virtual host whose configuration was
//! chosen from that connection's own `ClientHello`, and that pending or rejected
//! acceptors never inherit the identity chosen for a different connection.

#![allow(clippy::disallowed_types, clippy::duplicate_mod)]

use std::collections::HashMap;
use std::sync::Arc;

use pki_types::DnsName;
use rustls::client::WebPkiServerVerifier;
use rustls::crypto::Identity;
use rustls::enums::ApplicationProtocol;
use rustls::error::{CertificateError, Error};
use rustls::server::{ClientHello, ServerHandshake};
use rustls::{
    ClientConfig, Connection, RootCertStore, ServerConfig, ServerSide, SliceInput, VecInput,
};
use rustls_test::{
    ClientConfigExt, ErrorFromPeer, HandshakeBuffers, KeyType, make_server_config, server_name,
    transfer,
};

use super::provider;

/// The two virtual hosts exercised by these tests.
///
/// Each host uses a different `KeyType`, so its end-entity certificate is issued
/// by a distinct test CA.  Selecting the wrong host therefore fails in two
/// observable ways: the client sees the wrong certificate identity, and (unless
/// the client trusts both CAs) chain verification fails.
const PRIMARY_HOST: &str = "testserver.com";
const SECONDARY_HOST: &str = "second.testserver.com";

fn primary_key_type() -> KeyType {
    KeyType::Rsa2048
}

fn secondary_key_type() -> KeyType {
    KeyType::EcdsaP256
}

fn dns_name(name: &str) -> DnsName<'static> {
    DnsName::try_from(name)
        .unwrap()
        .into_owned()
}

/// Build the virtual host table: one independently built [`ServerConfig`] per
/// host name, each carrying only that host's certificate, key and ALPN setting.
fn virtual_hosts() -> HashMap<DnsName<'static>, Arc<ServerConfig>> {
    let provider = provider::DEFAULT_PROVIDER;

    let mut primary = make_server_config(primary_key_type(), &provider);
    primary.alpn_protocols = vec![ApplicationProtocol::from(b"primary".to_vec())];

    let mut secondary = make_server_config(secondary_key_type(), &provider);
    secondary.alpn_protocols = vec![ApplicationProtocol::from(b"secondary".to_vec())];

    HashMap::from([
        (dns_name(PRIMARY_HOST), Arc::new(primary)),
        (dns_name(SECONDARY_HOST), Arc::new(secondary)),
    ])
}

/// Choose a virtual host config based solely on the SNI in this connection's own
/// `ClientHello`.  A missing or unrecognised name has no fallback identity: the
/// connection is rejected rather than borrowing another host's configuration.
fn select_virtual_hosts(
    hosts: &HashMap<DnsName<'static>, Arc<ServerConfig>>,
    hello: &ClientHello<'_>,
) -> Result<Arc<ServerConfig>, Error> {
    let name = hello
        .server_name()
        .ok_or(Error::NoSuitableCertificate)?;
    hosts
        .get(name)
        .cloned()
        .ok_or(Error::NoSuitableCertificate)
}

/// A client that trusts the CAs of both virtual hosts and performs standard
/// webpki server certificate verification against the SNI name it requested.
fn trusting_client_config() -> Arc<ClientConfig> {
    let provider: Arc<_> = provider::DEFAULT_PROVIDER.into();
    let mut roots = RootCertStore::empty();
    roots
        .add(primary_key_type().ca_cert())
        .unwrap();
    roots
        .add(secondary_key_type().ca_cert())
        .unwrap();
    let verifier = Arc::new(
        WebPkiServerVerifier::builder(Arc::new(roots), &provider)
            .build()
            .unwrap(),
    );

    let mut config = ClientConfig::builder(provider)
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth()
        .unwrap();
    // Offer both virtual hosts' protocols so the server's per-host selection is
    // observable in the negotiated ALPN result.
    config.alpn_protocols = vec![
        ApplicationProtocol::from(b"primary".to_vec()),
        ApplicationProtocol::from(b"secondary".to_vec()),
    ];
    Arc::new(config)
}

/// A client that trusts exactly one virtual host's CA.
fn client_config_trusting(key_type: KeyType) -> Arc<ClientConfig> {
    Arc::new(ClientConfig::builder(provider::DEFAULT_PROVIDER.into()).finish(key_type))
}

fn start_client(
    client_config: &Arc<ClientConfig>,
    host: &'static str,
    client_output: &mut Vec<u8>,
) -> Connection<rustls::ClientSide, rustls::Tcp> {
    client_config
        .connect(server_name(host))
        .build(client_output)
        .unwrap()
}

/// Drive a server-side handshake that starts without any configuration, chooses a
/// virtual host once the `ClientHello` has been accepted, and then runs to
/// completion.  The chosen config is returned alongside the finished connection.
fn lazy_server_handshake(
    hosts: &HashMap<DnsName<'static>, Arc<ServerConfig>>,
    mut client_first_flight: &[u8],
    client: &mut Connection<rustls::ClientSide, rustls::Tcp>,
) -> (Connection<ServerSide, rustls::Tcp>, Arc<ServerConfig>) {
    let mut server_input = VecInput::default();
    server_input
        .read(&mut client_first_flight)
        .unwrap();

    let mut server_output = Vec::new();
    let ServerHandshake::Accepted(accepted) = ServerHandshake::start()
        .process(&mut server_input, &mut server_output)
        .expect("a complete ClientHello should reach the Accepted state")
    else {
        panic!("unexpected state before config selection");
    };

    // The parsed SNI is available for routing, but selecting the config at this
    // point does not authenticate the host.
    let chosen =
        select_virtual_hosts(hosts, &accepted.client_hello()).expect("virtual host should resolve");
    let mut server = accepted
        .choose_config(chosen.clone(), &mut server_output)
        .expect("config selection should succeed");

    let mut client_output = Vec::new();
    client
        .read_tls(&mut SliceInput::new(&mut server_output), &mut client_output)
        .handle_all(&mut Vec::new())
        .unwrap();

    let mut server_output = Vec::new();
    server = match server {
        ServerHandshake::NeedsInput(receive) => receive
            .process(&mut SliceInput::new(&mut client_output), &mut server_output)
            .unwrap(),
        other => panic!("unexpected state {other:?}"),
    };
    let ServerHandshake::Complete(server) = server else {
        panic!("server handshake did not complete");
    };

    let mut client_output = Vec::new();
    client
        .read_tls(&mut SliceInput::new(&mut server_output), &mut client_output)
        .handle_all(&mut Vec::new())
        .unwrap();
    assert!(!client.is_handshaking());

    (server, chosen)
}

/// Run the full handshake for a client connecting to `host` via lazy selection.
fn complete_handshake_for_host(
    hosts: &HashMap<DnsName<'static>, Arc<ServerConfig>>,
    client_config: &Arc<ClientConfig>,
    host: &'static str,
) -> (
    Connection<rustls::ClientSide, rustls::Tcp>,
    Connection<ServerSide, rustls::Tcp>,
    Arc<ServerConfig>,
) {
    let mut client_output = Vec::new();
    let mut client = start_client(client_config, host, &mut client_output);
    let (server, chosen) = lazy_server_handshake(hosts, &client_output, &mut client);
    (client, server, chosen)
}

fn expected_identity(key_type: KeyType) -> Identity<'static> {
    key_type.identity().as_ref().clone()
}

/// A normal lazy selection for each virtual host completes the handshake and the
/// identity visible to the peer is exactly the certificate of the host selected
/// from that connection's own `ClientHello`.
#[test]
fn lazy_selection_completes_with_selected_vhost_identity() {
    let hosts = virtual_hosts();
    let client_config = trusting_client_config();

    for (host, key_type) in [
        (PRIMARY_HOST, primary_key_type()),
        (SECONDARY_HOST, secondary_key_type()),
    ] {
        let (client, server, chosen) = complete_handshake_for_host(&hosts, &client_config, host);

        // The server side remembers the name it routed on.
        assert_eq!(server.side().server_name(), Some(&dns_name(host)));

        // The peer-visible certificate chain is the one from the chosen config.
        assert_eq!(
            client.peer_identity().unwrap(),
            &expected_identity(key_type),
            "peer identity for {host} must match the selected virtual host"
        );

        // The negotiated security settings come from the selected config too.
        assert_eq!(
            server
                .alpn_protocol()
                .map(AsRef::as_ref),
            Some(if host == PRIMARY_HOST {
                b"primary".as_slice()
            } else {
                b"secondary".as_slice()
            })
        );

        // The config actually handed to `choose_config` is the host's own config.
        assert!(Arc::ptr_eq(&chosen, hosts.get(&dns_name(host)).unwrap()));
        assert!(!client.is_handshaking());
        assert!(!server.is_handshaking());
    }
}

/// Drive an in-progress server handshake (already past `choose_config`) and its
/// client to completion, keeping this connection's buffers self-contained.
fn drive_handshake_to_completion(
    server: ServerHandshake,
    mut server_flight: Vec<u8>,
    client: &mut Connection<rustls::ClientSide, rustls::Tcp>,
) -> Connection<ServerSide, rustls::Tcp> {
    // The client processes the server's first flight and replies with its own.
    let mut client_output = Vec::new();
    client
        .read_tls(&mut SliceInput::new(&mut server_flight), &mut client_output)
        .handle_all(&mut Vec::new())
        .unwrap();

    let mut server_input = VecInput::default();
    transfer(&mut client_output, &mut server_input);
    let mut final_flight = Vec::new();
    let server = match server {
        ServerHandshake::NeedsInput(receive) => receive
            .process(&mut server_input, &mut final_flight)
            .unwrap(),
        other => panic!("unexpected state {other:?}"),
    };
    let ServerHandshake::Complete(conn) = server else {
        panic!("server did not complete after the client's final flight: {server:?}");
    };

    // The client processes the server's final flight (e.g. a session ticket).
    let mut trailing_client_output = Vec::new();
    client
        .read_tls(
            &mut SliceInput::new(&mut final_flight),
            &mut trailing_client_output,
        )
        .handle_all(&mut Vec::new())
        .unwrap();
    assert!(trailing_client_output.is_empty());
    assert!(!client.is_handshaking());
    conn
}

/// Each connection must use the certificate selected for its own ClientHello:
/// two concurrent connections for different virtual hosts end up with distinct,
/// host-correct identities rather than sharing one.
#[test]
fn concurrent_connections_keep_their_own_selected_identity() {
    let hosts = virtual_hosts();
    let client_config = trusting_client_config();

    let mut primary_client_output = Vec::new();
    let mut primary_client = start_client(&client_config, PRIMARY_HOST, &mut primary_client_output);
    let mut secondary_client_output = Vec::new();
    let mut secondary_client =
        start_client(&client_config, SECONDARY_HOST, &mut secondary_client_output);

    // Both acceptors sit in the pending `Accepted` state before either picks a
    // config, so neither can inherit the other's eventual identity.
    let accept = |mut client_first_flight: &[u8]| {
        let mut input = VecInput::default();
        input
            .read(&mut client_first_flight)
            .unwrap();
        let mut output = Vec::new();
        let ServerHandshake::Accepted(acc) = ServerHandshake::start()
            .process(&mut input, &mut output)
            .unwrap()
        else {
            panic!("unexpected state before config selection");
        };
        assert!(output.is_empty());
        acc
    };
    let primary_accepted = accept(&primary_client_output);
    let secondary_accepted = accept(&secondary_client_output);

    // Select each config from its own ClientHello and capture the first flight.
    let primary_config = select_virtual_hosts(&hosts, &primary_accepted.client_hello()).unwrap();
    let secondary_config =
        select_virtual_hosts(&hosts, &secondary_accepted.client_hello()).unwrap();
    assert!(!Arc::ptr_eq(&primary_config, &secondary_config));

    let mut primary_flight = Vec::new();
    let primary_server = primary_accepted
        .choose_config(primary_config, &mut primary_flight)
        .unwrap();
    let mut secondary_flight = Vec::new();
    let secondary_server = secondary_accepted
        .choose_config(secondary_config, &mut secondary_flight)
        .unwrap();

    // Resolve both handshakes to completion; each only touches its own buffers.
    let primary_server =
        drive_handshake_to_completion(primary_server, primary_flight, &mut primary_client);
    let secondary_server =
        drive_handshake_to_completion(secondary_server, secondary_flight, &mut secondary_client);

    assert_eq!(
        primary_client.peer_identity().unwrap(),
        &expected_identity(primary_key_type())
    );
    assert_eq!(
        secondary_client
            .peer_identity()
            .unwrap(),
        &expected_identity(secondary_key_type())
    );
    assert_ne!(
        primary_client.peer_identity().unwrap(),
        secondary_client
            .peer_identity()
            .unwrap()
    );
    assert_eq!(
        primary_server.side().server_name(),
        Some(&dns_name(PRIMARY_HOST))
    );
    assert_eq!(
        secondary_server.side().server_name(),
        Some(&dns_name(SECONDARY_HOST))
    );
}

/// An unknown virtual host is rejected: no fallback config (and therefore no
/// other host's identity) is used, and the client observes a failed handshake.
#[test]
fn unknown_virtual_host_is_rejected_without_borrowing_another_identity() {
    let hosts = virtual_hosts();
    let client_config = trusting_client_config();

    // First, assert the lazy routing layer refuses to invent a configuration.
    // Use a private input buffer so the client's first flight is preserved for
    // the end-to-end handshake below.
    let mut buf = HandshakeBuffers::default();
    let mut client = start_client(
        &client_config,
        "unknown.example.com",
        &mut buf.client_output,
    );

    let mut acceptor_input = VecInput::default();
    acceptor_input
        .read(&mut buf.client_output.as_slice())
        .unwrap();
    let mut output = Vec::new();
    let ServerHandshake::Accepted(accepted) = ServerHandshake::start()
        .process(&mut acceptor_input, &mut output)
        .unwrap()
    else {
        panic!("unexpected state before config selection");
    };

    assert_eq!(
        select_virtual_hosts(&hosts, &accepted.client_hello()).unwrap_err(),
        Error::NoSuitableCertificate
    );
    // The rejected acceptor is dropped without ever choosing a config.
    drop(accepted);

    // Then, drive the equivalent failure through a real handshake: a server
    // resolver that has no credential for the name aborts the handshake without
    // presenting any certificate identity to the client.
    let reject_config = Arc::new(
        ServerConfig::builder(provider::DEFAULT_PROVIDER.into())
            .with_no_client_auth()
            .with_server_credential_resolver(Arc::new(UnknownHostResolver))
            .unwrap(),
    );

    let mut server = Connection::new(reject_config).unwrap();
    let err = buf.handshake_until_error(&mut client, &mut server);
    assert_eq!(
        err,
        Err(ErrorFromPeer::Server(Error::NoSuitableCertificate))
    );
    assert!(client.peer_identity().is_none());
}

/// A `ClientHello` without SNI cannot be routed to a named virtual host and must
/// not authenticate as any of them.
#[test]
fn connection_without_sni_does_not_inherit_a_virtual_host() {
    let hosts = virtual_hosts();

    let mut input = VecInput::default();
    input
        .read(
            &mut rustls_test::encoding::record_framing(
                rustls::enums::ContentType::Handshake,
                rustls::enums::ProtocolVersion::TLSv1_2,
                rustls_test::encoding::basic_client_hello(vec![]),
            )
            .as_slice(),
        )
        .unwrap();
    let mut output = Vec::new();
    let ServerHandshake::Accepted(accepted) = ServerHandshake::start()
        .process(&mut input, &mut output)
        .unwrap()
    else {
        panic!("unexpected state before config selection");
    };

    assert!(
        accepted
            .client_hello()
            .server_name()
            .is_none()
    );
    let err = select_virtual_hosts(&hosts, &accepted.client_hello())
        .expect_err("a nameless ClientHello must not match a virtual host");
    assert_eq!(err, Error::NoSuitableCertificate);
}

/// A rejected handshake must not poison the acceptor state used by later
/// connections: a subsequent connection for a known host still authenticates
/// with that host's own certificate.
#[test]
fn rejected_connection_does_not_change_later_connections_identity() {
    let hosts = virtual_hosts();
    let client_config = trusting_client_config();

    // First connection asks for an unknown host and is rejected at selection.
    let unknown_config = trusting_client_config();
    let mut unknown_output = Vec::new();
    let unknown_client = start_client(&unknown_config, "unknown.example.com", &mut unknown_output);
    let mut unknown_input = VecInput::default();
    unknown_input
        .read(&mut unknown_output.as_slice())
        .unwrap();
    let mut output = Vec::new();
    let ServerHandshake::Accepted(accepted) = ServerHandshake::start()
        .process(&mut unknown_input, &mut output)
        .unwrap()
    else {
        panic!("unexpected state before config selection");
    };
    assert_eq!(
        select_virtual_hosts(&hosts, &accepted.client_hello()).unwrap_err(),
        Error::NoSuitableCertificate
    );
    // The rejected acceptor is simply dropped, as a real server would do.
    drop(accepted);
    drop(unknown_client);

    // A fresh, unrelated connection for a known host gets the correct identity.
    let (client, server, _) = complete_handshake_for_host(&hosts, &client_config, SECONDARY_HOST);
    assert_eq!(
        client.peer_identity().unwrap(),
        &expected_identity(secondary_key_type())
    );
    assert_eq!(server.side().server_name(), Some(&dns_name(SECONDARY_HOST)));
}

/// Legally equivalent host name representations select the same virtual host,
/// per the existing TLS name contract (case-insensitive, trailing dot removed).
#[test]
fn equivalent_host_name_representations_select_the_same_vhost() {
    let hosts = virtual_hosts();
    let client_config = client_config_trusting(primary_key_type());

    for host in [
        PRIMARY_HOST,
        "TESTSERVER.COM",
        "TestServer.Com.",
        "testserver.com.",
    ] {
        let (client, server, _) = complete_handshake_for_host(&hosts, &client_config, host);

        // The server normalizes every representation to the same routed name.
        assert_eq!(
            server.side().server_name(),
            Some(&dns_name(PRIMARY_HOST)),
            "equivalent name {host} must route to the same virtual host"
        );
        assert_eq!(
            client.peer_identity().unwrap(),
            &expected_identity(primary_key_type())
        );
        assert!(!client.is_handshaking());
    }
}

/// Routing on a parsed name does not authenticate that name: the client still has
/// to verify the certificate presented for the connection against the name it
/// requested.  If they do not match, standard verification fails even though lazy
/// config selection itself succeeded.
#[test]
fn parsed_server_name_does_not_authenticate_the_host() {
    // A config whose certificate is valid for the test hosts but not for the name
    // the client asks for.  The server-side selection succeeds; the peer-side
    // name check is what rejects the connection.
    let hosts = virtual_hosts();
    let client_config = client_config_trusting(primary_key_type());

    let mut buf = HandshakeBuffers::default();
    let mut client = start_client(
        &client_config,
        "not-the-right-hostname.com",
        &mut buf.client_output,
    );

    let mut server_input = VecInput::default();
    server_input
        .read(&mut buf.client_output.as_slice())
        .unwrap();
    let mut output = Vec::new();
    let ServerHandshake::Accepted(accepted) = ServerHandshake::start()
        .process(&mut server_input, &mut output)
        .unwrap()
    else {
        panic!("unexpected state before config selection");
    };

    // Selection happily hands over a real config; nothing is authenticated yet.
    let config = hosts
        .get(&dns_name(PRIMARY_HOST))
        .cloned()
        .unwrap();
    let server = accepted
        .choose_config(config, &mut output)
        .unwrap();

    let mut client_output = Vec::new();
    client
        .read_tls(&mut SliceInput::new(&mut output), &mut client_output)
        .handle_all(&mut Vec::new())
        .expect_err("client must reject a certificate that does not match its SNI");

    // The rejected client never establishes an authenticated peer identity, and
    // the still-pending server handshake cannot be mistaken for a completed one.
    assert!(client.peer_identity().is_none());
    assert!(!matches!(server, ServerHandshake::Complete(_)));
}

/// A client trusting only one virtual host's CA cannot authenticate the other
/// host, proving the selected certificate chain is genuinely per connection and
/// not a shared or leaked identity.
#[test]
fn client_trusting_one_vhost_cannot_authenticate_the_other() {
    let hosts = virtual_hosts();

    // The primary-only client reaches the secondary host's certificate and
    // rejects its issuer rather than silently accepting the primary identity.
    let primary_only_client = client_config_trusting(primary_key_type());
    let mut buf = HandshakeBuffers::default();
    let mut client = start_client(&primary_only_client, SECONDARY_HOST, &mut buf.client_output);

    let mut server_input = VecInput::default();
    transfer(&mut buf.client_output, &mut server_input);
    let mut output = Vec::new();
    let ServerHandshake::Accepted(accepted) = ServerHandshake::start()
        .process(&mut server_input, &mut output)
        .unwrap()
    else {
        panic!("unexpected state before config selection");
    };
    let chosen = select_virtual_hosts(&hosts, &accepted.client_hello()).unwrap();
    assert!(Arc::ptr_eq(
        &chosen,
        hosts
            .get(&dns_name(SECONDARY_HOST))
            .unwrap()
    ));
    let _server = accepted
        .choose_config(chosen, &mut output)
        .unwrap();

    let mut client_output = Vec::new();
    let err = client
        .read_tls(&mut SliceInput::new(&mut output), &mut client_output)
        .handle_all(&mut Vec::new())
        .unwrap_err();
    assert!(
        matches!(
            err,
            Error::InvalidCertificate(CertificateError::UnknownIssuer)
        ),
        "expected unknown issuer error, got {err:?}"
    );
    assert!(client.peer_identity().is_none());

    // The same client still succeeds against its own trusted virtual host.
    let (client, _server, _) =
        complete_handshake_for_host(&hosts, &primary_only_client, PRIMARY_HOST);
    assert_eq!(
        client.peer_identity().unwrap(),
        &expected_identity(primary_key_type())
    );
}

/// Resolver that never knows a credential, used to model a rejected virtual host.
#[derive(Debug)]
struct UnknownHostResolver;

impl rustls::server::ServerCredentialResolver for UnknownHostResolver {
    fn resolve(
        &self,
        _client_hello: &ClientHello<'_>,
    ) -> Result<rustls::crypto::SelectedCredential, Error> {
        Err(Error::NoSuitableCertificate)
    }
}
