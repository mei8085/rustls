//! Integration tests for the public application-read contract around the end
//! of a TLS connection.
//!
//! The TLS notion of a connection ending (an authenticated `close_notify`
//! alert) is distinct from the underlying transport ending (a 0-byte read).
//! These tests pin down, using only in-memory buffers and no real network:
//!
//! * authenticated application data is always delivered before the
//!   `peer_has_closed()` result, and an unclean transport EOF yields a
//!   distinguishable result (no `peer_has_closed()`, buffer reports EOF);
//! * buffered (`handle_all`) and streaming (`next_payload`) reads reach the
//!   same end-of-connection judgment on the same bytes;
//! * interleaved sends and receives never surface the unauthenticated tail
//!   following an authenticated close as plaintext;
//! * ordinary client/server traffic, over both TLS 1.2 and TLS 1.3, keeps
//!   working.

#![allow(clippy::disallowed_types, clippy::duplicate_mod)]

use core::mem;

use rustls::{ClientSide, Connection, ServerSide, SliceInput, Tcp, TlsInputBuffer, VecInput};
use rustls_test::{HandshakeBuffers, KeyType, make_pair, transfer, transfer_eof};

use super::provider;

/// The authenticated application data exchanged in these tests.
const CLIENT_DATA: &[u8] = b"authenticated client application data";
const SERVER_DATA: &[u8] = b"authenticated server application data";

/// Bytes an attacker (or a truncating transport) appends after the
/// authenticated end of the connection. They are never protected under the
/// connection's traffic keys, so they must never be delivered as plaintext.
const UNAUTHENTICATED_TAIL: &[u8] = b"unauthenticated bytes past the secure end";

/// How the application drains plaintext out of a [`rustls::MessageHandler`].
#[derive(Clone, Copy, Debug)]
enum ReadStyle {
    /// One call that buffers every plaintext fragment.
    Buffered,
    /// One call per plaintext fragment, mirroring a streaming reader.
    Streaming,
}

impl ReadStyle {
    const ALL: [Self; 2] = [Self::Buffered, Self::Streaming];
}

/// The judgment an application reaches about the end of the read direction.
///
/// Both read styles, and both kinds of input buffer, must agree on this for
/// identical wire bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct EndJudgment {
    /// Every plaintext fragment delivered before the connection ended.
    delivered: Delivered,
    /// What the final [`IoState`] reported.
    peer_has_closed: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Delivered {
    /// All authenticated data, nothing else.
    Expected,
    /// Something other than the authenticated data was surfaced.
    Unexpected,
}

impl Delivered {
    fn of(bytes: &[u8], expected: &[u8]) -> Self {
        if bytes == expected {
            Self::Expected
        } else {
            Self::Unexpected
        }
    }
}

/// Drive `conn` over an owned [`VecInput`], the buffer used by the
/// `read()`-based I/O integration.
fn drain_vec<Side: rustls::SideData>(
    conn: &mut Connection<Side, Tcp>,
    input: &mut VecInput,
    tls: &mut Vec<u8>,
    style: ReadStyle,
    expected: &[u8],
) -> EndJudgment {
    let handler = conn.read_tls(input, tls);
    drain(handler, style, expected)
}

/// Drive `conn` over a borrowed [`SliceInput`], the zero-copy buffer used by
/// applications that own their own read buffer. This is the "memory pipe":
/// the peer's output buffer is handed over directly, with no socket involved.
fn drain_slice<Side: rustls::SideData>(
    conn: &mut Connection<Side, Tcp>,
    wire: &mut Vec<u8>,
    tls: &mut Vec<u8>,
    style: ReadStyle,
    expected: &[u8],
) -> EndJudgment {
    let mut input = SliceInput::new(wire);
    let judgment = {
        let handler = conn.read_tls(&mut input, tls);
        drain(handler, style, expected)
    };
    let used = input.into_used();
    wire.drain(..used);
    judgment
}

fn drain<Side: rustls::SideData>(
    handler: rustls::MessageHandler<'_, '_, Side>,
    style: ReadStyle,
    expected: &[u8],
) -> EndJudgment {
    let mut received = Vec::new();
    let state = match style {
        ReadStyle::Buffered => handler
            .handle_all(&mut received)
            .unwrap(),
        ReadStyle::Streaming => {
            let mut handler = handler;
            while let Some(payload) = handler.next_payload() {
                received.extend_from_slice(payload.unwrap().bytes());
            }
            handler.state()
        }
    };

    EndJudgment {
        delivered: Delivered::of(&received, expected),
        peer_has_closed: state.peer_has_closed(),
    }
}

/// The two transport endings under test.
#[derive(Clone, Copy, Debug)]
enum Ending {
    /// An authenticated `close_notify`, optionally followed by attacker bytes.
    Clean,
    /// The transport stops without any `close_notify` (truncation).
    UncleanEof,
}

fn expected_judgment(ending: Ending) -> EndJudgment {
    EndJudgment {
        delivered: Delivered::Expected,
        peer_has_closed: matches!(ending, Ending::Clean),
    }
}

/// Establish a pair and leave both connections in the traffic state, with all
/// handshake bytes drained from the transport buffers.
fn handshake_pair(
    provider: &rustls::crypto::CryptoProvider,
) -> (
    Connection<ClientSide, Tcp>,
    Connection<ServerSide, Tcp>,
    HandshakeBuffers,
) {
    let (mut client, mut server, mut buf) = make_pair(KeyType::default(), provider);
    buf.handshake(&mut client, &mut server);
    assert!(!client.is_handshaking());
    assert!(!server.is_handshaking());
    assert!(buf.client_output.is_empty());
    assert!(buf.server_output.is_empty());
    (client, server, buf)
}

/// Clean TLS closure: authenticated application data must be delivered before
/// the clean end-of-connection result, on both sides and in both protocols.
#[test]
fn clean_close_delivers_data_before_closed_result() {
    for provider in [provider::DEFAULT_PROVIDER, provider::DEFAULT_TLS12_PROVIDER] {
        let (mut client, mut server, mut buf) = handshake_pair(&provider);

        // appdata then close_notify, in a single flight on each side.
        server
            .write(SERVER_DATA.into(), &mut buf.server_output)
            .unwrap();
        server
            .send_close_notify(&mut buf.server_output)
            .unwrap();
        client
            .write(CLIENT_DATA.into(), &mut buf.client_output)
            .unwrap();
        client
            .send_close_notify(&mut buf.client_output)
            .unwrap();

        transfer(&mut buf.server_output, &mut buf.client_input);
        let client_judgment = drain_vec(
            &mut client,
            &mut buf.client_input,
            &mut buf.client_output,
            ReadStyle::Buffered,
            SERVER_DATA,
        );
        assert_eq!(client_judgment, expected_judgment(Ending::Clean));

        transfer(&mut buf.client_output, &mut buf.server_input);
        let server_judgment = drain_vec(
            &mut server,
            &mut buf.server_input,
            &mut buf.server_output,
            ReadStyle::Streaming,
            CLIENT_DATA,
        );
        assert_eq!(server_judgment, expected_judgment(Ending::Clean));
    }
}

/// A transport that ends without a `close_notify` cannot be reported as a
/// clean TLS close, even though the in-flight authenticated data is still
/// delivered. The EOF remains observable through the input buffer.
#[test]
fn unclean_transport_eof_is_distinguishable_from_clean_close() {
    for provider in [provider::DEFAULT_PROVIDER, provider::DEFAULT_TLS12_PROVIDER] {
        let (mut client, mut server, mut buf) = handshake_pair(&provider);

        server
            .write(SERVER_DATA.into(), &mut buf.server_output)
            .unwrap();
        // The server's transport vanishes: no close_notify is ever sent.
        transfer(&mut buf.server_output, &mut buf.client_input);
        transfer_eof(&mut buf.client_input);
        assert!(buf.client_input.has_seen_eof());

        let judgment = drain_vec(
            &mut client,
            &mut buf.client_input,
            &mut buf.client_output,
            ReadStyle::Buffered,
            SERVER_DATA,
        );
        assert_eq!(judgment, expected_judgment(Ending::UncleanEof));
        assert!(buf.client_input.has_seen_eof());

        // The client can still send its own authenticated data and close.
        client
            .write(CLIENT_DATA.into(), &mut buf.client_output)
            .unwrap();
        client
            .send_close_notify(&mut buf.client_output)
            .unwrap();
        transfer(&mut buf.client_output, &mut buf.server_input);
        let server_judgment = drain_vec(
            &mut server,
            &mut buf.server_input,
            &mut buf.server_output,
            ReadStyle::Buffered,
            CLIENT_DATA,
        );
        assert_eq!(server_judgment, expected_judgment(Ending::Clean));
    }
}

/// Buffered and streaming reads reach the identical end judgment on the very
/// same bytes, for both the owned and borrowed input buffers, and for both a
/// clean TLS close and a bare transport EOF.
#[test]
fn buffered_and_streaming_reads_agree_on_end_judgment() {
    for provider in [provider::DEFAULT_PROVIDER, provider::DEFAULT_TLS12_PROVIDER] {
        for ending in [Ending::Clean, Ending::UncleanEof] {
            for style in ReadStyle::ALL {
                // Owned, growable buffer fed through `VecInput::read`.
                let (mut client, mut server, mut buf) = handshake_pair(&provider);
                server
                    .write(SERVER_DATA.into(), &mut buf.server_output)
                    .unwrap();
                if matches!(ending, Ending::Clean) {
                    server
                        .send_close_notify(&mut buf.server_output)
                        .unwrap();
                }
                transfer(&mut buf.server_output, &mut buf.client_input);
                if matches!(ending, Ending::UncleanEof) {
                    transfer_eof(&mut buf.client_input);
                }
                let judgment = drain_vec(
                    &mut client,
                    &mut buf.client_input,
                    &mut buf.client_output,
                    style,
                    SERVER_DATA,
                );
                assert_eq!(judgment, expected_judgment(ending));
                assert_eq!(
                    buf.client_input.has_seen_eof(),
                    matches!(ending, Ending::UncleanEof)
                );

                // Borrowed, fixed-size buffer driven as a memory pipe over the
                // very same connection's wire bytes.
                let (mut client2, mut server2, mut buf2) = handshake_pair(&provider);
                server2
                    .write(SERVER_DATA.into(), &mut buf2.server_output)
                    .unwrap();
                if matches!(ending, Ending::Clean) {
                    server2
                        .send_close_notify(&mut buf2.server_output)
                        .unwrap();
                }
                let mut wire = mem::take(&mut buf2.server_output);
                let judgment = drain_slice(
                    &mut client2,
                    &mut wire,
                    &mut buf2.client_output,
                    style,
                    SERVER_DATA,
                );
                assert_eq!(judgment, expected_judgment(ending));
            }
        }
    }
}

/// Bytes following an authenticated `close_notify` are outside the protected
/// stream: interleaved reads and writes must deliver every authenticated
/// fragment, report the clean close, and never expose the tail as plaintext.
#[test]
fn interleaved_traffic_keeps_unauthenticated_tail_out_of_plaintext() {
    for provider in [provider::DEFAULT_PROVIDER, provider::DEFAULT_TLS12_PROVIDER] {
        for style in ReadStyle::ALL {
            let (mut client, mut server, mut buf) = handshake_pair(&provider);

            // The server interleaves two data fragments around the client's
            // traffic before closing, then a non-TLS tail is appended to the
            // wire as an attacker would.
            let first = b"first authenticated fragment";
            let second = b"second authenticated fragment";
            server
                .write(first.into(), &mut buf.server_output)
                .unwrap();
            client
                .write(CLIENT_DATA.into(), &mut buf.client_output)
                .unwrap();
            // Interleave: move the client's flight across before the server
            // finishes its own, exercising read/write alternation.
            transfer(&mut buf.client_output, &mut buf.server_input);
            let server_read = drain_vec(
                &mut server,
                &mut buf.server_input,
                &mut buf.server_output,
                style,
                CLIENT_DATA,
            );
            assert_eq!(
                server_read,
                EndJudgment {
                    delivered: Delivered::Expected,
                    peer_has_closed: false,
                }
            );

            server
                .write(second.into(), &mut buf.server_output)
                .unwrap();
            server
                .send_close_notify(&mut buf.server_output)
                .unwrap();
            transfer(&mut buf.server_output, &mut buf.client_input);
            // Inject an unauthenticated tail behind the genuine close.
            let mut tail = UNAUTHENTICATED_TAIL;
            buf.client_input
                .read(&mut tail)
                .unwrap();

            let mut expected = Vec::new();
            expected.extend_from_slice(first);
            expected.extend_from_slice(second);
            let client_judgment = drain_vec(
                &mut client,
                &mut buf.client_input,
                &mut buf.client_output,
                style,
                &expected,
            );
            assert_eq!(client_judgment, expected_judgment(Ending::Clean));

            // The tail must have been discarded with the close, not retained
            // for a later read, and no further input is accepted.
            let before = buf.client_output.len();
            let again = drain_vec(
                &mut client,
                &mut buf.client_input,
                &mut buf.client_output,
                style,
                &[],
            );
            assert_eq!(again, expected_judgment(Ending::Clean));
            assert_eq!(buf.client_output.len(), before);
        }
    }
}

/// The same tail delivered over the borrowed-buffer memory pipe stays out of
/// the plaintext stream for both read styles as well.
#[test]
fn slice_pipe_discards_unauthenticated_tail_after_close() {
    for provider in [provider::DEFAULT_PROVIDER, provider::DEFAULT_TLS12_PROVIDER] {
        for style in ReadStyle::ALL {
            let (mut client, mut server, mut buf) = handshake_pair(&provider);

            server
                .write(SERVER_DATA.into(), &mut buf.server_output)
                .unwrap();
            server
                .send_close_notify(&mut buf.server_output)
                .unwrap();
            let mut wire = mem::take(&mut buf.server_output);
            wire.extend_from_slice(UNAUTHENTICATED_TAIL);

            let judgment = drain_slice(
                &mut client,
                &mut wire,
                &mut buf.client_output,
                style,
                SERVER_DATA,
            );
            assert_eq!(judgment, expected_judgment(Ending::Clean));
            // Everything, tail included, must have been consumed or dropped;
            // nothing unauthenticated is left to be reprocessed.
            assert!(wire.is_empty());
        }
    }
}

/// Sanity check that ordinary bidirectional application traffic keeps
/// flowing over the in-memory transport, including a clean mutual shutdown,
/// across TLS 1.2 and TLS 1.3.
#[test]
fn client_and_server_communicate_and_close_cleanly() {
    for provider in [provider::DEFAULT_PROVIDER, provider::DEFAULT_TLS12_PROVIDER] {
        let (mut client, mut server, mut buf) = handshake_pair(&provider);

        for round in 0..3u8 {
            let mut msg = b"client round ".to_vec();
            msg.push(b'0' + round);
            client
                .write((&msg[..]).into(), &mut buf.client_output)
                .unwrap();
            transfer(&mut buf.client_output, &mut buf.server_input);
            let got = drain_vec(
                &mut server,
                &mut buf.server_input,
                &mut buf.server_output,
                ReadStyle::Streaming,
                &msg,
            );
            assert!(!got.peer_has_closed);

            let mut reply = b"server round ".to_vec();
            reply.push(b'0' + round);
            server
                .write((&reply[..]).into(), &mut buf.server_output)
                .unwrap();
            transfer(&mut buf.server_output, &mut buf.client_input);
            let got = drain_vec(
                &mut client,
                &mut buf.client_input,
                &mut buf.client_output,
                ReadStyle::Buffered,
                &reply,
            );
            assert!(!got.peer_has_closed);
        }

        client
            .send_close_notify(&mut buf.client_output)
            .unwrap();
        server
            .send_close_notify(&mut buf.server_output)
            .unwrap();
        transfer(&mut buf.client_output, &mut buf.server_input);
        transfer(&mut buf.server_output, &mut buf.client_input);

        assert_eq!(
            drain_vec(
                &mut server,
                &mut buf.server_input,
                &mut buf.server_output,
                ReadStyle::Buffered,
                &[],
            ),
            expected_judgment(Ending::Clean)
        );
        assert_eq!(
            drain_vec(
                &mut client,
                &mut buf.client_input,
                &mut buf.client_output,
                ReadStyle::Streaming,
                &[],
            ),
            expected_judgment(Ending::Clean)
        );
    }
}
