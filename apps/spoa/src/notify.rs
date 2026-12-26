//! The NOTIFY of HAProxy's SPOE, as the runtime's `Request` (D15, D100).
//!
//! The message `coraza-req` and its arguments are coraza-spoa's, ported from v0.9.1+15, `381ab07:internal/agent.go`
//! `:66-167` and `internal/application.go` `:80-250`: the argument names, the address and port types, the request
//! target made of `path` and `query` (`:216-225`) and the `version` made into `HTTP/<version>`. coraza-spoa carries no
//! copyright line; it is licensed under the Apache License, Version 2.0 (D24). Where this agent differs, D100 says
//! so.
//!
//! The arguments are the frame's own bytes: nothing is lowercased, trimmed or decoded. A value this agent cannot read
//! as sent is an error, never a guess: a request evaluated on bytes that are not the client's would pass or deny on
//! the wrong ones (D37).

// Parsers of outside data (D39).
#![cfg_attr(
    not(test),
    deny(clippy::indexing_slicing, clippy::arithmetic_side_effects)
)]

use std::fmt;
use std::net::{IpAddr, Ipv4Addr};

use foulwaf_runtime::{Connection, Request};
use spop::TypedDataRef;
use spop::frame::Message;
use thiserror::Error;

use crate::headers::{self, BinaryError, Headers, TextError};

/// The message this agent evaluates (D15); every other message of a NOTIFY is ignored.
pub const MESSAGE: &str = "coraza-req";

/// What identifies a NOTIFY on the agent's side: the request id when the frame has none (D15).
///
/// The id is `<connection>-<stream>-<frame>`: deterministic, so the same frame always gets the same id, and unique
/// among the frames of one run. It is not unique across restarts, where the connection number starts again, nor across
/// replicas, which each count their own connections (D100).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ids {
    /// The agent's number of the connection the frame came on.
    pub connection: u64,
    /// The frame's `STREAM-ID`.
    pub stream: u64,
    /// The frame's `FRAME-ID`.
    pub frame: u64,
}

impl fmt::Display for Ids {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(out, "{}-{}-{}", self.connection, self.stream, self.frame)
    }
}

/// Why a NOTIFY is not a request. The agent answers it with `error` set (D37, D100).
#[derive(Clone, Debug, Error, PartialEq, Eq)]
pub enum BadMessage {
    /// A known argument has a type this agent does not read it from.
    #[error("`{argument}` is not {expected}")]
    WrongType {
        /// The argument's name.
        argument: &'static str,
        /// The types it is read from.
        expected: &'static str,
    },
    /// A STRING argument holds U+FFFD: `spop` replaces the bytes that are not UTF-8 with it, so the bytes the client
    /// sent are lost (D98).
    #[error("`{argument}` is a STRING that is not valid UTF-8, or holds U+FFFD")]
    Lossy {
        /// The argument's name.
        argument: &'static str,
    },
    /// An integer argument is outside the range of what it names: a port over 65535, a negative length.
    #[error("`{argument}` is out of range")]
    OutOfRange {
        /// The argument's name.
        argument: &'static str,
    },
    /// `headers` is missing or NULL: HAProxy sends NULL when the fetch has no sample, and a request is not evaluated
    /// without its headers (D99).
    #[error("`headers` is missing or NULL")]
    MissingHeaders,
    /// `headers` is a BINARY that `req.hdrs_bin` does not make.
    #[error("`headers`: {0}")]
    BinaryHeaders(#[from] BinaryError),
    /// `headers` is a STRING that `req.hdrs` does not make.
    #[error("`headers`: {0}")]
    TextHeaders(#[from] TextError),
}

/// The request of the `coraza-req` message among `messages`: the first one, when HAProxy sends several; `None` when
/// there is none, a NOTIFY the agent ignores, as coraza-spoa ignores a message it does not know (D100).
///
/// # Errors
///
/// [`BadMessage`] when an argument of `coraza-req` is not readable; the first argument in the frame's order is the one
/// named, and `headers`, when absent, comes last.
pub fn request(messages: &[Message], ids: Ids) -> Result<Option<Request>, BadMessage> {
    let Some(message) = request_message(messages) else {
        return Ok(None);
    };
    let mut parts = Parts::default();
    for (name, value) in message.args() {
        parts.take(name, value)?;
    }
    parts.into_request(ids).map(Some)
}

/// The id the agent has for a NOTIFY: the last `id` of its `coraza-req` message when that is a non-empty STRING, else
/// the default of [`Ids`] (D100). It is the id of [`request`]'s `Request`, the one the NOTIFY's span has before the
/// request is read (D170), and the one the ACK of a NOTIFY that is not a request carries (D101), so that HAProxy's log
/// has an id for the requests worth tracing.
#[must_use]
pub fn id(messages: &[Message], ids: Ids) -> String {
    let id = request_message(messages).and_then(|message| {
        message.args().fold(None, |id, (name, value)| match value {
            TypedDataRef::String(text) if name == "id" => Some(text),
            _ if name == "id" => None,
            _ => id,
        })
    });
    request_id(id, ids)
}

/// The message this agent evaluates: the first named `coraza-req`.
fn request_message(messages: &[Message]) -> Option<&Message> {
    messages.iter().find(|message| message.name() == MESSAGE)
}

/// The request id: the one HAProxy sent when it is not empty, else the agent's.
fn request_id(sent: Option<&str>, ids: Ids) -> String {
    sent.filter(|id| !id.is_empty())
        .map_or_else(|| ids.to_string(), str::to_owned)
}

/// The arguments read so far, borrowed from the frame.
#[derive(Default)]
struct Parts<'a> {
    app: Option<&'a str>,
    id: Option<&'a str>,
    src_ip: Option<IpAddr>,
    src_port: Option<u16>,
    dst_ip: Option<IpAddr>,
    dst_port: Option<u16>,
    method: Option<&'a [u8]>,
    url: Option<&'a [u8]>,
    path: Option<&'a [u8]>,
    query: Option<&'a [u8]>,
    version: Option<&'a [u8]>,
    headers: Option<Headers>,
    body: Option<&'a [u8]>,
    body_len: Option<u64>,
    body_size: Option<u64>,
}

impl<'a> Parts<'a> {
    /// Reads one argument. A NULL is the same as an argument that is not sent, whichever it is (HAProxy sends NULL
    /// when a fetch has no sample, `v3.2.0:include/haproxy/spoe.h:103-105`); an argument that comes again replaces the
    /// first, a NULL one included, which resets it to not sent: coraza-spoa's loop overwrites with nil (`381ab07:
    /// internal/application.go:108`, haproxy-go `v0.1.1:pkg/encoding/kvscanner.go:181`, `:194`). An unknown argument,
    /// `exportRuleIDs` and `detect-only` included, is ignored whatever its type.
    fn take(&mut self, name: &str, value: TypedDataRef<'a>) -> Result<(), BadMessage> {
        let value = match value {
            TypedDataRef::Null => None,
            value => Some(value),
        };
        match name {
            "app" => self.app = value.map(|value| string("app", value)).transpose()?,
            "id" => self.id = value.map(|value| string("id", value)).transpose()?,
            "src-ip" => self.src_ip = value.map(|value| address("src-ip", value)).transpose()?,
            // The engine has no use for the server's end (D142); the audit record holds it (D89).
            "dst-ip" => self.dst_ip = value.map(|value| address("dst-ip", value)).transpose()?,
            "src-port" => self.src_port = value.map(|value| port("src-port", value)).transpose()?,
            "dst-port" => self.dst_port = value.map(|value| port("dst-port", value)).transpose()?,
            "method" => self.method = value.map(|value| bytes("method", value)).transpose()?,
            "url" => self.url = value.map(|value| bytes("url", value)).transpose()?,
            "path" => self.path = value.map(|value| bytes("path", value)).transpose()?,
            "query" => self.query = value.map(|value| bytes("query", value)).transpose()?,
            "version" => self.version = value.map(|value| bytes("version", value)).transpose()?,
            "body" => self.body = value.map(|value| bytes("body", value)).transpose()?,
            "body-len" => {
                self.body_len = value.map(|value| length("body-len", value)).transpose()?;
            }
            "body-size" => {
                self.body_size = value.map(|value| length("body-size", value)).transpose()?;
            }
            "headers" => self.headers = value.map(header_list).transpose()?,
            _ => {}
        }
        Ok(())
    }

    fn into_request(self, ids: Ids) -> Result<Request, BadMessage> {
        let headers = self.headers.ok_or(BadMessage::MissingHeaders)?;
        let body = self.body.unwrap_or_default();
        Ok(Request {
            application: self.app.filter(|app| !app.is_empty()).map(str::to_owned),
            id: request_id(self.id, ids),
            connection: Connection {
                client_addr: self.src_ip.unwrap_or(UNSPECIFIED),
            },
            client_port: self.src_port.unwrap_or_default(),
            server: (
                self.dst_ip.unwrap_or(UNSPECIFIED),
                self.dst_port.unwrap_or_default(),
            )
                .into(),
            method: self.method.unwrap_or_default().to_vec(),
            uri: target(self.url, self.path, self.query),
            proto: match self.version {
                Some(version) if !version.is_empty() => [b"HTTP/", version].concat(),
                _ => Vec::new(),
            },
            headers,
            body_truncated: truncated(body.len(), self.body_len, self.body_size),
            body: body.to_vec(),
        })
    }
}

/// The `headers` argument: `req.hdrs_bin` when BINARY, `req.hdrs` otherwise (D99).
fn header_list(value: TypedDataRef<'_>) -> Result<Headers, BadMessage> {
    let binary = matches!(value, TypedDataRef::Binary(_));
    let input = bytes("headers", value)?;
    Ok(if binary {
        headers::decode_binary(input)?
    } else {
        headers::decode_text(input)?
    })
}

/// The address of a connection the frame does not describe: HAProxy has no `src` on a UNIX socket, and the sample is
/// NULL. coraza-spoa hands Coraza an invalid address then; the engine has none, so it reads as the unspecified one.
const UNSPECIFIED: IpAddr = IpAddr::V4(Ipv4Addr::UNSPECIFIED);

/// The request target: `url` when HAProxy sends a non-empty one, else `path`, and `?` and `query` when there is a
/// query, an empty one included (`381ab07:internal/application.go:216-225` appends them when `req.Query != nil`).
///
/// The `query` fetch has no sample when the target has no `?`, so the argument is NULL, and an empty one for `/a?`
/// (`v3.2.0:src/http_fetch.c:1263-1294`): `/a` reads as `/a` and `/a?` as `/a?` (D100).
fn target(url: Option<&[u8]>, path: Option<&[u8]>, query: Option<&[u8]>) -> Vec<u8> {
    if let Some(url) = url.filter(|url| !url.is_empty()) {
        return url.to_vec();
    }
    let mut target = path.unwrap_or_default().to_vec();
    if let Some(query) = query {
        target.push(b'?');
        target.extend_from_slice(query);
    }
    target
}

/// `Some(sent)` when the body the frame holds is cut: shorter than `body-len`, or `body-len` is less than `body-size`
/// (D18, D35). `sent` is the largest of `body-len`, `body-size` and what the frame holds, so it never reads below the
/// bytes the engine is given. An absent `body-len` reads as what the frame holds, an absent `body-size` as 0.
fn truncated(held: usize, body_len: Option<u64>, body_size: Option<u64>) -> Option<u64> {
    let held = u64::try_from(held).unwrap_or(u64::MAX);
    let len = body_len.unwrap_or(held);
    let size = body_size.unwrap_or_default();
    (held < len || len < size).then_some(len.max(size).max(held))
}

/// A STRING that is not inspected: an application name and a request id are names, and one with U+FFFD in it is still
/// the name it is.
fn string<'a>(argument: &'static str, value: TypedDataRef<'a>) -> Result<&'a str, BadMessage> {
    match value {
        TypedDataRef::String(text) => Ok(text),
        _ => Err(BadMessage::WrongType {
            argument,
            expected: "a STRING",
        }),
    }
}

/// Bytes from a STRING or a BINARY. A STRING with U+FFFD is refused: `spop` 0.14.0 makes it from bytes that were not
/// UTF-8 (D98), and the same text with the bytes `EF BF BD` is refused with it, which no HTTP value a config sends
/// as STRING holds in practice.
fn bytes<'a>(argument: &'static str, value: TypedDataRef<'a>) -> Result<&'a [u8], BadMessage> {
    match value {
        TypedDataRef::String(text) if text.contains(char::REPLACEMENT_CHARACTER) => {
            Err(BadMessage::Lossy { argument })
        }
        TypedDataRef::String(text) => Ok(text.as_bytes()),
        TypedDataRef::Binary(bytes) => Ok(bytes),
        _ => Err(BadMessage::WrongType {
            argument,
            expected: "a STRING or a BINARY",
        }),
    }
}

fn address(argument: &'static str, value: TypedDataRef<'_>) -> Result<IpAddr, BadMessage> {
    match value {
        TypedDataRef::IPv4(addr) => Ok(IpAddr::V4(addr)),
        TypedDataRef::IPv6(addr) => Ok(IpAddr::V6(addr)),
        _ => Err(BadMessage::WrongType {
            argument,
            expected: "an IPv4 or an IPv6",
        }),
    }
}

/// An integer of any of the four types: HAProxy sends the ports as INT64 (`sint`), but the specification has four.
fn integer(argument: &'static str, value: TypedDataRef<'_>) -> Result<i128, BadMessage> {
    match value {
        TypedDataRef::Int32(value) => Ok(i128::from(value)),
        TypedDataRef::UInt32(value) => Ok(i128::from(value)),
        TypedDataRef::Int64(value) => Ok(i128::from(value)),
        TypedDataRef::UInt64(value) => Ok(i128::from(value)),
        _ => Err(BadMessage::WrongType {
            argument,
            expected: "an integer",
        }),
    }
}

fn port(argument: &'static str, value: TypedDataRef<'_>) -> Result<u16, BadMessage> {
    u16::try_from(integer(argument, value)?).map_err(|_| BadMessage::OutOfRange { argument })
}

fn length(argument: &'static str, value: TypedDataRef<'_>) -> Result<u64, BadMessage> {
    u64::try_from(integer(argument, value)?).map_err(|_| BadMessage::OutOfRange { argument })
}

#[cfg(test)]
mod tests {
    use std::net::Ipv6Addr;

    use spop::FramePayload;

    use super::*;
    use crate::spec::{self, Data};

    const IDS: Ids = Ids {
        connection: 3,
        stream: 7,
        frame: 9,
    };

    /// Frames `messages` as HAProxy would, decodes them as the agent does, and reads the request.
    fn read_all(messages: &[spec::Message<'_>]) -> Result<Option<Request>, BadMessage> {
        let frame = spec::decode(&spec::notify(7, 9, messages));
        let FramePayload::ListOfMessages(decoded) = frame.payload() else {
            panic!("not a list of messages");
        };
        request(decoded, IDS)
    }

    /// The request of `messages`, which hold a `coraza-req`.
    fn read_messages(messages: &[spec::Message<'_>]) -> Result<Request, BadMessage> {
        read_all(messages).map(|request| request.expect("a `coraza-req`"))
    }

    /// `coraza-req` with `args` and, unless they have one, a `headers` of `Host: example.com`.
    fn read(args: &[(&str, Data<'_>)]) -> Result<Request, BadMessage> {
        let headers = spec::hdrs_bin(&[(b"host", b"example.com")]);
        let mut args = args.to_vec();
        if !args.iter().any(|(name, _)| *name == "headers") {
            args.push(("headers", Data::Binary(&headers)));
        }
        read_messages(&[spec::Message {
            name: MESSAGE,
            args,
        }])
    }

    fn ok(args: &[(&str, Data<'_>)]) -> Request {
        read(args).expect("a request")
    }

    fn host() -> Vec<(Vec<u8>, Vec<u8>)> {
        vec![(b"host".to_vec(), b"example.com".to_vec())]
    }

    #[test]
    fn notify_reads_every_argument() {
        let headers = spec::hdrs_bin(&[(b"Host", b"example.com"), (b"X", b"y")]);
        let request = ok(&[
            ("app", Data::String(b"blog")),
            ("id", Data::String(b"unique-1")),
            ("src-ip", Data::Ipv4(Ipv4Addr::new(192, 0, 2, 1))),
            ("src-port", Data::Int64(51234)),
            ("dst-ip", Data::Ipv6(Ipv6Addr::LOCALHOST)),
            ("dst-port", Data::Int64(443)),
            ("method", Data::String(b"POST")),
            ("path", Data::String(b"/a")),
            ("query", Data::String(b"b=c")),
            ("version", Data::String(b"1.1")),
            ("headers", Data::Binary(&headers)),
            ("body", Data::Binary(b"hello")),
            ("body-len", Data::Int64(5)),
            ("body-size", Data::Int64(5)),
        ]);
        assert_eq!(request.application.as_deref(), Some("blog"));
        assert_eq!(request.id, "unique-1");
        assert_eq!(
            request.connection.client_addr,
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))
        );
        assert_eq!(request.client_port, 51234);
        assert_eq!(
            request.server,
            std::net::SocketAddr::from((Ipv6Addr::LOCALHOST, 443))
        );
        assert_eq!(request.method, b"POST");
        assert_eq!(request.uri, b"/a?b=c");
        assert_eq!(request.proto, b"HTTP/1.1");
        assert_eq!(
            request.headers,
            [
                (b"Host".to_vec(), b"example.com".to_vec()),
                (b"X".to_vec(), b"y".to_vec())
            ]
        );
        assert_eq!(request.body, b"hello");
        assert_eq!(request.body_truncated, None);
    }

    /// `haproxy -c` checks the fetches of `haproxy/spoe.cfg`, not the names an agent reads them under: a misspelt
    /// message, variable prefix or argument is accepted by HAProxy, and every request then passes unanswered or the
    /// agent ignores the argument (D100, D108). So the config must name the agent's message and `txn.coraza` prefix,
    /// and its `args` must be, name by name and in order, the fetches below, each of the type the agent decodes
    /// (`v3.2.0:doc/configuration.txt`), which the agent must read into the request.
    #[test]
    fn notify_reads_what_the_haproxy_config_sends() {
        let config = include_str!("../haproxy/spoe.cfg");
        let setting = |keyword: &str| {
            config
                .lines()
                .find_map(|line| line.trim().strip_prefix(keyword))
                .unwrap_or_else(|| panic!("`{keyword}` in spoe.cfg"))
        };
        assert_eq!(setting("spoe-message "), MESSAGE);
        assert_eq!(setting("messages "), MESSAGE);
        assert_eq!(setting("option var-prefix "), "coraza");

        let headers = spec::hdrs_bin(&[(b"Host", b"example.com")]);
        let sent = [
            ("app", "var(txn.coraza.app)", Data::String(b"blog")),
            ("id", "unique-id", Data::String(b"unique-1")),
            ("src-ip", "src", Data::Ipv4(Ipv4Addr::new(192, 0, 2, 1))),
            ("src-port", "src_port", Data::Int64(51234)),
            ("dst-ip", "dst", Data::Ipv4(Ipv4Addr::new(192, 0, 2, 2))),
            ("dst-port", "dst_port", Data::Int64(443)),
            ("method", "method", Data::String(b"POST")),
            (
                "url",
                "var(txn.foulwaf.url),bytes(0)",
                Data::Binary(b"/a?b=c"),
            ),
            ("version", "req.ver", Data::String(b"1.1")),
            ("headers", "req.hdrs_bin", Data::Binary(&headers)),
            ("body", "req.body", Data::Binary(b"hello")),
            ("body-len", "req.body_len", Data::Int64(5)),
            ("body-size", "var(txn.foulwaf.body_size)", Data::Int64(9)),
        ];
        let expected = sent
            .iter()
            .map(|(name, fetch, _)| format!("{name}={fetch}"))
            .collect::<Vec<_>>()
            .join(" ");
        assert_eq!(setting("args "), expected);

        let arguments: Vec<(&str, Data<'_>)> = sent
            .into_iter()
            .map(|(name, _, data)| (name, data))
            .collect();

        let request = ok(&arguments);
        assert_eq!(request.application.as_deref(), Some("blog"));
        assert_eq!(request.id, "unique-1");
        assert_eq!(request.client_port, 51234);
        assert_eq!(request.method, b"POST");
        assert_eq!(request.uri, b"/a?b=c");
        assert_eq!(request.proto, b"HTTP/1.1");
        assert_eq!(request.headers.len(), 1);
        assert_eq!(request.body, b"hello");
        assert_eq!(request.body_truncated, Some(9));
    }

    /// D224: the body guard of `haproxy/haproxy.cfg` calls a request cut when the buffer holds within 64 bytes of what
    /// HAProxy waits for, `tune.bufsize - tune.maxrewrite - 56`: its threshold is `tune.bufsize - tune.maxrewrite - 120`,
    /// and the config that sets one without the other leaves a window that no longer matches the buffer.
    #[test]
    fn the_body_guard_threshold_follows_the_buffer_of_the_reference_config() {
        let config = include_str!("../haproxy/haproxy.cfg");
        let number = |prefix: &str| -> u64 {
            config
                .lines()
                .map(str::trim)
                .find_map(|line| line.strip_prefix(prefix))
                .unwrap_or_else(|| panic!("`{prefix}` in haproxy.cfg"))
                .trim()
                .parse()
                .unwrap_or_else(|error| panic!("`{prefix}` is not a number: {error}"))
        };
        let bufsize = number("tune.bufsize ");
        let maxrewrite = number("tune.maxrewrite ");
        let threshold = number("acl body_window_full var(txn.foulwaf.fill) -m int ge ");
        assert_eq!(threshold, bufsize - maxrewrite - 120);
    }

    #[test]
    fn notify_evaluates_the_first_coraza_req_among_several_messages() {
        let headers = spec::hdrs_bin(&[]);
        let first = spec::Message {
            name: MESSAGE,
            args: vec![
                ("method", Data::String(b"GET")),
                ("headers", Data::Binary(&headers)),
            ],
        };
        let second = spec::Message {
            name: MESSAGE,
            args: vec![
                ("method", Data::String(b"PUT")),
                ("headers", Data::Binary(&headers)),
            ],
        };
        let other = spec::Message {
            name: "another-message",
            args: vec![("method", Data::Int64(1))],
        };
        let request = read_messages(&[other, first, second]).expect("a request");
        assert_eq!(request.method, b"GET");
    }

    #[test]
    fn notify_without_coraza_req_is_ignored() {
        assert!(matches!(read_all(&[]), Ok(None)));
        let other = spec::Message {
            name: "coraza-res",
            args: vec![("method", Data::Int64(1))],
        };
        assert!(matches!(read_all(&[other]), Ok(None)));
    }

    /// coraza-spoa requires `app` first (`agent.go:94-105`); this agent reads it wherever it is.
    #[test]
    fn notify_takes_app_anywhere_in_the_message() {
        let first = ok(&[
            ("app", Data::String(b"a")),
            ("method", Data::String(b"GET")),
        ]);
        let last = ok(&[
            ("method", Data::String(b"GET")),
            ("app", Data::String(b"a")),
        ]);
        let middle = ok(&[
            ("method", Data::String(b"GET")),
            ("app", Data::String(b"a")),
            ("headers", Data::Binary(&spec::hdrs_bin(&[]))),
        ]);
        for request in [first, last, middle] {
            assert_eq!(request.application.as_deref(), Some("a"));
        }
    }

    #[test]
    fn notify_reads_no_app_as_the_default_application() {
        assert_eq!(ok(&[]).application, None);
        assert_eq!(ok(&[("app", Data::String(b""))]).application, None);
    }

    #[test]
    fn notify_keeps_the_id_it_is_given() {
        assert_eq!(ok(&[("id", Data::String(b"abc-1"))]).id, "abc-1");
    }

    /// coraza-spoa draws 16 random letters (`application.go:159-167`); a request id that is a function of the frame
    /// makes a log line reproducible.
    #[test]
    fn notify_derives_a_missing_id_from_the_connection_stream_and_frame() {
        assert_eq!(ok(&[]).id, "3-7-9");
        assert_eq!(ok(&[("id", Data::String(b""))]).id, "3-7-9");
        assert_eq!(ok(&[("id", Data::Null)]).id, "3-7-9");
        let other = Ids {
            connection: 4,
            ..IDS
        };
        assert_eq!(other.to_string(), "4-7-9");
        assert_ne!(other.to_string(), IDS.to_string());
    }

    #[test]
    fn notify_reads_ipv4_and_ipv6_addresses() {
        let v6 = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
        let request = ok(&[
            ("src-ip", Data::Ipv6(v6)),
            ("dst-ip", Data::Ipv4(Ipv4Addr::new(10, 0, 0, 2))),
        ]);
        assert_eq!(request.connection.client_addr, IpAddr::V6(v6));
    }

    /// HAProxy sends INT64; the specification has four integer types, and a port is any of them.
    #[test]
    fn notify_reads_a_port_of_any_integer_type() {
        for port in [
            Data::Int32(8080),
            Data::Uint32(8080),
            Data::Int64(8080),
            Data::Uint64(8080),
        ] {
            let request = ok(&[("src-port", port), ("dst-port", port)]);
            assert_eq!(request.client_port, 8080);
        }
        assert_eq!(ok(&[("src-port", Data::Int64(65535))]).client_port, 65535);
    }

    #[test]
    fn notify_refuses_a_port_out_of_range() {
        for (argument, port) in [
            ("src-port", Data::Int64(65536)),
            ("src-port", Data::Int64(-1)),
            ("dst-port", Data::Int32(-80)),
            ("dst-port", Data::Uint64(u64::MAX)),
        ] {
            assert_eq!(
                read(&[(argument, port)]).unwrap_err(),
                BadMessage::OutOfRange { argument }
            );
        }
    }

    /// A UNIX-socket frontend has no `src`, so HAProxy sends NULL, or nothing.
    #[test]
    fn notify_reads_a_connection_it_is_not_given_as_unspecified() {
        for request in [
            ok(&[]),
            ok(&[("src-ip", Data::Null), ("dst-port", Data::Null)]),
        ] {
            assert_eq!(request.connection.client_addr, UNSPECIFIED);
            assert_eq!(request.client_port, 0);
        }
    }

    #[test]
    fn notify_takes_url_over_path_and_query() {
        let request = ok(&[
            ("url", Data::Binary(b"/u?x=1")),
            ("path", Data::String(b"/p")),
            ("query", Data::String(b"q")),
        ]);
        assert_eq!(request.uri, b"/u?x=1");
        let empty_url = ok(&[("url", Data::Binary(b"")), ("path", Data::String(b"/p"))]);
        assert_eq!(empty_url.uri, b"/p");
    }

    /// `381ab07:internal/application.go:216-225`: `?` and the query when `req.Query != nil`, so after an empty query
    /// too, and not after a NULL or a missing one.
    #[test]
    fn notify_joins_path_and_query_with_a_question_mark() {
        let uri = |args: &[(&str, Data<'_>)]| ok(args).uri;
        assert_eq!(
            uri(&[
                ("path", Data::String(b"/a")),
                ("query", Data::String(b"b=c"))
            ]),
            b"/a?b=c"
        );
        assert_eq!(
            uri(&[("path", Data::String(b"/a")), ("query", Data::String(b""))]),
            b"/a?"
        );
        assert_eq!(
            uri(&[("path", Data::String(b"/a")), ("query", Data::Null)]),
            b"/a"
        );
        assert_eq!(uri(&[("path", Data::String(b"/a"))]), b"/a");
        assert_eq!(uri(&[("query", Data::String(b"b"))]), b"?b");
        assert_eq!(uri(&[]), b"");
    }

    #[test]
    fn notify_reads_method_url_path_and_query_as_string_or_binary() {
        for build in [Data::String, Data::Binary] {
            let request = ok(&[("method", build(b"GET")), ("url", build(b"/u"))]);
            assert_eq!(
                (request.method.as_slice(), request.uri.as_slice()),
                (&b"GET"[..], &b"/u"[..])
            );
            let request = ok(&[("path", build(b"/p")), ("query", build(b"q"))]);
            assert_eq!(request.uri, b"/p?q");
        }
    }

    /// A STRING is not UTF-8 by the specification, a BINARY is any bytes: a BINARY keeps them whole.
    #[test]
    fn notify_keeps_the_bytes_of_a_binary_as_sent() {
        let request = ok(&[
            ("method", Data::Binary(b"G\xffT")),
            ("url", Data::Binary(b"/\xff\x00?\xfe")),
            ("body", Data::Binary(b"\xff\x00")),
        ]);
        assert_eq!(request.method, b"G\xffT");
        assert_eq!(request.uri, b"/\xff\x00?\xfe");
        assert_eq!(request.body, b"\xff\x00");
    }

    /// A fetch with no sample is a NULL, or the argument is left out of the message: a missing `method`, `url`,
    /// `path`, `query` and `body` reads as empty.
    #[test]
    fn notify_reads_a_missing_method_url_path_and_query_as_empty() {
        let request = ok(&[]);
        assert_eq!(request.method, b"");
        assert_eq!(request.uri, b"");
        assert_eq!(request.body, b"");
    }

    #[test]
    fn notify_prefixes_the_version_with_http() {
        assert_eq!(ok(&[("version", Data::String(b"2"))]).proto, b"HTTP/2");
        assert_eq!(ok(&[("version", Data::Binary(b"1.0"))]).proto, b"HTTP/1.0");
        assert_eq!(ok(&[("version", Data::String(b""))]).proto, b"");
        assert_eq!(ok(&[]).proto, b"");
    }

    #[test]
    fn notify_reads_headers_from_a_string_or_a_binary() {
        let text = ok(&[("headers", Data::String(b"Host: example.com\r\n\r\n"))]);
        assert_eq!(text.headers, [(b"Host".to_vec(), b"example.com".to_vec())]);
        let binary = ok(&[(
            "headers",
            Data::Binary(&spec::hdrs_bin(&[(b"host", b"example.com")])),
        )]);
        assert_eq!(binary.headers, host());
        let none = ok(&[("headers", Data::Binary(&spec::hdrs_bin(&[])))]);
        assert_eq!(none.headers, Headers::new());
    }

    #[test]
    fn notify_without_headers_is_a_bad_message() {
        let method = [("method", Data::String(b"GET"))];
        let missing = read_messages(&[spec::Message {
            name: MESSAGE,
            args: method.to_vec(),
        }]);
        assert_eq!(missing.unwrap_err(), BadMessage::MissingHeaders);
        assert_eq!(
            read(&[("headers", Data::Null)]).unwrap_err(),
            BadMessage::MissingHeaders
        );
    }

    #[test]
    fn notify_refuses_malformed_headers() {
        assert_eq!(
            read(&[("headers", Data::Binary(b"\x01a"))]).unwrap_err(),
            BadMessage::BinaryHeaders(BinaryError::Truncated)
        );
        assert_eq!(
            read(&[("headers", Data::String(b"no colon"))]).unwrap_err(),
            BadMessage::TextHeaders(TextError::NoColon { line: 1 })
        );
    }

    #[test]
    fn notify_reads_the_body_as_sent() {
        let request = ok(&[("body", Data::String(b"a=b&c=d"))]);
        assert_eq!(request.body, b"a=b&c=d");
        assert_eq!(request.body_truncated, None);
    }

    /// D18, D35: cut when the frame holds less than `body-len`, or `body-len` is less than `body-size`; the size sent is
    /// the largest of `body-len`, `body-size` and what the frame holds.
    #[test]
    fn notify_marks_a_body_cut_by_what_the_frame_holds_or_by_the_buffer() {
        /// A body, its `body-len` and `body-size`, and the size sent it must read as.
        type Case = (&'static [u8], Option<i64>, Option<i64>, Option<u64>);
        let cases: [Case; 10] = [
            (b"abc", Some(3), Some(3), None),
            (b"abc", Some(3), None, None),
            (b"abc", None, None, None),
            (b"", Some(0), Some(0), None),
            (b"ab", Some(3), Some(3), Some(3)),
            (b"abc", Some(3), Some(10), Some(10)),
            (b"ab", Some(3), Some(10), Some(10)),
            (b"abc", None, Some(10), Some(10)),
            (b"", Some(0), Some(7), Some(7)),
            (b"abcdef", Some(3), Some(5), Some(6)),
        ];
        for (body, len, size, expected) in cases {
            let mut args = vec![("body", Data::Binary(body))];
            if let Some(len) = len {
                args.push(("body-len", Data::Int64(len)));
            }
            if let Some(size) = size {
                args.push(("body-size", Data::Int64(size)));
            }
            assert_eq!(
                ok(&args).body_truncated,
                expected,
                "{body:?} {len:?} {size:?}"
            );
        }
    }

    /// `body-len` with no body: a body left out or NULL holds nothing, so it is cut.
    #[test]
    fn notify_marks_a_missing_body_cut_by_its_length() {
        for body in [None, Some(Data::Null)] {
            let mut args = vec![("body-len", Data::Int64(5))];
            args.extend(body.map(|body| ("body", body)));
            let request = ok(&args);
            assert_eq!(request.body, b"");
            assert_eq!(request.body_truncated, Some(5));
        }
    }

    #[test]
    fn notify_refuses_a_negative_length() {
        for argument in ["body-len", "body-size"] {
            assert_eq!(
                read(&[(argument, Data::Int64(-1))]).unwrap_err(),
                BadMessage::OutOfRange { argument }
            );
        }
    }

    /// D98: `spop` replaces a STRING that is not UTF-8 with U+FFFD, losing the bytes; the argument is refused. A
    /// BINARY with the same bytes is read whole.
    #[test]
    fn notify_refuses_a_string_with_u_fffd() {
        let lossy: &[u8] = "a\u{fffd}b".as_bytes();
        for argument in [
            "method", "url", "path", "query", "version", "body", "headers",
        ] {
            let error = read(&[(argument, Data::String(lossy))]).unwrap_err();
            assert!(
                matches!(error, BadMessage::Lossy { argument: named } if named == argument),
                "{argument}: {error:?}"
            );
            let invalid = read(&[(argument, Data::String(b"a\xffb"))]).unwrap_err();
            assert!(
                matches!(invalid, BadMessage::Lossy { .. }),
                "{argument}: {invalid:?}"
            );
        }
        assert_eq!(ok(&[("body", Data::Binary(lossy))]).body, lossy);
    }

    /// A name is read as the lossy text it came as: an application it does not find takes the default (D30), a
    /// request id is only echoed.
    #[test]
    fn notify_accepts_a_lossy_id_and_app() {
        let request = ok(&[
            ("id", Data::String(b"a\xffb")),
            ("app", Data::String(b"a\xffb")),
        ]);
        assert_eq!(request.id, "a\u{fffd}b");
        assert_eq!(request.application.as_deref(), Some("a\u{fffd}b"));
    }

    #[test]
    fn notify_names_the_argument_of_the_wrong_type() {
        let cases: [(&str, Data<'_>); 14] = [
            ("app", Data::Int64(1)),
            ("id", Data::Binary(b"x")),
            ("src-ip", Data::String(b"192.0.2.1")),
            ("dst-ip", Data::Int64(1)),
            ("src-port", Data::String(b"80")),
            ("dst-port", Data::Bool(true)),
            ("method", Data::Int64(1)),
            ("url", Data::Bool(false)),
            ("path", Data::Ipv4(Ipv4Addr::LOCALHOST)),
            ("query", Data::Uint32(1)),
            ("version", Data::Int32(11)),
            ("headers", Data::Int64(0)),
            ("body", Data::Uint64(1)),
            ("body-len", Data::String(b"1")),
        ];
        for (argument, value) in cases {
            let error = read(&[(argument, value)]).unwrap_err();
            assert!(
                matches!(error, BadMessage::WrongType { argument: named, .. } if named == argument),
                "{argument}: {error:?}"
            );
        }
        let size = read(&[("body-size", Data::Binary(b"1"))]).unwrap_err();
        assert!(matches!(
            size,
            BadMessage::WrongType {
                argument: "body-size",
                ..
            }
        ));
        assert_eq!(
            read(&[("method", Data::Int64(1))]).unwrap_err().to_string(),
            "`method` is not a STRING or a BINARY"
        );
    }

    /// `exportRuleIDs` and `detect-only` are coraza-spoa's (`application.go:80-250`); every ACK carries the rule ids
    /// (D15), and the engine mode is the application's (D30).
    #[test]
    fn notify_ignores_unknown_arguments_of_any_type() {
        let request = ok(&[
            ("exportRuleIDs", Data::Bool(true)),
            ("detect-only", Data::Bool(true)),
            ("something", Data::Binary(b"\xff")),
            ("", Data::Null),
            ("method", Data::String(b"GET")),
        ]);
        assert_eq!(request.method, b"GET");
    }

    #[test]
    fn notify_takes_the_last_of_a_repeated_argument() {
        let request = ok(&[
            ("method", Data::String(b"GET")),
            ("method", Data::String(b"PUT")),
        ]);
        assert_eq!(request.method, b"PUT");
    }

    /// HAProxy sends NULL for a fetch with no sample: the argument reads as not sent, `headers` included, which a
    /// request needs (D99). A NULL that comes after a value resets it, as coraza-spoa's loop overwrites with nil.
    #[test]
    fn notify_reads_a_null_as_an_argument_not_sent() {
        let args: Vec<_> = [
            "app",
            "id",
            "src-ip",
            "dst-ip",
            "src-port",
            "dst-port",
            "method",
            "url",
            "path",
            "query",
            "version",
            "body",
            "body-len",
            "body-size",
        ]
        .into_iter()
        .map(|name| (name, Data::Null))
        .collect();
        let request = ok(&args);
        assert_eq!(request.application, None);
        assert_eq!(request.id, "3-7-9");
        assert_eq!(request.method, b"");
        assert_eq!(request.uri, b"");
        assert_eq!(request.proto, b"");
        assert_eq!(request.body_truncated, None);
        let reset = ok(&[("method", Data::String(b"GET")), ("method", Data::Null)]);
        assert_eq!(reset.method, b"");
        let headers = spec::hdrs_bin(&[]);
        assert_eq!(
            read(&[("headers", Data::Binary(&headers)), ("headers", Data::Null)]).unwrap_err(),
            BadMessage::MissingHeaders
        );
    }

    /// The id of a NOTIFY the agent cannot read as a request is still the one HAProxy sent, or the default: the ACK of
    /// a bad message carries it (D101).
    #[test]
    fn notify_id_is_the_last_non_empty_id_of_coraza_req_else_the_default() {
        let id = |messages: &[spec::Message<'_>]| {
            let frame = spec::decode(&spec::notify(7, 9, messages));
            let FramePayload::ListOfMessages(decoded) = frame.payload() else {
                panic!("not a list of messages");
            };
            super::id(decoded, IDS)
        };
        let with = |args: Vec<(&'static str, Data<'static>)>| {
            [spec::Message {
                name: MESSAGE,
                args,
            }]
        };
        assert_eq!(id(&with(vec![("id", Data::String(b"a"))])), "a");
        assert_eq!(
            id(&with(vec![
                ("id", Data::String(b"a")),
                ("method", Data::String(b"GET")),
                ("src-port", Data::Int64(80))
            ])),
            "a",
            "the arguments after `id` leave it"
        );
        assert_eq!(
            id(&with(vec![
                ("id", Data::String(b"a")),
                ("id", Data::String(b"b"))
            ])),
            "b"
        );
        assert_eq!(id(&with(vec![("id", Data::String(b""))])), "3-7-9");
        assert_eq!(
            id(&with(vec![("id", Data::String(b"a")), ("id", Data::Null)])),
            "3-7-9"
        );
        assert_eq!(id(&with(vec![("id", Data::Int64(1))])), "3-7-9");
        assert_eq!(id(&with(vec![])), "3-7-9");
        assert_eq!(id(&[]), "3-7-9");
        assert_eq!(
            id(&with(vec![("id", Data::String("a\u{fffd}b".as_bytes()))])),
            "a\u{fffd}b"
        );
    }
}
