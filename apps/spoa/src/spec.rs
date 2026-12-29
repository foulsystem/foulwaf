// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Test frames, written from HAProxy v3.2.0's `doc/SPOE.txt` § 3 and `doc/configuration.txt`, with its source where the
//! text is silent.
//!
//! This is the agent's oracle (D28, D15): the agent decodes what HAProxy sends and answers what HAProxy expects, so
//! its tests need frames that do not come from the code under test, nor from `spop`, which decodes them for the agent.
//! Each encoder here is checked against `spop`'s `SpopCodec` by the `encoder_agrees_with_spop_*` tests below; where
//! they differ, the specification wins and the difference is a finding (D98), noted on the test.
//!
//! Citations are line numbers of `doc/SPOE.txt` at v3.2.0. A function builds exactly what the text says, with no
//! check that the result is valid: a test of a malformed frame builds it with these functions, then alters it.

use std::net::{Ipv4Addr, Ipv6Addr};

use bytes::BytesMut;
use spop::{SpopCodec, SpopFrame};
use tokio_util::codec::Decoder;

/// HAPROXY-HELLO (`SPOE.txt:759`).
pub(crate) const HAPROXY_HELLO: u8 = 1;
/// HAPROXY-DISCONNECT (`SPOE.txt:762`).
pub(crate) const HAPROXY_DISCONNECT: u8 = 2;
/// NOTIFY (`SPOE.txt:766`).
pub(crate) const NOTIFY: u8 = 3;
/// AGENT-HELLO (`SPOE.txt:769`).
pub(crate) const AGENT_HELLO: u8 = 101;
/// AGENT-DISCONNECT (`SPOE.txt:772`).
pub(crate) const AGENT_DISCONNECT: u8 = 102;
/// ACK (`SPOE.txt:775`).
pub(crate) const ACK: u8 = 103;

/// FIN, bit 0 of FLAGS: "the FIN flag must be set on all frames" (`SPOE.txt:718-721`).
pub(crate) const FIN: u32 = 1;

/// A varint (`SPOE.txt:659-667`, "Peers encoding"): below 240 the byte itself; from 240, the low 4 bits of the
/// value in a first byte `1111 XXXX`, then what remains of `value - 240` shifted right by 4, 7 bits at a time, each
/// byte but the last with its high bit set and the next group `- 128` (HAProxy `include/haproxy/intops.h:551-581`).
pub(crate) fn varint(value: u64) -> Vec<u8> {
    let low = |bits: u64| u8::try_from(bits).expect("fits in 7 bits");
    if value < 240 {
        return vec![low(value)];
    }
    let mut bytes = vec![0xf0 | low(value & 0x0f)];
    let mut rest = (value - 240) >> 4;
    while rest >= 128 {
        bytes.push(0x80 | low(rest & 0x7f));
        rest = (rest - 128) >> 7;
    }
    bytes.push(low(rest));
    bytes
}

/// A `<STRING>` of `KV-NAME`, `MESSAGE-NAME` and of the typed data's: a varint length and the bytes
/// (`SPOE.txt:654`, `:695`, `:701`).
fn string(bytes: &[u8]) -> Vec<u8> {
    let mut out = varint(u64::try_from(bytes.len()).expect("fits"));
    out.extend_from_slice(bytes);
    out
}

/// A typed value, one variant per type of the table of `SPOE.txt:644-656`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Data<'frame> {
    Null,
    Bool(bool),
    Int32(i32),
    Uint32(u32),
    Int64(i64),
    Uint64(u64),
    Ipv4(Ipv4Addr),
    Ipv6(Ipv6Addr),
    /// Raw bytes: the specification does not say STRING is UTF-8.
    String(&'frame [u8]),
    Binary(&'frame [u8]),
}

/// `TYPED-DATA: <TYPE:4 bits><FLAGS:4 bits><DATA>` (`SPOE.txt:640`).
///
/// The text names the type first, but its table writes a boolean `<1+FLAG>` and `SPOE.txt:669-671` puts the value in
/// "the first bit in the FLAGS bitfield": the type is the low 4 bits of the byte and the flags the high 4, as in
/// HAProxy's `include/haproxy/spoe-t.h:92-97` (`SPOP_DATA_T_MASK` is 0x0F, `SPOP_DATA_FL_TRUE` 0x10). A negative
/// integer is its 64-bit two's complement, the varint of `smp->data.u.sint` (`include/haproxy/spoe.h:114-118`).
pub(crate) fn typed_data(data: Data<'_>) -> Vec<u8> {
    match data {
        Data::Null => vec![0],
        Data::Bool(value) => vec![1 | (u8::from(value) << 4)],
        Data::Int32(value) => [vec![2], varint(i64::from(value).cast_unsigned())].concat(),
        Data::Uint32(value) => [vec![3], varint(u64::from(value))].concat(),
        Data::Int64(value) => [vec![4], varint(value.cast_unsigned())].concat(),
        Data::Uint64(value) => [vec![5], varint(value)].concat(),
        Data::Ipv4(addr) => [&[6][..], &addr.octets()].concat(),
        Data::Ipv6(addr) => [&[7][..], &addr.octets()].concat(),
        Data::String(bytes) => [vec![8], string(bytes)].concat(),
        Data::Binary(bytes) => [vec![9], string(bytes)].concat(),
    }
}

/// `KV-LIST: [ <KV-NAME> <KV-VALUE> ... ]` (`SPOE.txt:700-702`). No count, no terminator: the frame's end ends it.
pub(crate) fn kv_list(pairs: &[(&str, Data<'_>)]) -> Vec<u8> {
    pairs
        .iter()
        .flat_map(|(name, value)| [string(name.as_bytes()), typed_data(*value)].concat())
        .collect()
}

/// A frame with its length prefix: `<FRAME-LENGTH:4 bytes> <FRAME-TYPE:1 byte> <FLAGS:4 bytes> <STREAM-ID:varint>
/// <FRAME-ID:varint> <FRAME-PAYLOAD>`, the length in network byte order and without itself (`SPOE.txt:676-686`).
pub(crate) fn frame(
    kind: u8,
    flags: u32,
    stream_id: u64,
    frame_id: u64,
    payload: &[u8],
) -> Vec<u8> {
    let mut body = vec![kind];
    body.extend_from_slice(&flags.to_be_bytes());
    body.extend_from_slice(&varint(stream_id));
    body.extend_from_slice(&varint(frame_id));
    body.extend_from_slice(payload);
    let mut out = u32::try_from(body.len())
        .expect("fits")
        .to_be_bytes()
        .to_vec();
    out.extend_from_slice(&body);
    out
}

/// The items of a HAPROXY-HELLO (`SPOE.txt:867-897`). The default is what HAProxy sends to a backend that has
/// `option pipelining`, with its default `tune.bufsize` of 16384 (`src/mux_spop.c:1395-1450`): always an engine id, a
/// version 4 UUID made at start (`src/flt_spoe.c:1222`, `:345-349`, `src/tools.c:6021-6040`; `mux_spop.c:1430-1439`),
/// and `healthcheck` only on a health-check connection (`mux_spop.c:1443-1449`), which has no engine id.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Hello<'frame> {
    pub(crate) supported_versions: &'frame str,
    pub(crate) max_frame_size: u32,
    pub(crate) capabilities: &'frame str,
    pub(crate) engine_id: Option<&'frame str>,
    pub(crate) healthcheck: Option<bool>,
}

/// The shape of the engine id HAProxy makes (`ha_generate_uuid_v4`): a version 4 UUID.
const ENGINE_ID: &str = "3f2b8c1e-7a4d-4e09-9b6a-5c1d2e8f7a30";

impl Default for Hello<'_> {
    fn default() -> Self {
        Self {
            supported_versions: "2.0",
            max_frame_size: 16380,
            capabilities: "pipelining",
            engine_id: Some(ENGINE_ID),
            healthcheck: None,
        }
    }
}

/// HAPROXY-HELLO: a KV-LIST, with STREAM-ID and FRAME-ID 0 (`SPOE.txt:863-865`). The items come in HAProxy's order.
pub(crate) fn haproxy_hello(hello: &Hello<'_>) -> Vec<u8> {
    let mut pairs = vec![
        (
            "supported-versions",
            Data::String(hello.supported_versions.as_bytes()),
        ),
        ("max-frame-size", Data::Uint32(hello.max_frame_size)),
        ("capabilities", Data::String(hello.capabilities.as_bytes())),
    ];
    if let Some(engine_id) = hello.engine_id {
        pairs.push(("engine-id", Data::String(engine_id.as_bytes())));
    }
    if let Some(healthcheck) = hello.healthcheck {
        pairs.push(("healthcheck", Data::Bool(healthcheck)));
    }
    frame(HAPROXY_HELLO, FIN, 0, 0, &kv_list(&pairs))
}

/// HAPROXY-DISCONNECT: "status-code" and "message", STREAM-ID and FRAME-ID 0 (`SPOE.txt:959-975`).
pub(crate) fn haproxy_disconnect(status_code: u32, message: &str) -> Vec<u8> {
    let payload = kv_list(&[
        ("status-code", Data::Uint32(status_code)),
        ("message", Data::String(message.as_bytes())),
    ]);
    frame(HAPROXY_DISCONNECT, FIN, 0, 0, &payload)
}

/// One message of a NOTIFY: its name and its arguments, named or not (`SPOE.txt:694-702`). An unnamed argument has
/// the empty name, and names may repeat.
#[derive(Clone, Debug)]
pub(crate) struct Message<'frame> {
    pub(crate) name: &'frame str,
    pub(crate) args: Vec<(&'frame str, Data<'frame>)>,
}

/// NOTIFY: `LIST-OF-MESSAGES: [ <MESSAGE-NAME> <NB-ARGS:1 byte> <KV-LIST> ... ]` (`SPOE.txt:694-695`, `:942-944`).
pub(crate) fn notify(stream_id: u64, frame_id: u64, messages: &[Message<'_>]) -> Vec<u8> {
    let payload: Vec<u8> = messages
        .iter()
        .flat_map(|message| {
            [
                string(message.name.as_bytes()),
                vec![u8::try_from(message.args.len()).expect("at most 255 arguments")],
                kv_list(&message.args),
            ]
            .concat()
        })
        .collect();
    frame(NOTIFY, FIN, stream_id, frame_id, &payload)
}

/// The value of `req.hdrs_bin`: `*(<str:header-name><str:header-value>)<empty string><empty string>`, a `str` being
/// a varint length and the bytes (HAProxy `doc/configuration.txt:25629-25640`).
pub(crate) fn hdrs_bin(headers: &[(&[u8], &[u8])]) -> Vec<u8> {
    let mut out: Vec<u8> = headers
        .iter()
        .flat_map(|(name, value)| [string(name), string(value)].concat())
        .collect();
    out.extend_from_slice(&[string(b""), string(b"")].concat());
    out
}

/// A value of a `set-var` the agent sets: HAProxy's types are richer, but the agent sets these two (D101).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Value {
    Int(i64),
    Text(String),
}

/// One `ACTION-SET-VAR` of an ACK.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SetVar {
    /// `VAR-SCOPE` (`SPOE.txt:1070-1077`): 2 is the transaction's.
    pub(crate) scope: u8,
    pub(crate) name: String,
    pub(crate) value: Value,
}

/// A whole ACK frame, read back.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Ack {
    pub(crate) stream_id: u64,
    pub(crate) frame_id: u64,
    pub(crate) vars: Vec<SetVar>,
}

/// A cursor over a frame. It panics on a short read, so a malformed ACK fails the test that built it.
struct Reader<'frame>(&'frame [u8]);

impl<'frame> Reader<'frame> {
    fn take(&mut self, count: usize) -> &'frame [u8] {
        let (head, rest) = self.0.split_at_checked(count).expect("a whole read");
        self.0 = rest;
        head
    }

    fn byte(&mut self) -> u8 {
        self.take(1)[0]
    }

    /// HAProxy's `decode_varint` (`include/haproxy/intops.h:583-612`): a first byte below 240 is the value; else
    /// it is added whole, and each next byte shifted 4, 11, 18... bits, while its high bit is set.
    fn varint(&mut self) -> u64 {
        let first = self.byte();
        let mut value = u64::from(first);
        if first < 240 {
            return value;
        }
        let mut shift = 4;
        loop {
            let next = self.byte();
            value = value.wrapping_add(u64::from(next) << shift);
            if next < 128 {
                return value;
            }
            shift += 7;
        }
    }

    fn string(&mut self) -> &'frame [u8] {
        let length = usize::try_from(self.varint()).expect("fits");
        self.take(length)
    }
}

/// The header of a frame the agent sent, as `SPOE.txt` defines it (`:676-686`): the length prefix counts the rest, the
/// type is `kind`, FIN is the only flag. Returns the two ids and a reader on the payload.
fn open(bytes: &[u8], kind: u8) -> (u64, u64, Reader<'_>) {
    let mut reader = Reader(bytes);
    let length = u32::from_be_bytes(reader.take(4).try_into().expect("four bytes"));
    assert_eq!(
        usize::try_from(length).expect("fits"),
        reader.0.len(),
        "the length prefix counts the rest of the frame"
    );
    assert_eq!(reader.byte(), kind);
    let flags = u32::from_be_bytes(reader.take(4).try_into().expect("four bytes"));
    assert_eq!(flags, FIN, "FIN and no other flag");
    let stream_id = reader.varint();
    let frame_id = reader.varint();
    (stream_id, frame_id, reader)
}

/// Reads an ACK as `SPOE.txt` defines it: the frame (`:676-686`), type 103 with FIN (`:949-954`), and a
/// `LIST-OF-ACTIONS` (`:697-698`) of `ACTION-SET-VAR`, `<SET-VAR:1><NB-ARGS:3><VAR-SCOPE:1 byte><VAR-NAME>
/// <VAR-VALUE>` (`:1066-1080`). It reads an INT64 and a STRING value, and fails on any other action or type.
pub(crate) fn ack(bytes: &[u8]) -> Ack {
    let (stream_id, frame_id, mut reader) = open(bytes, ACK);
    let mut vars = Vec::new();
    while !reader.0.is_empty() {
        assert_eq!(reader.byte(), 1, "the action is set-var");
        assert_eq!(reader.byte(), 3, "set-var has three arguments");
        let scope = reader.byte();
        let name = String::from_utf8(reader.string().to_vec()).expect("a UTF-8 name");
        let value = match reader.byte() {
            4 => Value::Int(reader.varint().cast_signed()),
            8 => Value::Text(String::from_utf8(reader.string().to_vec()).expect("UTF-8")),
            other => panic!("typed data of type {other}: the agent sets INT64 and STRING"),
        };
        vars.push(SetVar { scope, name, value });
    }
    Ack {
        stream_id,
        frame_id,
        vars,
    }
}

/// An AGENT-HELLO, read back (`SPOE.txt:905-937`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct AgentHello {
    /// `version`, a STRING: "Major.Minor".
    pub(crate) version: String,
    /// `max-frame-size`, a UINT32.
    pub(crate) max_frame_size: u32,
    /// `capabilities`, a STRING: a comma-separated list.
    pub(crate) capabilities: String,
}

/// An AGENT-DISCONNECT, read back (`SPOE.txt:979-1000`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct AgentDisconnect {
    /// `status-code`, a UINT32.
    pub(crate) status_code: u32,
    /// `message`, a STRING.
    pub(crate) message: String,
}

type Numbers = Vec<(String, u32)>;
type Texts = Vec<(String, String)>;

/// The items of a KV-LIST frame the agent sent, with STREAM-ID and FRAME-ID 0 (`SPOE.txt:909`, `:987-988`): a UINT32
/// (type 3, a varint) or a STRING (type 8), each named once.
fn agent_items(bytes: &[u8], kind: u8) -> (Numbers, Texts) {
    let (stream_id, frame_id, mut reader) = open(bytes, kind);
    assert_eq!((stream_id, frame_id), (0, 0), "the connection's frame");
    let (mut numbers, mut texts) = (Vec::new(), Vec::new());
    while !reader.0.is_empty() {
        let name = String::from_utf8(reader.string().to_vec()).expect("a UTF-8 name");
        match reader.byte() {
            3 => numbers.push((name, u32::try_from(reader.varint()).expect("a UINT32"))),
            8 => texts.push((
                name,
                String::from_utf8(reader.string().to_vec()).expect("UTF-8"),
            )),
            other => panic!("typed data of type {other}: the agent sends UINT32 and STRING"),
        }
    }
    (numbers, texts)
}

/// Reads one item by name, and fails if it is missing or repeated.
fn item<T: Clone>(items: &[(String, T)], name: &str) -> T {
    let mut found = items.iter().filter(|(key, _)| key == name);
    let value = found
        .next()
        .unwrap_or_else(|| panic!("`{name}` is mandatory"));
    assert!(found.next().is_none(), "`{name}` once");
    value.1.clone()
}

/// Reads an AGENT-HELLO: type 101, three mandatory items and no other (`SPOE.txt:912-929`).
pub(crate) fn agent_hello(bytes: &[u8]) -> AgentHello {
    let (numbers, texts) = agent_items(bytes, AGENT_HELLO);
    assert_eq!(numbers.len() + texts.len(), 3, "three items and no other");
    AgentHello {
        version: item(&texts, "version"),
        max_frame_size: item(&numbers, "max-frame-size"),
        capabilities: item(&texts, "capabilities"),
    }
}

/// Reads an AGENT-DISCONNECT: type 102, two mandatory items and no other (`SPOE.txt:990-998`).
pub(crate) fn agent_disconnect(bytes: &[u8]) -> AgentDisconnect {
    let (numbers, texts) = agent_items(bytes, AGENT_DISCONNECT);
    assert_eq!(numbers.len() + texts.len(), 2, "two items and no other");
    AgentDisconnect {
        status_code: item(&numbers, "status-code"),
        message: item(&texts, "message"),
    }
}

/// Decodes one whole frame as the agent does, with `spop`, nothing left over (D17).
pub(crate) fn decode(bytes: &[u8]) -> Box<dyn SpopFrame> {
    let mut buf = BytesMut::from(bytes);
    let frame = SpopCodec::default()
        .decode(&mut buf)
        .expect("decodes")
        .expect("a whole frame");
    assert!(buf.is_empty(), "bytes left over");
    frame
}

/// The oracle check (D28): what the encoders build, `spop` 0.15.0 decodes to the same values. Only the decoding
/// side of `spop` is used, as the agent does for frames from HAProxy (D17).
mod tests {
    use std::collections::HashMap;

    use spop::frames::FrameCapabilities;
    use spop::{
        DecodeError, FramePayload, FrameType, StatusCode, TypedData, TypedDataRef, Version,
        decode_varint, encode_varint_into,
    };

    use super::*;

    fn decode_error(bytes: &[u8]) -> std::io::Error {
        SpopCodec::default()
            .decode(&mut BytesMut::from(bytes))
            .expect_err("is refused")
    }

    /// `spop`'s view of a value, for the values that are valid UTF-8.
    fn as_spop<'frame>(data: &Data<'frame>) -> TypedDataRef<'frame> {
        match *data {
            Data::Null => TypedDataRef::Null,
            Data::Bool(v) => TypedDataRef::Bool(v),
            Data::Int32(v) => TypedDataRef::Int32(v),
            Data::Uint32(v) => TypedDataRef::UInt32(v),
            Data::Int64(v) => TypedDataRef::Int64(v),
            Data::Uint64(v) => TypedDataRef::UInt64(v),
            Data::Ipv4(v) => TypedDataRef::IPv4(v),
            Data::Ipv6(v) => TypedDataRef::IPv6(v),
            Data::String(v) => TypedDataRef::String(std::str::from_utf8(v).expect("UTF-8")),
            Data::Binary(v) => TypedDataRef::Binary(v),
        }
    }

    fn owned(data: &Data<'_>) -> TypedData {
        as_spop(data).into_owned()
    }

    const LONG: [u8; 240] = [b'x'; 240];

    /// One value of each type, at the edges of its range.
    fn every_type() -> Vec<Data<'static>> {
        vec![
            Data::Null,
            Data::Bool(false),
            Data::Bool(true),
            Data::Int32(0),
            Data::Int32(-1),
            Data::Int32(i32::MIN),
            Data::Int32(i32::MAX),
            Data::Uint32(0),
            Data::Uint32(239),
            Data::Uint32(240),
            Data::Uint32(u32::MAX),
            Data::Int64(0),
            Data::Int64(-1),
            Data::Int64(i64::MIN),
            Data::Int64(i64::MAX),
            Data::Uint64(0),
            Data::Uint64(u64::from(u32::MAX) + 1),
            Data::Uint64(u64::MAX),
            Data::Ipv4(Ipv4Addr::UNSPECIFIED),
            Data::Ipv4(Ipv4Addr::new(192, 0, 2, 1)),
            Data::Ipv4(Ipv4Addr::BROADCAST),
            Data::Ipv6(Ipv6Addr::UNSPECIFIED),
            Data::Ipv6(Ipv6Addr::LOCALHOST),
            Data::Ipv6(Ipv6Addr::new(0x2001, 0xdb8, 0, 1, 0xa, 0xb, 0xc, 0xffff)),
            Data::String(b""),
            Data::String(b"GET"),
            Data::String("é\0ü".as_bytes()),
            Data::String(&LONG[..239]),
            Data::String(&LONG),
            Data::Binary(b""),
            Data::Binary(b"\x00\x01\xff"),
            Data::Binary(&LONG),
        ]
    }

    /// Values at each end of each varint length (`SPOE.txt:662-666`), with the length of its encoding.
    const VARINT_BOUNDARIES: [(u64, usize); 14] = [
        (0, 1),
        (239, 1),
        (240, 2),
        (2287, 2),
        (2288, 3),
        (264_431, 3),
        (264_432, 4),
        (33_818_863, 4),
        (33_818_864, 5),
        (4_328_786_159, 5),
        (4_328_786_160, 6),
        (4_294_967_295, 5),
        (u64::MAX - 1, 10),
        (u64::MAX, 10),
    ];

    #[test]
    fn encoder_agrees_with_spop_varint() {
        for (value, len) in VARINT_BOUNDARIES {
            let ours = varint(value);
            assert_eq!(ours.len(), len, "{value}");
            let mut theirs = Vec::new();
            encode_varint_into(value, &mut theirs);
            assert_eq!(ours, theirs, "{value}");
            let trailer = [ours.as_slice(), b"rest"].concat();
            assert_eq!(
                decode_varint(&trailer),
                Ok((&b"rest"[..], value)),
                "{value}"
            );
        }
    }

    /// Bytes that `SPOE.txt` and HAProxy's source fix, written by hand: the encoder is not its own oracle.
    #[test]
    fn spec_examples_encode_to_their_bytes() {
        assert_eq!(varint(240), [0xf0, 0x00]);
        assert_eq!(varint(2288), [0xf0, 0x80, 0x00]);
        assert_eq!(typed_data(Data::Null), [0x00]);
        assert_eq!(typed_data(Data::Bool(false)), [0x01]);
        assert_eq!(typed_data(Data::Bool(true)), [0x11]);
        assert_eq!(typed_data(Data::Uint32(5)), [0x03, 5]);
        assert_eq!(
            typed_data(Data::Ipv4(Ipv4Addr::new(1, 2, 3, 4))),
            [6, 1, 2, 3, 4]
        );
        assert_eq!(typed_data(Data::String(b"ab")), [8, 2, b'a', b'b']);
        assert_eq!(typed_data(Data::Binary(b"")), [9, 0]);
        assert_eq!(
            kv_list(&[("a", Data::Null)]),
            [1, b'a', 0],
            "no count, no terminator"
        );
        assert_eq!(
            frame(NOTIFY, FIN, 1, 2, &[]),
            [0, 0, 0, 7, 3, 0, 0, 0, 1, 1, 2],
            "length, type, flags, stream, frame"
        );
        assert_eq!(hdrs_bin(&[(b"a", b"b")]), [1, b'a', 1, b'b', 0, 0]);
    }

    /// What `SPOE.txt:1066-1080` fixes for one `set-var`, written by hand.
    #[test]
    fn spec_example_of_an_ack_reads_back() {
        let bytes = [
            0, 0, 0, 22, // the rest of the frame
            103, 0, 0, 0, 1, 1, 2, // ACK, FIN, stream 1, frame 2
            1, 3, 2, 1, b'a', 4, 5, // set-var, 3 arguments, transaction, "a", INT64 5
            1, 3, 2, 1, b'b', 8, 1,
            b'x', // set-var, 3 arguments, transaction, "b", STRING "x"
        ];
        let read = ack(&bytes);
        assert_eq!((read.stream_id, read.frame_id), (1, 2));
        assert_eq!(
            read.vars,
            [
                SetVar {
                    scope: 2,
                    name: "a".into(),
                    value: Value::Int(5)
                },
                SetVar {
                    scope: 2,
                    name: "b".into(),
                    value: Value::Text("x".into())
                },
            ]
        );
    }

    /// The reading of an ACK agrees with `spop`'s writing of one, over the varint boundaries and both value types.
    #[test]
    fn encoder_agrees_with_spop_ack() {
        use spop::VarScope;
        use spop::frames::Ack as SpopAck;
        use tokio_util::codec::Encoder;

        let ints = [0, 239, 240, 2287, 2288, -1, i64::MAX, i64::MIN];
        let texts = [
            "",
            "deny",
            &"x".repeat(239),
            &"y".repeat(240),
            &"z".repeat(3000),
        ];
        for (stream, frame) in [(0, 0), (239, 240), (u64::MAX, u64::MAX)] {
            let mut sent = SpopAck::new(stream, frame);
            let mut expected = Vec::new();
            for (index, value) in ints.iter().enumerate() {
                let name = format!("i{index}");
                sent = sent.set_var(VarScope::Transaction, &name, *value);
                expected.push(SetVar {
                    scope: 2,
                    name,
                    value: Value::Int(*value),
                });
            }
            for (index, value) in texts.iter().enumerate() {
                let name = "t".repeat(index * 100 + 1);
                sent = sent.set_var(VarScope::Transaction, &name, *value);
                expected.push(SetVar {
                    scope: 2,
                    name,
                    value: Value::Text((*value).to_owned()),
                });
            }
            let mut buf = BytesMut::new();
            SpopCodec::default()
                .encode(Box::new(sent), &mut buf)
                .expect("encodes");
            let read = ack(&buf);
            assert_eq!((read.stream_id, read.frame_id), (stream, frame));
            assert_eq!(read.vars, expected);
        }
    }

    #[test]
    fn encoder_agrees_with_spop_typed_data() {
        for data in every_type() {
            let bytes = typed_data(data);
            assert_eq!(
                TypedData::from_bytes(&bytes),
                Some(owned(&data)),
                "{data:?}"
            );
        }
    }

    #[test]
    fn encoder_agrees_with_spop_kv_list_of_every_type() {
        // A KV-LIST is a frame payload on its own only in HELLO and DISCONNECT, whose keys are fixed, so the values
        // go through a message's arguments, which have the same layout.
        let args: Vec<(&str, Data<'_>)> = every_type()
            .into_iter()
            .enumerate()
            .map(|(index, data)| (["a", "bb", "ccc"][index % 3], data))
            .collect();
        let frame = decode(&notify(
            7,
            9,
            &[Message {
                name: "m",
                args: args.clone(),
            }],
        ));
        let FramePayload::ListOfMessages(messages) = frame.payload() else {
            panic!("not a list of messages");
        };
        let [message] = messages else {
            panic!("not one message");
        };
        let decoded: Vec<_> = message.args().collect();
        let expected: Vec<_> = args.iter().map(|(n, d)| (*n, as_spop(d))).collect();
        assert_eq!(decoded, expected);
    }

    #[test]
    fn encoder_agrees_with_spop_notify() {
        let headers = hdrs_bin(&[(b"host", b"a")]);
        let bytes = notify(
            1,
            2,
            &[Message {
                name: "coraza-req",
                args: vec![
                    ("app", Data::String(b"default")),
                    ("src-ip", Data::Ipv4(Ipv4Addr::new(10, 0, 0, 1))),
                    ("src-port", Data::Int64(51234)),
                    ("headers", Data::Binary(&headers)),
                ],
            }],
        );
        let frame = decode(&bytes);
        assert_eq!(*frame.frame_type(), FrameType::Notify);
        let metadata = frame.metadata();
        assert!(metadata.flags.is_fin());
        assert!(!metadata.flags.is_abort());
        assert_eq!((metadata.stream_id, metadata.frame_id), (1, 2));
        let FramePayload::ListOfMessages(messages) = frame.payload() else {
            panic!("not a list of messages");
        };
        let [message] = messages else {
            panic!("not one message");
        };
        assert_eq!(message.name(), "coraza-req");
        assert_eq!(
            message.args().collect::<Vec<_>>(),
            [
                ("app", TypedDataRef::String("default")),
                ("src-ip", TypedDataRef::IPv4(Ipv4Addr::new(10, 0, 0, 1))),
                ("src-port", TypedDataRef::Int64(51234)),
                ("headers", TypedDataRef::Binary(&headers)),
            ]
        );
    }

    #[test]
    fn encoder_agrees_with_spop_notify_with_several_messages() {
        let messages = [
            Message {
                name: "first",
                args: vec![("k", Data::Uint64(u64::MAX))],
            },
            Message {
                name: "no-args",
                args: vec![],
            },
            Message {
                name: "",
                args: vec![("", Data::Null), ("", Data::Bool(true)), ("k", Data::Null)],
            },
        ];
        let frame = decode(&notify(0, 0, &messages));
        let FramePayload::ListOfMessages(decoded) = frame.payload() else {
            panic!("not a list of messages");
        };
        assert_eq!(decoded.len(), messages.len());
        for (decoded, expected) in decoded.iter().zip(&messages) {
            assert_eq!(decoded.name(), expected.name);
            let args: Vec<_> = decoded.args().collect();
            let expected: Vec<_> = expected
                .args
                .iter()
                .map(|(n, d)| (*n, as_spop(d)))
                .collect();
            assert_eq!(args, expected);
        }
    }

    #[test]
    fn encoder_agrees_with_spop_notify_ids_and_the_most_arguments() {
        for (stream_id, _) in VARINT_BOUNDARIES {
            for frame_id in [0, stream_id] {
                let frame = decode(&notify(stream_id, frame_id, &[]));
                let metadata = frame.metadata();
                assert_eq!(
                    (metadata.stream_id, metadata.frame_id),
                    (stream_id, frame_id)
                );
            }
        }
        let args: Vec<_> = (0..255).map(|_| ("n", Data::Null)).collect();
        let frame = decode(&notify(1, 1, &[Message { name: "m", args }]));
        let FramePayload::ListOfMessages([message]) = frame.payload() else {
            panic!("not one message");
        };
        assert_eq!(message.args().count(), 255);
    }

    fn hello_of(bytes: &[u8]) -> (Box<dyn SpopFrame>, HashMap<String, TypedData>) {
        let frame = decode(bytes);
        assert_eq!(*frame.frame_type(), FrameType::HaproxyHello);
        let metadata = frame.metadata();
        assert!(metadata.flags.is_fin());
        assert_eq!((metadata.stream_id, metadata.frame_id), (0, 0));
        let FramePayload::KVList(items) = frame.payload() else {
            panic!("not a KV-LIST");
        };
        (frame, items)
    }

    #[test]
    fn encoder_agrees_with_spop_haproxy_hello() {
        let (frame, items) = hello_of(&haproxy_hello(&Hello::default()));
        let hello = frame.as_haproxy_hello().expect("a hello");
        assert_eq!(hello.supported_versions, [Version::new(2, 0, 0)]);
        assert_eq!(hello.max_frame_size, 16380);
        assert_eq!(hello.capabilities, [FrameCapabilities::Pipelining]);
        assert_eq!(hello.healthcheck, None);
        assert_eq!(hello.engine_id.as_deref(), Some(ENGINE_ID));
        assert_eq!(items.len(), 4);
    }

    /// A health-check connection has no agent, so no engine id, and sends `healthcheck` true (`mux_spop.c:1430`,
    /// `:1443-1449`).
    #[test]
    fn encoder_agrees_with_spop_haproxy_hello_of_a_health_check() {
        let hello = Hello {
            engine_id: None,
            healthcheck: Some(true),
            ..Hello::default()
        };
        let (frame, items) = hello_of(&haproxy_hello(&hello));
        let decoded = frame.as_haproxy_hello().expect("a hello");
        assert_eq!(decoded.healthcheck, Some(true));
        assert_eq!(decoded.engine_id, None);
        assert_eq!(items.len(), 4);
    }

    /// The start of a HAPROXY-HELLO is a literal in HAProxy, `mux_spop.c:1388-1390`: the length, still zero, the type 1,
    /// the flags 1 (FIN), the stream-id 0 and the frame-id 0. HAProxy then fills the length with the size of the rest
    /// of the frame, in network byte order (`:1455`, `spop_set_frame_size`, `:995-998`).
    #[test]
    fn haproxy_hello_header_is_the_literal_of_mux_spop_with_the_length_filled() {
        const LITERAL: &[u8; 11] = b"\x00\x00\x00\x00\x01\x00\x00\x00\x01\x00\x00";
        let hello = haproxy_hello(&Hello::default());
        let length = u32::try_from(hello.len() - 4).expect("fits");
        assert_eq!(hello.get(..4), Some(&length.to_be_bytes()[..]));
        assert_eq!(hello.get(4..11), Some(&LITERAL[4..]));
    }

    #[test]
    fn encoder_agrees_with_spop_haproxy_hello_with_every_item() {
        for healthcheck in [true, false] {
            let hello = Hello {
                supported_versions: "2.0",
                max_frame_size: 256,
                capabilities: "pipelining",
                engine_id: Some("1a2b3c"),
                healthcheck: Some(healthcheck),
            };
            let (frame, items) = hello_of(&haproxy_hello(&hello));
            let decoded = frame.as_haproxy_hello().expect("a hello");
            assert_eq!(decoded.max_frame_size, 256);
            assert_eq!(decoded.healthcheck, Some(healthcheck));
            assert_eq!(decoded.engine_id.as_deref(), Some("1a2b3c"));
            assert_eq!(items.len(), 5);
        }
    }

    #[test]
    fn encoder_agrees_with_spop_haproxy_hello_without_capabilities() {
        let hello = Hello {
            capabilities: "",
            max_frame_size: u32::MAX,
            ..Hello::default()
        };
        let (frame, _) = hello_of(&haproxy_hello(&hello));
        let decoded = frame.as_haproxy_hello().expect("a hello");
        assert_eq!(decoded.capabilities, []);
        assert_eq!(decoded.max_frame_size, u32::MAX);
    }

    #[test]
    fn encoder_agrees_with_spop_haproxy_disconnect() {
        let frame = decode(&haproxy_disconnect(10, "frame is too big"));
        assert_eq!(*frame.frame_type(), FrameType::HaproxyDisconnect);
        let metadata = frame.metadata();
        assert!(metadata.flags.is_fin());
        assert_eq!((metadata.stream_id, metadata.frame_id), (0, 0));
        let FramePayload::KVList(items) = frame.payload() else {
            panic!("not a KV-LIST");
        };
        assert_eq!(
            items,
            HashMap::from([
                ("status-code".to_owned(), TypedData::UInt32(10)),
                (
                    "message".to_owned(),
                    TypedData::String("frame is too big".to_owned())
                ),
            ])
        );
    }

    /// The reading of an AGENT-HELLO agrees with `spop`'s writing of one, over the varint boundaries of the size.
    #[test]
    fn reader_agrees_with_spop_agent_hello() {
        use spop::frames::AgentHello as SpopHello;
        use tokio_util::codec::Encoder;

        for size in [256, 16380, 239, 240, 2288, 1 << 20, u32::MAX] {
            let sent = SpopHello {
                version: Version::new(2, 0, 0),
                max_frame_size: size,
                capabilities: vec![FrameCapabilities::Pipelining],
            };
            let mut buf = BytesMut::new();
            SpopCodec::default()
                .encode(Box::new(sent), &mut buf)
                .expect("encodes");
            assert_eq!(
                agent_hello(&buf),
                AgentHello {
                    version: "2.0".to_owned(),
                    max_frame_size: size,
                    capabilities: "pipelining".to_owned(),
                }
            );
        }
    }

    /// The reading of an AGENT-DISCONNECT agrees with `spop`'s writing of one.
    #[test]
    fn reader_agrees_with_spop_agent_disconnect() {
        use spop::frames::AgentDisconnect as SpopDisconnect;
        use tokio_util::codec::Encoder;

        for (status_code, message) in [(0, "normal"), (10, ""), (u32::MAX, "é")] {
            let sent = SpopDisconnect {
                status_code,
                message: message.to_owned(),
            };
            let mut buf = BytesMut::new();
            SpopCodec::default()
                .encode(Box::new(sent), &mut buf)
                .expect("encodes");
            assert_eq!(
                agent_disconnect(&buf),
                AgentDisconnect {
                    status_code,
                    message: message.to_owned(),
                }
            );
        }
    }

    #[test]
    fn encoder_agrees_with_spop_frames_split_at_every_byte() {
        let bytes = notify(
            300,
            400,
            &[Message {
                name: "m",
                args: vec![("a", Data::String(b"bc"))],
            }],
        );
        for cut in 0..bytes.len() {
            let mut buf = BytesMut::from(&bytes[..cut]);
            assert!(
                SpopCodec::default()
                    .decode(&mut buf)
                    .expect("not an error")
                    .is_none(),
                "cut at {cut}"
            );
        }
    }

    // What follows is where `spop` 0.15.0 differs from the specification, or goes beyond it: findings (D98, D259). Each
    // test pins the behaviour the agent works around, so a `spop` release that changes it shows here.

    /// FINDING: `spop` turns a STRING that is not UTF-8 into text with U+FFFD, so the original bytes are lost
    /// (`SPOE.txt:654` says only "bytes"). The agent reads the headers from BINARY (`req.hdrs_bin`) or, for the
    /// string form, needs the raw bytes: upstream change pending (D98).
    #[test]
    fn spop_replaces_invalid_utf8_in_string_arguments() {
        let bytes = notify(
            1,
            1,
            &[Message {
                name: "m",
                args: vec![("s", Data::String(b"a\xffb"))],
            }],
        );
        let frame = decode(&bytes);
        let FramePayload::ListOfMessages([message]) = frame.payload() else {
            panic!("not one message");
        };
        assert_eq!(message.get("s"), Some(TypedDataRef::String("a\u{fffd}b")));
    }

    /// FINDING: `spop` refuses a bad type or bad flags once the whole frame is in, and not at the header that holds them
    /// (`parser.rs:106-139`): `codec.rs` reads the header first (D259).
    #[test]
    fn spop_refuses_a_bad_header_only_when_the_frame_is_whole() {
        for (kind, flags) in [
            (0, FIN),
            (ACK, FIN),
            (NOTIFY, 0),
            (NOTIFY, FIN | 2),
            (NOTIFY, FIN | 4),
        ] {
            let bytes = frame(kind, flags, 1, 1, &[0; 100]);
            let mut cut = BytesMut::from(&bytes[..bytes.len() - 1]);
            let waits = SpopCodec::default().decode(&mut cut).expect("no refusal");
            assert!(waits.is_none(), "type {kind}, flags {flags}");
            decode_error(&bytes);
        }
    }

    /// FINDING: a frame too short for its header has status 4 from `spop`, where HAProxy gives 9
    /// (`v3.2.0:src/mux_spop.c:1082`, `:2132`), as `codec.rs` does (D98).
    #[test]
    fn spop_gives_a_frame_too_short_for_its_header_status_4() {
        let error = decode_error(&[0, 0, 0, 1, NOTIFY]);
        let refusal = error.downcast::<DecodeError>().expect("a refusal");
        assert_eq!(refusal.status(), StatusCode::Invalid);
    }

    /// FINDING: `spop` refuses a frame with the ABORT flag (`parser.rs:133-139`); the specification defines it as
    /// "the processing of the current frame must be cancelled" (`SPOE.txt:723-724`). HAProxy v3.2.0 defines the
    /// flag (`include/haproxy/spoe-t.h:50`) and uses it nowhere, so it never sends it.
    #[test]
    fn spop_refuses_the_abort_flag() {
        let error = decode_error(&frame(NOTIFY, FIN | 2, 1, 1, &[]));
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
    }

    /// `SPOE.txt:718-721`: "the FIN flag must be set on all frames"; `spop` refuses one without.
    #[test]
    fn spop_refuses_a_frame_without_fin() {
        let error = decode_error(&frame(NOTIFY, 0, 1, 1, &[]));
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
    }

    /// FINDING: a KV-LIST with a repeated key is refused by `spop` for HELLO (`parser.rs:256-258`); the
    /// specification is silent on it. HAProxy sends each key once.
    #[test]
    fn spop_refuses_a_hello_with_a_repeated_key() {
        let payload = kv_list(&[
            ("supported-versions", Data::String(b"2.0")),
            ("max-frame-size", Data::Uint32(16380)),
            ("capabilities", Data::String(b"")),
            ("capabilities", Data::String(b"")),
        ]);
        let error = decode_error(&frame(HAPROXY_HELLO, FIN, 0, 0, &payload));
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
    }
}
