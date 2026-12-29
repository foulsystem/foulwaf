// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The frames HAProxy sends, read off a byte stream, and the AGENT-DISCONNECT status of each frame the agent refuses
//! (D98).
//!
//! AGENT-DISCONNECT carries a status that says why (`SPOE.txt:1102-1126`). [`Codec`] reads each frame's header before
//! it hands the frame to `spop`, and refuses it with a [`Refusal`] that knows its status.
//!
//! A frame is refused at its header, before its body is complete (HAProxy waits for the whole header,
//! `v3.2.0:src/mux_spop.c:1061-1078`): an agent that waited would buffer up to the limit for a peer that has already
//! broken the protocol. A stream that ends inside a frame is refused too. A refused frame stays in the buffer: the
//! connection ends with it.
//!
//! `spop`'s own `DecodeError::status` does not replace this module: `spop` reads the type and the flags once the whole
//! frame is in, and has another status, or none, for some refusals (D259).

// A header is read from a byte slice the peer sent: nothing indexes, and nothing overflows (D10, D39).
#![cfg_attr(
    not(test),
    deny(clippy::indexing_slicing, clippy::arithmetic_side_effects)
)]

use std::io;

use bytes::BytesMut;
use spop::{FrameType, SpopCodec, SpopFrame, StatusCode};
use thiserror::Error;
use tokio_util::codec::{Decoder, Encoder};

use crate::ack::FrameSize;

/// FIN, bit 0 of FLAGS: set on every frame (`SPOE.txt:718-721`).
const FIN: u32 = 0x1;

/// ABORT, bit 1 of FLAGS: cancels the processing of the frame (`SPOE.txt:723-724`).
const ABORT: u32 = 0x2;

/// The smallest frame: the type, one byte, the flags, four, and a stream id and a frame id of one byte each
/// (`SPOE.txt:681-686`).
const SMALLEST: u32 = 7;

/// Why a frame was refused: the connection ends, and AGENT-DISCONNECT carries [`Refusal::status`].
///
/// Each variant names its status; D98 (`docs/decisions/integration.md`) gives the reasons and the citations.
#[derive(Debug, Error)]
pub enum Refusal {
    /// The length prefix is over the limit: status 9.
    #[error("a frame of {length} bytes is over the limit of {limit}")]
    TooLarge {
        /// The length the frame declares, without its 4-byte prefix.
        length: u32,
        /// The limit it is held to.
        limit: u32,
    },
    /// The length prefix is under 7, too short for the frame's own header: status 9.
    #[error("a frame of {0} bytes is too short for its header")]
    TooShort(u32),
    /// FIN is unset: the agent never announces `fragmentation` (D16). Status 10.
    #[error("the FIN flag is unset, and fragmentation is not supported")]
    NoFin,
    /// ABORT is set: it cancels a fragmented payload, which no longer exists. Status 10.
    #[error("the ABORT flag is set, and fragmentation is not supported")]
    Abort,
    /// Bits 2 to 31 of the flags are set; they are reserved. Status 4.
    #[error("the reserved flag bits {0:#010x} are set")]
    ReservedFlags(u32),
    /// The type is not one of the specification's. Status 4.
    #[error("the frame type {0} is unknown")]
    UnknownType(u8),
    /// The type is one an agent sends, and HAProxy never does. Status 4.
    #[error("a frame of type {0:?} comes from an agent, not from HAProxy")]
    FromAgent(FrameType),
    /// The frame is complete and `spop` refused it: a bad varint or typed value, a bad payload. Status 4.
    #[error("malformed frame: {0}")]
    Malformed(io::Error),
    /// The stream ended inside a frame, with this many bytes of it held. Status 4.
    #[error("the stream ended inside a frame, after {0} bytes of it")]
    Truncated(usize),
}

impl Refusal {
    /// The status of the AGENT-DISCONNECT that answers it: 9 ([`StatusCode::BadFrameSize`]), 10
    /// ([`StatusCode::FragmentationNotSupported`]) or 4 ([`StatusCode::Invalid`]), as each variant says.
    #[must_use]
    pub const fn status(&self) -> StatusCode {
        match self {
            Self::TooLarge { .. } | Self::TooShort(_) => StatusCode::BadFrameSize,
            Self::NoFin | Self::Abort => StatusCode::FragmentationNotSupported,
            Self::ReservedFlags(_)
            | Self::UnknownType(_)
            | Self::FromAgent(_)
            | Self::Malformed(_)
            | Self::Truncated(_) => StatusCode::Invalid,
        }
    }
}

/// What [`Codec`] fails with.
#[derive(Debug, Error)]
pub enum Error {
    /// The transport failed: there is no frame to answer, and the connection closes.
    #[error(transparent)]
    Io(#[from] io::Error),
    /// A frame was refused: AGENT-DISCONNECT with [`Refusal::status`], then close.
    #[error(transparent)]
    Refused(#[from] Refusal),
}

/// Reads HAProxy's frames and writes the agent's, with `spop`'s [`SpopCodec`] behind it.
///
/// `Copy` like `spop`'s: each half of a split connection gets a copy with the negotiated size (D98).
#[derive(Clone, Copy, Debug)]
pub struct Codec(SpopCodec);

impl Codec {
    /// A codec that refuses frames over `max_frame_size`.
    #[must_use]
    pub const fn new(max_frame_size: FrameSize) -> Self {
        Self(SpopCodec::new(max_frame_size.get()))
    }
}

/// Checks the length and the header of the frame at the start of `src`, as far as `src` goes: what is not there yet
/// is not refused.
///
/// A length under `SMALLEST` is refused at once: the bytes after it belong to the next frame.
fn check(src: &[u8], limit: u32) -> Result<(), Refusal> {
    let Some((length, rest)) = src.split_first_chunk::<4>() else {
        return Ok(());
    };
    let length = u32::from_be_bytes(*length);
    if length > limit {
        return Err(Refusal::TooLarge { length, limit });
    }
    if length < SMALLEST {
        return Err(Refusal::TooShort(length));
    }
    let Some((kind, rest)) = rest.split_first() else {
        return Ok(());
    };
    // The type, then the flags, as `spop` does (`spop 0.15.0:src/parser.rs:114-139`, `src/frame.rs:220-230`), but for
    // the types an agent sends, which it refuses after the flags (D259).
    match FrameType::from_u8(*kind) {
        Err(_) => return Err(Refusal::UnknownType(*kind)),
        Ok(kind @ (FrameType::AgentHello | FrameType::AgentDisconnect | FrameType::Ack)) => {
            return Err(Refusal::FromAgent(kind));
        }
        Ok(FrameType::HaproxyHello | FrameType::HaproxyDisconnect | FrameType::Notify) => {}
    }
    let Some((flags, _)) = rest.split_first_chunk::<4>() else {
        return Ok(());
    };
    let flags = u32::from_be_bytes(*flags);
    if flags & FIN == 0 {
        return Err(Refusal::NoFin);
    }
    // Not `!(FIN | ABORT)`: the two bits are disjoint, so a `^` there would be the same mask and a mutant no test sees.
    let reserved = flags & !FIN & !ABORT;
    if reserved != 0 {
        return Err(Refusal::ReservedFlags(reserved));
    }
    if flags & ABORT != 0 {
        return Err(Refusal::Abort);
    }
    Ok(())
}

impl Decoder for Codec {
    type Item = Box<dyn SpopFrame>;
    type Error = Error;

    fn decode(&mut self, src: &mut BytesMut) -> Result<Option<Self::Item>, Error> {
        check(src, self.0.max_frame_size())?;
        // `SpopCodec::decode` does no I/O: its `io::Error` is a refusal.
        self.0
            .decode(src)
            .map_err(|error| Refusal::Malformed(error).into())
    }

    /// At the end of the stream, bytes that make no whole frame are a [`Refusal::Truncated`]: `tokio_util`'s default
    /// would report them as an I/O error, and there would be no frame to answer.
    fn decode_eof(&mut self, src: &mut BytesMut) -> Result<Option<Self::Item>, Error> {
        match self.decode(src)? {
            Some(frame) => Ok(Some(frame)),
            None if src.is_empty() => Ok(None),
            None => Err(Refusal::Truncated(src.len()).into()),
        }
    }
}

impl Encoder<Box<dyn SpopFrame>> for Codec {
    type Error = io::Error;

    fn encode(&mut self, frame: Box<dyn SpopFrame>, dst: &mut BytesMut) -> Result<(), io::Error> {
        self.0.encode(frame, dst)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use spop::frames::Ack;
    use spop::{FramePayload, VarScope};

    use super::*;
    use crate::spec::{
        self, ACK, AGENT_DISCONNECT, AGENT_HELLO, Data, FIN, HAPROXY_HELLO, Hello, Message, NOTIFY,
    };

    /// The smallest negotiable size, so that a frame at the limit stays small.
    const LIMIT: u32 = 256;

    fn codec(limit: u32) -> Codec {
        Codec::new(FrameSize::try_from(limit).expect("a size of at least 256"))
    }

    /// The first thing `bytes` decodes to, with the buffer as the decoder left it.
    fn decode(limit: u32, bytes: &[u8]) -> (Result<Option<Box<dyn SpopFrame>>, Error>, BytesMut) {
        let mut buf = BytesMut::from(bytes);
        let result = codec(limit).decode(&mut buf);
        (result, buf)
    }

    /// The refusal of `bytes`, and that the frame stays in the buffer.
    fn refused(limit: u32, bytes: &[u8]) -> Refusal {
        let (result, buf) = decode(limit, bytes);
        assert_eq!(buf.as_ref(), bytes, "a refused frame is not consumed");
        match result {
            Err(Error::Refused(refusal)) => refusal,
            other => panic!("not refused: {other:?}"),
        }
    }

    /// What the frame says, in a form that compares: its type, metadata and payload, a KV-LIST sorted.
    fn summary(frame: &dyn SpopFrame) -> String {
        let payload = match frame.payload() {
            FramePayload::KVList(items) => {
                format!("{:?}", items.into_iter().collect::<BTreeMap<_, _>>())
            }
            other => format!("{other:?}"),
        };
        format!("{:?} {:?} {payload}", frame.frame_type(), frame.metadata())
    }

    /// Decodes with `spop` alone, as the agent does without the pre-check.
    fn through_spop(bytes: &[u8]) -> String {
        summary(spec::decode(bytes).as_ref())
    }

    /// A NOTIFY whose frame is `length` bytes without its length prefix, the filler being the name of the message.
    fn notify_of_length(length: usize) -> Vec<u8> {
        (0..400)
            .map(|filler| {
                spec::notify(
                    1,
                    1,
                    &[Message {
                        name: &"x".repeat(filler),
                        args: vec![],
                    }],
                )
            })
            .find(|bytes| bytes.len() == length + 4)
            .expect("a filler of that length")
    }

    /// One frame of each type HAProxy sends.
    fn haproxy_frames() -> Vec<(&'static str, Vec<u8>)> {
        let notify = spec::notify(
            3,
            4,
            &[Message {
                name: "coraza-req",
                args: vec![
                    ("id", Data::String(b"r1")),
                    ("headers", Data::Binary(b"\0\0")),
                ],
            }],
        );
        vec![
            ("HAPROXY-HELLO", spec::haproxy_hello(&Hello::default())),
            (
                "HAPROXY-HELLO of a health check",
                spec::haproxy_hello(&Hello {
                    engine_id: None,
                    healthcheck: Some(true),
                    ..Hello::default()
                }),
            ),
            (
                "HAPROXY-DISCONNECT",
                spec::haproxy_disconnect(2, "a message"),
            ),
            ("NOTIFY", notify),
        ]
    }

    fn status(refusal: &Refusal) -> u32 {
        refusal.status().to_u32()
    }

    #[test]
    fn codec_refuses_a_length_over_the_limit_with_status_9() {
        let bytes = notify_of_length(257);
        let refusal = refused(LIMIT, &bytes);
        assert!(matches!(
            refusal,
            Refusal::TooLarge {
                length: 257,
                limit: 256
            }
        ));
        assert_eq!(status(&refusal), 9);
    }

    #[test]
    fn codec_refuses_a_length_over_the_limit_before_the_frame_arrives() {
        for length in [LIMIT + 1, u32::MAX] {
            let refusal = refused(LIMIT, &length.to_be_bytes());
            assert_eq!(status(&refusal), 9, "length {length}");
        }
    }

    #[test]
    fn codec_accepts_a_length_exactly_at_the_limit() {
        let bytes = notify_of_length(256);
        let (result, buf) = decode(LIMIT, &bytes);
        assert!(result.expect("accepted").is_some());
        assert!(buf.is_empty());
    }

    #[test]
    fn codec_refuses_a_frame_without_fin_with_status_10() {
        for flags in [0, 2, 4] {
            let refusal = refused(LIMIT, &spec::frame(NOTIFY, flags, 1, 1, &[]));
            assert!(matches!(refusal, Refusal::NoFin), "flags {flags}");
            assert_eq!(status(&refusal), 10);
        }
    }

    #[test]
    fn codec_refuses_the_abort_flag_with_status_10() {
        let refusal = refused(LIMIT, &spec::frame(NOTIFY, FIN | 2, 1, 1, &[]));
        assert!(matches!(refusal, Refusal::Abort));
        assert_eq!(status(&refusal), 10);
    }

    #[test]
    fn codec_refuses_reserved_flag_bits_with_status_4() {
        for flags in [FIN | 4, FIN | 1 << 31, FIN | 2 | 4, u32::MAX] {
            let refusal = refused(LIMIT, &spec::frame(NOTIFY, flags, 1, 1, &[]));
            assert!(
                matches!(refusal, Refusal::ReservedFlags(_)),
                "flags {flags:#x}"
            );
            assert_eq!(status(&refusal), 4);
        }
    }

    #[test]
    fn codec_refuses_an_unknown_frame_type_with_status_4() {
        for kind in [0, 4, 100, 104, 255] {
            let refusal = refused(LIMIT, &spec::frame(kind, FIN, 1, 1, &[]));
            assert!(matches!(refusal, Refusal::UnknownType(found) if found == kind));
            assert_eq!(status(&refusal), 4, "type {kind}");
        }
    }

    #[test]
    fn codec_refuses_the_frames_an_agent_sends_with_status_4() {
        for kind in [AGENT_HELLO, AGENT_DISCONNECT, ACK] {
            // Whatever the flags: no FIN and ABORT are 10 in a frame of HAProxy's.
            for flags in [FIN, 0, FIN | 2] {
                let refusal = refused(LIMIT, &spec::frame(kind, flags, 0, 0, &[]));
                assert!(
                    matches!(refusal, Refusal::FromAgent(_)),
                    "type {kind}, flags {flags}"
                );
                assert_eq!(status(&refusal), 4);
            }
        }
    }

    #[test]
    fn codec_refuses_a_payload_spop_rejects_with_status_4() {
        let repeated = spec::kv_list(&[
            ("supported-versions", Data::String(b"2.0")),
            ("max-frame-size", Data::Uint32(16380)),
            ("capabilities", Data::String(b"")),
            ("capabilities", Data::String(b"")),
        ]);
        // A NOTIFY whose value is cut short by the end of the frame: the declared length is whole, the payload is not.
        let mut cut = spec::notify(
            1,
            1,
            &[Message {
                name: "m",
                args: vec![("a", Data::String(b"abcdef"))],
            }],
        );
        cut.truncate(cut.len() - 3);
        let length = u32::try_from(cut.len() - 4).expect("fits");
        cut[..4].copy_from_slice(&length.to_be_bytes());
        for bytes in [spec::frame(HAPROXY_HELLO, FIN, 0, 0, &repeated), cut] {
            let refusal = refused(LIMIT, &bytes);
            assert!(matches!(refusal, Refusal::Malformed(_)));
            assert_eq!(status(&refusal), 4);
        }
    }

    #[test]
    fn codec_refuses_a_frame_too_short_for_its_header_with_status_9() {
        for length in 0..7_u8 {
            let mut bytes = u32::from(length).to_be_bytes().to_vec();
            bytes.extend(std::iter::repeat_n(NOTIFY, usize::from(length)));
            let refusal = refused(LIMIT, &bytes);
            assert!(
                matches!(refusal, Refusal::TooShort(found) if found == u32::from(length)),
                "length {length}"
            );
            assert_eq!(status(&refusal), 9);
        }
    }

    /// The length is read before anything after it: with a length that leaves no room for a header, the bytes that
    /// follow are the next frame's, a NOTIFY without FIN here.
    #[test]
    fn codec_refuses_a_zero_length_frame_by_its_length_and_not_by_the_next_frame() {
        let mut bytes = 0_u32.to_be_bytes().to_vec();
        bytes.extend(spec::frame(NOTIFY, 0, 1, 1, &[]));
        let refusal = refused(LIMIT, &bytes);
        assert!(matches!(refusal, Refusal::TooShort(0)));
        assert_eq!(status(&refusal), 9);
    }

    #[test]
    fn codec_refuses_a_frame_cut_by_the_end_of_the_stream_with_status_4() {
        let notify = spec::notify(1, 1, &[]);
        for cut in 1..notify.len() {
            let mut buf = BytesMut::from(notify.get(..cut).expect("a prefix"));
            let Err(Error::Refused(refusal)) = codec(LIMIT).decode_eof(&mut buf) else {
                panic!("{cut} bytes of a frame at the end of the stream are refused");
            };
            assert!(matches!(refusal, Refusal::Truncated(held) if held == cut));
            assert_eq!(status(&refusal), 4, "cut at {cut}");
            assert_eq!(buf.len(), cut, "nothing consumed");
        }
    }

    #[test]
    fn codec_ends_the_stream_cleanly_after_whole_frames() {
        let mut buf = BytesMut::new();
        let mut codec = codec(LIMIT);
        assert!(codec.decode_eof(&mut buf).expect("empty").is_none());
        buf.extend_from_slice(&spec::notify(1, 1, &[]));
        assert!(codec.decode_eof(&mut buf).expect("a frame").is_some());
        assert!(codec.decode_eof(&mut buf).expect("empty").is_none());
    }

    #[test]
    fn codec_reads_the_whole_frames_before_a_cut_one_at_the_end_of_the_stream() {
        let mut buf = BytesMut::from(spec::notify(1, 1, &[]).as_slice());
        let second = spec::notify(1, 2, &[]);
        buf.extend_from_slice(second.get(..6).expect("a prefix"));
        let mut codec = codec(LIMIT);
        assert!(codec.decode_eof(&mut buf).expect("the first").is_some());
        assert!(matches!(
            codec.decode_eof(&mut buf),
            Err(Error::Refused(Refusal::Truncated(6)))
        ));
    }

    /// HAProxy waits for the whole header (`mux_spop.c:1061-1078`), the agent for the bytes that hold the fault: it
    /// refuses as soon as they are in, and not before.
    #[test]
    fn codec_refuses_a_bad_header_as_soon_as_it_is_read() {
        let too_large = notify_of_length(300);
        let cases: [(&str, &[u8], usize); 7] = [
            ("too large", &too_large, 4),
            ("too short", &3_u32.to_be_bytes(), 4),
            ("unknown type", &spec::frame(0, FIN, 1, 1, &[]), 5),
            ("from an agent", &spec::frame(ACK, FIN, 1, 1, &[]), 5),
            ("no FIN", &spec::frame(NOTIFY, 0, 1, 1, &[]), 9),
            ("reserved bit", &spec::frame(NOTIFY, FIN | 4, 1, 1, &[]), 9),
            ("abort", &spec::frame(NOTIFY, FIN | 2, 1, 1, &[]), 9),
        ];
        for (name, bytes, needed) in cases {
            for cut in 0..needed {
                let (result, buf) = decode(LIMIT, bytes.get(..cut).expect("a prefix"));
                assert!(result.expect("not refused yet").is_none(), "{name}: {cut}");
                assert_eq!(buf.len(), cut, "{name}: {cut} bytes, none consumed");
            }
            let (result, _) = decode(LIMIT, bytes.get(..needed).expect("a prefix"));
            assert!(matches!(result, Err(Error::Refused(_))), "{name}");
        }
    }

    #[test]
    fn codec_passes_a_frame_of_each_type_haproxy_sends_as_spop_gives_it() {
        for (name, bytes) in haproxy_frames() {
            let (result, buf) = decode(16380, &bytes);
            let frame = result.expect("accepted").expect("a whole frame");
            assert_eq!(summary(frame.as_ref()), through_spop(&bytes), "{name}");
            assert!(buf.is_empty(), "{name}");
        }
    }

    #[test]
    fn codec_waits_for_the_rest_of_a_frame_split_at_every_byte() {
        for (name, bytes) in haproxy_frames() {
            for cut in 0..bytes.len() {
                let mut buf = BytesMut::from(bytes.get(..cut).expect("a prefix"));
                let mut codec = codec(16380);
                assert!(codec.decode(&mut buf).expect("not refused").is_none());
                assert_eq!(buf.len(), cut, "{name}: nothing consumed at {cut}");
                buf.extend_from_slice(bytes.get(cut..).expect("the rest"));
                let frame = codec.decode(&mut buf).expect("accepted").expect("whole");
                assert_eq!(
                    summary(frame.as_ref()),
                    through_spop(&bytes),
                    "{name}: {cut}"
                );
                assert!(buf.is_empty());
            }
        }
    }

    #[test]
    fn codec_reads_two_frames_in_one_buffer() {
        let frames = haproxy_frames();
        let mut buf = BytesMut::new();
        for (_, bytes) in &frames {
            buf.extend_from_slice(bytes);
        }
        let mut codec = codec(16380);
        for (name, bytes) in &frames {
            let frame = codec.decode(&mut buf).expect("accepted").expect("a frame");
            assert_eq!(summary(frame.as_ref()), through_spop(bytes), "{name}");
        }
        assert!(codec.decode(&mut buf).expect("accepted").is_none());
        assert!(buf.is_empty());
    }

    #[test]
    fn codec_refuses_the_frame_after_a_good_one() {
        let good = spec::notify(1, 1, &[]);
        let mut buf = BytesMut::from(good.as_slice());
        buf.extend_from_slice(&spec::frame(NOTIFY, 0, 1, 2, &[]));
        let mut codec = codec(LIMIT);
        assert!(codec.decode(&mut buf).expect("the first").is_some());
        let Err(Error::Refused(refusal)) = codec.decode(&mut buf) else {
            panic!("the second is refused");
        };
        assert_eq!(status(&refusal), 10);
    }

    #[test]
    fn codec_encodes_as_spop_does() {
        let ack = || {
            Ack::new(3, 4)
                .set_var(VarScope::Transaction, "id", "r1")
                .set_var(VarScope::Transaction, "x", "y".repeat(300))
        };
        let (mut ours, mut theirs) = (BytesMut::new(), BytesMut::new());
        codec(16380)
            .encode(Box::new(ack()), &mut ours)
            .expect("encodes");
        SpopCodec::new(16380)
            .encode(Box::new(ack()), &mut theirs)
            .expect("encodes");
        assert_eq!(ours, theirs);

        let over = codec(LIMIT)
            .encode(Box::new(ack()), &mut BytesMut::new())
            .expect_err("over the limit");
        assert_eq!(over.kind(), io::ErrorKind::InvalidInput);
    }

    #[test]
    fn codec_names_the_reason_of_each_refusal() {
        let reasons = [
            (
                refused(LIMIT, &notify_of_length(257)),
                "a frame of 257 bytes is over the limit of 256",
            ),
            (
                refused(LIMIT, &3_u32.to_be_bytes()),
                "a frame of 3 bytes is too short for its header",
            ),
            (
                refused(LIMIT, &spec::frame(NOTIFY, 0, 1, 1, &[])),
                "the FIN flag is unset, and fragmentation is not supported",
            ),
            (
                refused(LIMIT, &spec::frame(NOTIFY, FIN | 2, 1, 1, &[])),
                "the ABORT flag is set, and fragmentation is not supported",
            ),
            (
                refused(LIMIT, &spec::frame(NOTIFY, FIN | 4, 1, 1, &[])),
                "the reserved flag bits 0x00000004 are set",
            ),
            (
                refused(LIMIT, &spec::frame(9, FIN, 1, 1, &[])),
                "the frame type 9 is unknown",
            ),
            (
                refused(LIMIT, &spec::frame(ACK, FIN, 1, 1, &[])),
                "a frame of type Ack comes from an agent, not from HAProxy",
            ),
            (
                Refusal::Truncated(5),
                "the stream ended inside a frame, after 5 bytes of it",
            ),
        ];
        for (refusal, reason) in reasons {
            assert_eq!(refusal.to_string(), reason);
        }
    }
}
