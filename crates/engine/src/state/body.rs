//! The request body: what the transaction keeps of it, and the `urlencoded` processor (D59).
//!
//! Intake mirrors `WriteRequestBody` and `ProcessRequestBody` of Coraza
//! (`coraza 4e7f9751:internal/corazawaf/transaction.go:960-1015`, `:1104-1194`). The buffer is the transaction's own
//! `Vec`: the integration lends each chunk for the call, so nothing here can borrow it (D57).

use std::borrow::Cow;

use super::{Collections, Variable};
use crate::compile::BodyConfig;
use crate::seclang::LimitAction;

/// The body going past `SecRequestBodyLimit` under the `Reject` action.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct OverLimit;

/// What the transaction holds of the body.
#[derive(Debug)]
pub(super) struct Body {
    config: BodyConfig,
    buffer: Vec<u8>,
    /// Set by the chunk that went past the limit under `Reject`: every later chunk is refused too.
    rejected: bool,
    /// `ctl:forceRequestBodyVariable=On`.
    force_variable: bool,
}

impl Body {
    pub(super) fn new(config: BodyConfig) -> Self {
        Self {
            config,
            buffer: Vec::new(),
            rejected: false,
            force_variable: false,
        }
    }
}

/// How `ProcessRequestBody` handles a body, from the value of `REQBODY_PROCESSOR`.
enum Processor {
    /// No processor named: the body is read by no one, and raises no error (`transaction.go:1147-1151`).
    None,
    Urlencoded,
    /// A processor Coraza has and this engine has not yet: `json` and `xml` (M1), `multipart` (M2). The body flows
    /// through unparsed, with no error (D59).
    NotYet,
    /// A name Coraza has no processor for. `RAW` is one on purpose: Coraza has it, CRS never selects it, and a
    /// `ctl:requestBodyProcessor=RAW` here is `REQBODY_ERROR` (D59).
    Unknown,
}

impl Processor {
    /// `strings.ToLower` of the value, then the registry lookup (`transaction.go:1146-1157`,
    /// `internal/bodyprocessors/bodyprocessors.go:25-31`).
    fn named(name: &[u8]) -> Self {
        let is = |wanted: &[u8]| name.eq_ignore_ascii_case(wanted);
        if name.is_empty() {
            Self::None
        } else if is(b"urlencoded") {
            Self::Urlencoded
        } else if is(b"multipart") || is(b"json") || is(b"xml") {
            Self::NotYet
        } else {
            Self::Unknown
        }
    }
}

impl Collections<'_> {
    /// `WriteRequestBody`: keeps `chunk`, up to `SecRequestBodyLimit` bytes in all.
    ///
    /// A chunk that brings the body to the limit or past it (`transaction.go:992`: `>=`, so a body of exactly the
    /// limit counts) sets `INBOUND_DATA_ERROR`; then `Reject` refuses it and every later one, and `ProcessPartial`
    /// keeps what fits and drops the rest. Nothing is kept or flagged without `SecRequestBodyAccess On`
    /// (`transaction.go:965-967`).
    ///
    /// No chunk is refused for coming after [`Collections::process_body`]: Coraza has no guard there either (D59).
    /// The chunk is copied into the buffer, the one copy of the intake (D59).
    ///
    /// The caller does not call this when `SecRuleEngine` is `Off` (`transaction.go:961-963`).
    ///
    /// # Errors
    ///
    /// [`OverLimit`] when the action is `Reject` and the body reached the limit: the caller interrupts with 413
    /// (`transaction.go:948-955`).
    pub(crate) fn write_body(&mut self, chunk: &[u8]) -> Result<(), OverLimit> {
        if !self.body.config.access {
            return Ok(());
        }
        if self.body.rejected {
            return Err(OverLimit);
        }
        let room = self
            .body
            .config
            .limit
            .get()
            .saturating_sub(self.body.buffer.len());
        // At the limit already: only `ProcessPartial` gets here, and it drops the chunk (`:976-978`).
        if room == 0 {
            return Ok(());
        }
        let mut kept = chunk;
        if chunk.len() >= room {
            self.set_scalar(Variable::InboundDataError, Cow::Borrowed(b"1"));
            match self.body.config.action {
                LimitAction::Reject => {
                    self.body.rejected = true;
                    return Err(OverLimit);
                }
                // `chunk.len() >= room` here, so the `min` never bites: it only keeps the split in range.
                LimitAction::ProcessPartial => kept = chunk.split_at(room.min(chunk.len())).0,
            }
        }
        self.body.buffer.extend_from_slice(kept);
        Ok(())
    }

    /// The integration cut the body short (D35): `INBOUND_DATA_ERROR`, as for a body past the limit. Nothing else
    /// changes: the bytes that came are processed, and a cut body is not a body error.
    ///
    /// Without `SecRequestBodyAccess On` the flag stays unset, as Coraza's own intake flag does: `WriteRequestBody`
    /// returns at `transaction.go:965-967`, before `:993` sets it. The caller handles `SecRuleEngine Off`.
    pub(crate) fn mark_body_truncated(&mut self) {
        if self.body.config.access {
            self.set_scalar(Variable::InboundDataError, Cow::Borrowed(b"1"));
        }
    }

    /// `ctl:requestBodyProcessor=name`: `REQBODY_PROCESSOR` is the name in upper case (`coraza
    /// 4e7f9751:internal/actions/ctl.go:260-267`). The caller checks the phase.
    pub(crate) fn set_body_processor(&mut self, name: &str) {
        self.set_scalar(
            Variable::ReqbodyProcessor,
            Cow::Owned(name.to_uppercase().into_bytes()),
        );
    }

    /// `ctl:forceRequestBodyVariable` (`ctl.go:210-222`).
    pub(crate) fn force_body_variable(&mut self, on: bool) {
        self.body.force_variable = on;
    }

    /// `ProcessRequestBody` up to the rules of phase 2 (`transaction.go:1104-1194`): picks the processor and runs
    /// it over what `write_body` kept.
    ///
    /// Nothing happens without `SecRequestBodyAccess On` or with an empty body. With no processor named, `ctl:
    /// forceRequestBodyVariable=On` makes it `URLENCODED`; a body with no processor stays unparsed. A processor
    /// that does not exist is `REQBODY_ERROR`, with the message rule 200002 logs (`:1797-1802`); Coraza also sets
    /// `REQBODY_PROCESSOR_ERROR` and its message there, which this engine does not carry (D59).
    pub(crate) fn process_body(&mut self) {
        if !self.body.config.access || self.body.buffer.is_empty() {
            return;
        }
        let mut processor = self
            .scalar(Variable::ReqbodyProcessor)
            .map_or(Processor::None, |stored| Processor::named(&stored.value));
        if matches!(processor, Processor::None) && self.body.force_variable {
            self.set_scalar(Variable::ReqbodyProcessor, Cow::Borrowed(b"URLENCODED"));
            processor = Processor::Urlencoded;
        }
        match processor {
            Processor::None | Processor::NotYet => {}
            Processor::Urlencoded => self.parse_urlencoded(),
            Processor::Unknown => {
                // Only this path needs the name, so only this path copies it.
                let name = self
                    .scalar(Variable::ReqbodyProcessor)
                    .map_or_default(|stored| stored.value.to_vec());
                let message = format!("{}: invalid body processor", String::from_utf8_lossy(&name));
                self.set_scalar(Variable::ReqbodyError, Cow::Borrowed(b"1"));
                self.set_scalar(Variable::ReqbodyErrorMsg, Cow::Owned(message.into_bytes()));
            }
        }
    }

    /// The `urlencoded` processor (`internal/bodyprocessors/urlencoded.go:17-40`): the pairs of the body go to
    /// `ARGS_POST` as the query string's go to `ARGS_GET`, up to the argument limit; the body is `REQUEST_BODY`.
    ///
    /// The values are owned, as the body is (D57). It never fails: a `%` that is no escape stays as it is
    /// (`internal/url/url.go:100-135`), so `REQBODY_ERROR` and `URLENCODED_ERROR` have no cause here.
    fn parse_urlencoded(&mut self) {
        // Taken out of `self` first: the pairs borrow the body, and `self` is borrowed mutably while they are added.
        let body = std::mem::take(&mut self.body.buffer);
        let found = super::target::QueryPairs::parse(&body, self.argument_limit.get());
        let truncated = found.truncated;
        for (name, value) in found.pairs {
            self.add_post_argument(
                Cow::Owned(name.into_owned()),
                Cow::Owned(value.into_owned()),
            );
        }
        if truncated {
            self.set_scalar(Variable::ArgumentsLimitReached, Cow::Borrowed(b"1"));
        }
        self.set_scalar(
            Variable::RequestBodyLength,
            Cow::Owned(body.len().to_string().into_bytes()),
        );
        self.set_scalar(Variable::RequestBody, Cow::Owned(body));
    }
}

#[cfg(test)]
mod parity;
#[cfg(test)]
mod tests;
