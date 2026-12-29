// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The request body: what the transaction keeps of it, and the `urlencoded`, `json`, `xml` and `multipart` processors
//! (D59, D65, D68).
//!
//! Intake mirrors `WriteRequestBody` and `ProcessRequestBody` of Coraza
//! (`coraza v3.9.0:internal/corazawaf/transaction.go:1209-1265`, `:1355-1463`). The buffer is the transaction's own
//! `Vec`: the integration lends each chunk for the call, so nothing here can borrow it (D57).

use std::borrow::Cow;

use super::{Collections, Variable};
use crate::compile::BodyConfig;
use crate::deadline::Deadline;
use crate::seclang::LimitAction;

/// The body going past `SecRequestBodyLimit` under the `Reject` action.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct OverLimit;

/// Whether `DetectionOnly` makes the limit action `ProcessPartial` (D135): it does when the WAF and the transaction
/// both run `DetectionOnly` (`coraza v3.9.0:waf.go:120-133`, `internal/corazawaf/transaction.go:1188-1196`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Partial {
    /// The action is `ProcessPartial`.
    Forced,
    /// The action is the one `SecRequestBodyLimitAction` wrote.
    AsWritten,
}

/// What the transaction holds of the body.
#[derive(Debug)]
pub(super) struct Body {
    config: BodyConfig,
    buffer: Vec<u8>,
    /// Set by the chunk that went past the limit under `Reject`: every later chunk is refused too.
    rejected: bool,
    /// `ctl:forceRequestBodyVariable=On`.
    force_variable: bool,
    /// The body kept is a prefix: the integration cut it short ([`Collections::mark_body_truncated`], D35) or a
    /// refused chunk left what came before it (D92). A processor that finds the cut tail malformed does not report it.
    truncated: bool,
}

impl Body {
    pub(super) fn new(config: BodyConfig) -> Self {
        Self {
            config,
            buffer: Vec::new(),
            rejected: false,
            force_variable: false,
            truncated: false,
        }
    }
}

/// How `ProcessRequestBody` handles a body, from the value of `REQBODY_PROCESSOR`.
enum Processor {
    /// No processor named: the body is read by no one, and raises no error (`transaction.go:1419-1423`).
    None,
    Urlencoded,
    Json,
    Xml,
    Multipart,
    /// A name Coraza has no processor for. `RAW` is one on purpose: Coraza has it, CRS never selects it, and a
    /// `ctl:requestBodyProcessor=RAW` here is `REQBODY_ERROR` (D59).
    Unknown,
}

impl Processor {
    /// `strings.ToLower` of the value, then the registry lookup (`transaction.go:1418-1429`,
    /// `internal/bodyprocessors/bodyprocessors.go:25-31`).
    fn named(name: &[u8]) -> Self {
        let is = |wanted: &[u8]| name.eq_ignore_ascii_case(wanted);
        if name.is_empty() {
            Self::None
        } else if is(b"urlencoded") {
            Self::Urlencoded
        } else if is(b"json") {
            Self::Json
        } else if is(b"xml") {
            Self::Xml
        } else if is(b"multipart") {
            Self::Multipart
        } else {
            Self::Unknown
        }
    }
}

impl Collections<'_> {
    /// `WriteRequestBody`: keeps `chunk`, up to `SecRequestBodyLimit` bytes in all.
    ///
    /// A chunk that brings the body to the limit or past it (`transaction.go:1241`: `>=`, so a body of exactly the
    /// limit counts) sets `INBOUND_DATA_ERROR`; then `Reject` refuses it and every later one, and `ProcessPartial`
    /// keeps what fits and drops the rest. Nothing is kept or flagged without `SecRequestBodyAccess On`
    /// (`transaction.go:1214-1216`).
    ///
    /// No chunk is refused for coming after [`Collections::process_body`]: Coraza has no guard there either (D59).
    /// The chunk is copied into the buffer, the one copy of the intake (D59).
    ///
    /// The caller does not call this when `SecRuleEngine` is `Off` (`transaction.go:1210-1212`), and says with `partial`
    /// when `DetectionOnly` makes the action `ProcessPartial`, whatever `SecRequestBodyLimitAction` says (D135).
    ///
    /// # Errors
    ///
    /// [`OverLimit`] when the action is `Reject` and the body reached the limit: the caller rejects the body, 413
    /// enforced or recorded (D92, `transaction.go:1163-1170`).
    pub(crate) fn write_body(&mut self, chunk: &[u8], partial: Partial) -> Result<(), OverLimit> {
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
        // At the limit already: only `ProcessPartial` gets here, and it drops the chunk (`:1225-1227`).
        if room == 0 {
            return Ok(());
        }
        let mut kept = chunk;
        if chunk.len() >= room {
            self.set_scalar(Variable::InboundDataError, Cow::Borrowed(b"1"));
            match self.limit_action(partial) {
                LimitAction::Reject => {
                    self.body.rejected = true;
                    // The bytes kept are a prefix of the body: no body error for a cut tail (D35).
                    self.body.truncated = true;
                    return Err(OverLimit);
                }
                LimitAction::ProcessPartial => kept = chunk.get(..room).unwrap_or(chunk),
            }
        }
        self.body.buffer.extend_from_slice(kept);
        Ok(())
    }

    /// The body is truncated and the client sent `sent` bytes, at least (D35, D92): `INBOUND_DATA_ERROR`, as for a
    /// body past the limit. The bytes that came are processed, and a truncated body is not a body error.
    ///
    /// `sent` is judged as `write_body` judges a chunk (`transaction.go:1241`: `>=`): at the limit under `Reject` the
    /// body is refused, as every later chunk is. `write_body` judges the bytes that came whenever they come, so `sent`
    /// only adds a refusal and needs no `max` with them.
    ///
    /// Without `SecRequestBodyAccess On` nothing is flagged or refused, as in Coraza: `WriteRequestBody` returns at
    /// `transaction.go:1214-1216`, before `:1241` and `:1242`. The caller handles `SecRuleEngine Off`, and `partial`
    /// as for [`Self::write_body`].
    ///
    /// # Errors
    ///
    /// [`OverLimit`] when the action is `Reject` and `sent` reached the limit: the caller rejects the body, 413
    /// enforced or recorded (D92).
    pub(crate) fn mark_body_truncated(
        &mut self,
        sent: u64,
        partial: Partial,
    ) -> Result<(), OverLimit> {
        self.body.truncated = true;
        if !self.body.config.access {
            return Ok(());
        }
        self.set_scalar(Variable::InboundDataError, Cow::Borrowed(b"1"));
        let reached =
            usize::try_from(sent).map_or(true, |sent| sent >= self.body.config.limit.get());
        if self.body.rejected || (reached && self.limit_action(partial) == LimitAction::Reject) {
            self.body.rejected = true;
            return Err(OverLimit);
        }
        Ok(())
    }

    /// The action at the limit: `ProcessPartial` when `partial` forces it, else `SecRequestBodyLimitAction`
    /// (`coraza v3.9.0:internal/corazawaf/transaction.go:1188-1196`).
    fn limit_action(&self, partial: Partial) -> LimitAction {
        match partial {
            Partial::Forced => LimitAction::ProcessPartial,
            Partial::AsWritten => self.body.config.action,
        }
    }

    /// `ctl:requestBodyProcessor=name`: `REQBODY_PROCESSOR` is the name in upper case (`coraza
    /// v3.9.0:internal/actions/ctl.go:262-268`). The caller checks the phase.
    pub(crate) fn set_body_processor(&mut self, name: &str) {
        self.set_scalar(
            Variable::ReqbodyProcessor,
            Cow::Owned(name.to_uppercase().into_bytes()),
        );
    }

    /// `ctl:forceRequestBodyVariable` (`ctl.go:212-225`).
    pub(crate) fn force_body_variable(&mut self, on: bool) {
        self.body.force_variable = on;
    }

    /// `ProcessRequestBody` up to the rules of phase 2 (`coraza v3.9.0:internal/corazawaf/transaction.go:1355-1463`):
    /// picks the processor and runs it over what `write_body` kept.
    ///
    /// Nothing happens without `SecRequestBodyAccess On` or with an empty body. Otherwise `REQUEST_BODY_LENGTH` is
    /// the length of the body, whatever the processor, none and an unknown one included (`:1391-1392`). With no
    /// processor named, `ctl:forceRequestBodyVariable=On` makes it `URLENCODED`; a body with no processor stays
    /// unparsed. A processor that does not exist, or that fails, is `REQBODY_ERROR`, with the message rule 200002 logs
    /// ([`Self::fail_body`]).
    ///
    /// A processor that drops arguments past `SecArgumentsLimit` sets `ARGUMENTS_LIMIT_REACHED`, and that is a body
    /// error too, `SecArgumentsLimit exceeded` (`:1435-1453`): the flag is cleared around the processor, so that one
    /// the query or the path set earlier is told apart from the body's, and put back when the body dropped nothing.
    ///
    /// The JSON and XML walks and the multipart read stop once `deadline` passed (D85, D222), and no rule runs on what
    /// they gave. What the processor filled is grouped by key once, when it is done (D141).
    pub(crate) fn process_body(&mut self, deadline: &mut Deadline) {
        if !self.body.config.access || self.body.buffer.is_empty() {
            return;
        }
        self.set_scalar(
            Variable::RequestBodyLength,
            Cow::Owned(self.body.buffer.len().to_string().into_bytes()),
        );
        let mut processor = self
            .scalar(Variable::ReqbodyProcessor)
            .map_or(Processor::None, |stored| Processor::named(&stored.value));
        if matches!(processor, Processor::None) && self.body.force_variable {
            self.set_scalar(Variable::ReqbodyProcessor, Cow::Borrowed(b"URLENCODED"));
            processor = Processor::Urlencoded;
        }
        match processor {
            Processor::None => {}
            Processor::Unknown => self.fail_body(b"invalid body processor"),
            Processor::Urlencoded => {
                self.run_processor(deadline, |this, _| this.parse_urlencoded());
            }
            Processor::Json => self.run_processor(deadline, Self::parse_json),
            Processor::Xml => self.run_processor(deadline, Self::parse_xml),
            Processor::Multipart => self.run_processor(deadline, Self::parse_multipart),
        }
    }

    /// Runs `parse` and records what it did to the argument limit and what it failed with. Once `deadline` passed,
    /// the lists are not grouped: no rule reads them (D85).
    fn run_processor(
        &mut self,
        deadline: &mut Deadline,
        parse: impl FnOnce(&mut Self, &mut Deadline) -> Option<Vec<u8>>,
    ) {
        let limit_reached_before = self.flag(Variable::ArgumentsLimitReached);
        self.set_scalar(Variable::ArgumentsLimitReached, Cow::Borrowed(b"0"));
        let failure = parse(self, deadline);
        for filled in [
            &mut self.args_post,
            &mut self.xml,
            &mut self.files,
            &mut self.files_names,
            &mut self.part_headers,
            &mut self.filename_charsets,
        ] {
            if deadline.check() {
                break;
            }
            filled.group();
        }
        if self.flag(Variable::ArgumentsLimitReached) {
            self.fail_body(b"SecArgumentsLimit exceeded");
        } else if limit_reached_before {
            self.set_scalar(Variable::ArgumentsLimitReached, Cow::Borrowed(b"1"));
        }
        if let Some(message) = failure {
            self.fail_body(&message);
        }
    }

    /// Whether a flag variable is `1`.
    fn flag(&self, variable: Variable) -> bool {
        self.scalar(variable)
            .is_some_and(|stored| &*stored.value == b"1")
    }

    /// `generateRequestBodyError` and `recordRequestBodyError` (`coraza v3.9.0:internal/corazawaf/transaction.go:
    /// 2169-2196`): `REQBODY_ERROR` is 1 and the reason, after the processor's name and a colon (`JSON: invalid
    /// JSON`), is added to `REQBODY_ERROR_MSG`, after the reasons already there and `; `. Coraza also sets
    /// `REQBODY_PROCESSOR_ERROR` to 1 and its message to the bare reason of a failing processor; they are no variable
    /// of the profile (D2), and they follow from these two (the parity test derives them), so they are not stored.
    /// Coraza skips a reason the message already holds (`hasReason`, `:2200-2214`); here no reason comes twice, since
    /// a body is processed once and its two reasons, the argument limit and the processor's failure, differ. Only a
    /// failure reaches this, so only a failure copies the name.
    fn fail_body(&mut self, reason: &[u8]) {
        let mut message = self
            .scalar(Variable::ReqbodyErrorMsg)
            .map_or_default(|stored| stored.value.to_vec());
        if !message.is_empty() {
            message.extend_from_slice(b"; ");
        }
        if let Some(stored) = self
            .scalar(Variable::ReqbodyProcessor)
            .filter(|stored| !stored.value.is_empty())
        {
            message.extend_from_slice(&stored.value);
            message.extend_from_slice(b": ");
        }
        message.extend_from_slice(reason);
        self.set_scalar(Variable::ReqbodyError, Cow::Borrowed(b"1"));
        self.set_scalar(Variable::ReqbodyErrorMsg, Cow::Owned(message));
    }

    /// The `urlencoded` processor (`internal/bodyprocessors/urlencoded.go:20-43`): the pairs of the body go to
    /// `ARGS_POST` as the query string's go to `ARGS_GET`, up to the argument limit; the body is `REQUEST_BODY`.
    ///
    /// The values are owned, as the body is (D57). It never fails: a `%` that is no escape stays as it is
    /// (`internal/url/url.go:115-147`), so `URLENCODED_ERROR` has no cause here, and the argument limit is the one
    /// cause of `REQBODY_ERROR`.
    fn parse_urlencoded(&mut self) -> Option<Vec<u8>> {
        // Taken out of `self` first: the pairs borrow the body, and `self` is borrowed mutably while they are added.
        let body = std::mem::take(&mut self.body.buffer);
        let found = super::target::QueryPairs::parse(&body, self.argument_limit);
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
        self.set_scalar(Variable::RequestBody, Cow::Owned(body));
        None
    }

    /// The `json` processor (`internal/bodyprocessors/json.go:23-65`): the body is flattened into `ARGS_POST`
    /// ([`super::json`]).
    ///
    /// The entries are added before the failure is known, and they bypass [`Self::add_post_argument`]: Coraza's own
    /// `Add` has no limit (the processor's walk has its own), so the list is not cut at `SecArgumentsLimit` here.
    /// Cutting the walk sets `ARGUMENTS_LIMIT_REACHED`. **`REQUEST_BODY` stays unset**, as in Coraza, where only
    /// `urlencoded` and `raw` set it (`urlencoded.go:40-41`, `raw.go:26-27`).
    ///
    /// The walk collects into a scratch list, and the collections take it only when the walk finishes: once
    /// `deadline` passed (D85) it ends and nothing is kept, as for [`Self::parse_xml`].
    ///
    /// A failure is returned, for [`Self::fail_body`]. On a body the integration cut (D35) only `invalid JSON` is
    /// suppressed: the cut is what made the document invalid, and Coraza, which fails every cut body, is the side D34
    /// check 3 excludes. A recursion or budget failure is a property of the prefix itself, so it is reported either
    /// way (the depth limit is the GHSA-6gcq protection).
    fn parse_json(&mut self, deadline: &mut Deadline) -> Option<Vec<u8>> {
        let body = std::mem::take(&mut self.body.buffer);
        let limits = super::json::Limits {
            depth: self.body.config.json_depth_limit,
            arguments: self.argument_limit,
        };
        let mut found = Vec::new();
        let outcome = super::json::flatten(&body, limits, deadline, |name, value| {
            found.push((name.to_vec(), value.into_owned()));
        });
        if deadline.passed() {
            return None;
        }
        for (name, value) in found {
            self.args_post
                .push(&mut self.ids, Cow::Owned(name), Cow::Owned(value));
        }
        if outcome.truncated {
            self.set_scalar(Variable::ArgumentsLimitReached, Cow::Borrowed(b"1"));
        }
        let suppressed = |error: &super::json::Error| {
            self.body.truncated && *error == super::json::Error::Invalid
        };
        outcome
            .error
            .filter(|error| !suppressed(error))
            .map(|error| error.to_string().into_bytes())
    }

    /// The `xml` processor (`coraza v3.9.0:internal/bodyprocessors/xml.go:26-43`): the attribute values and the text
    /// of the body go to `XML://@*` and `XML:/*` ([`super::xml`]), at most `SecArgumentsLimit` of them, and the
    /// elements nest at most `SecRequestBodyJsonDepthLimit` deep.
    ///
    /// Nothing is kept of a document that fails, as in Coraza, which sets the two only when the read succeeded or
    /// found no document; the failure is returned, for [`Self::fail_body`], with Go's message. Values dropped for
    /// the limit set `ARGUMENTS_LIMIT_REACHED`. **`ARGS_POST` and `REQUEST_BODY` stay unset**: only `urlencoded` and
    /// `raw` set them. A body cut by the limit (`INBOUND_DATA_ERROR`) or by the integration (D35) may end before
    /// the document does ([`super::xml::Cut`]). Once `deadline` passed (D85) the read ends and nothing is kept.
    fn parse_xml(&mut self, deadline: &mut Deadline) -> Option<Vec<u8>> {
        let body = std::mem::take(&mut self.body.buffer);
        let cut = if self.body.truncated {
            super::xml::Cut::Integration
        } else if self.flag(Variable::InboundDataError) {
            super::xml::Cut::Limit
        } else {
            super::xml::Cut::Whole
        };
        let limits = super::xml::Limits {
            depth: self.body.config.json_depth_limit,
            values: self.argument_limit,
        };
        let read = super::xml::read(&body, cut, limits, deadline);
        if deadline.passed() {
            return None;
        }
        let parsed = match read {
            Ok(parsed) => parsed,
            Err(error) => return Some(error.message),
        };
        for (name, values) in [
            (&b"//@*"[..], parsed.attributes),
            (&b"/*"[..], parsed.content),
        ] {
            for value in values {
                self.xml
                    .push(&mut self.ids, Cow::Borrowed(name), Cow::Owned(value));
            }
        }
        match parsed.ending {
            super::xml::Ending::Complete => None,
            super::xml::Ending::Truncated => {
                self.set_scalar(Variable::ArgumentsLimitReached, Cow::Borrowed(b"1"));
                None
            }
            super::xml::Ending::NotDocument => Some(b"body is not an XML document".to_vec()),
        }
    }

    /// The `multipart` processor (`coraza v3.9.0:internal/bodyprocessors/multipart.go:27-351`): the fields go to
    /// `ARGS_POST`, the file names to `FILES`, and the rest to the variables [`super::multipart`] lists.
    ///
    /// What was read before a failure is kept, as in Coraza, and the failure is returned, for [`Self::fail_body`],
    /// with the error Go gives. The `Content-Type` is the first the request sent, as Coraza passes it. **`REQUEST_BODY`
    /// stays unset.** The entries bypass [`Self::add_post_argument`]: the processor counts its fields against
    /// `SecArgumentsLimit` itself, and sets `ARGUMENTS_LIMIT_REACHED` when it drops one.
    ///
    /// On a body the integration cut (D35), a header cut in the middle of its last line is not reported
    /// ([`super::multipart::read`]); the rest of what a cut causes Coraza itself tolerates once `INBOUND_DATA_ERROR`
    /// is set.
    fn parse_multipart(&mut self, deadline: &mut Deadline) -> Option<Vec<u8>> {
        let body = std::mem::take(&mut self.body.buffer);
        let cut = super::multipart::Cut {
            flagged: self.flag(Variable::InboundDataError),
            by_integration: self.body.truncated,
        };
        let limits = super::multipart::Limits {
            arguments: self.argument_limit,
            files: self.body.config.upload_file_limit,
        };
        // The first `Content-Type` the request sent; what `read` gives owns its data, so the header is not copied.
        let content_type = self
            .headers
            .iter()
            .find(|entry| entry.folded() == b"content-type")
            .map_or_default(|entry| &*entry.value);
        let parsed = super::multipart::read(&body, content_type, cut, limits, deadline);
        // Filling the collections takes a step for each header line, the most of what it fills; a deadline found passed,
        // here or in the read, keeps nothing.
        let lines: usize = parsed
            .part_headers
            .iter()
            .map(|(_, lines)| lines.len())
            .sum();
        if deadline.step(lines) {
            return None;
        }
        // The entries of a part point at the one copy of its form name, and their aliases at the one of its PHP name
        // (D233), as Coraza's share one Go string (`coraza v3.9.0:internal/collections/map.go:235-246`).
        //
        // `addField` files each field under its PHP name too (D124; `coraza v3.9.0:internal/bodyprocessors/
        // multipart.go:373-375`).
        for (name, value) in parsed.fields {
            self.args_post
                .push_shared_argument(&mut self.ids, &name, Cow::Owned(value));
        }
        // `FILES` and `FILES_NAMES` are filed by form name, and under its PHP name too (`addFileEntry`, `coraza
        // v3.9.0:internal/bodyprocessors/multipart.go:387-393`).
        for (name, filename) in parsed.files {
            self.files
                .push_shared_argument(&mut self.ids, &name, Cow::Owned(filename));
        }
        // The value of `FILES_NAMES` is the name, and a value is the entry's own (D57): a copy.
        for name in parsed.files_names {
            let value = Cow::Owned(name.bytes().to_vec());
            self.files_names
                .push_shared_argument(&mut self.ids, &name, value);
        }
        for (name, lines) in parsed.part_headers {
            for line in lines {
                self.part_headers
                    .push_shared(&mut self.ids, &name, Cow::Owned(line));
            }
        }
        for (name, charset) in parsed.filename_charsets {
            self.filename_charsets
                .push_shared(&mut self.ids, &name, Cow::Owned(charset));
        }
        if let Some(size) = parsed.combined_size {
            self.set_scalar(
                Variable::FilesCombinedSize,
                Cow::Owned(size.to_string().into_bytes()),
            );
        }
        for (flag, variable) in [
            (
                parsed.arguments_limit_reached,
                Variable::ArgumentsLimitReached,
            ),
            (parsed.strict_error, Variable::MultipartStrictError),
            (
                parsed.duplicate_part_header,
                Variable::MultipartDuplicatePartHeader,
            ),
            (parsed.invalid_quoting, Variable::MultipartInvalidQuoting),
            (
                parsed.file_limit_exceeded,
                Variable::MultipartFileLimitExceeded,
            ),
        ] {
            if flag {
                self.set_scalar(variable, Cow::Borrowed(b"1"));
            }
        }
        parsed.error
    }
}

#[cfg(test)]
mod parity;
#[cfg(test)]
mod tests;
