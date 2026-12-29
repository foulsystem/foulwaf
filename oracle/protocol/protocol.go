// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

// Package protocol defines the oracle's wire format: one JSON object per
// line on stdin (request) and stdout (response). The authoritative
// description is oracle/README.md; this package is its Go form.
//
// Every field that can carry arbitrary bytes (transformation input, method,
// URI, header names and values, body) is []byte, which encoding/json reads
// as standard-alphabet, padded base64: a mutated request reaches Coraza
// unchanged (D42). Validate reports a missing or null field, which decodes
// to a nil slice; an empty value is a non-nil empty slice.
package protocol

import (
	"encoding/json"
	"errors"
	"fmt"
)

// Op names a request kind.
type Op string

const (
	// OpTransform runs one Coraza transformation on bytes.
	OpTransform Op = "transform"
	// OpScore runs a request through CRS and reports the inbound anomaly score.
	OpScore Op = "score"
	// OpBody runs a request body through Coraza's body intake and processors,
	// without CRS, and reports what the processor filled.
	OpBody Op = "body"
	// OpInjection runs inputs through Coraza's @detectSQLi and @detectXSS and
	// through C libinjection.
	OpInjection Op = "injection"
	// OpIPMatch runs inputs through Coraza's @ipMatch.
	OpIPMatch Op = "ipmatch"
)

// Envelope carries only the discriminator; it is decoded first to pick the
// concrete request type.
type Envelope struct {
	Op Op `json:"op"`
}

// TransformRequest asks for transformation Name applied to Input.
type TransformRequest struct {
	Op    Op     `json:"op"`
	Name  string `json:"name"`
	Input []byte `json:"input"`
}

// Validate reports the first required field that is missing or null.
func (r TransformRequest) Validate() error {
	if r.Name == "" {
		return errors.New(`missing or empty field "name"`)
	}
	return requireBytes(field{"input", r.Input})
}

// TransformResponse carries the bytes a rule would see after `t:<name>`.
type TransformResponse struct {
	Output []byte `json:"output"`
}

// Header is one request header: name, then value, both raw bytes.
type Header [2][]byte

// NewHeader returns the Header with the given name and value.
func NewHeader(name, value string) Header { return Header{[]byte(name), []byte(value)} }

// UnmarshalJSON accepts exactly a two-element array of base64 strings.
func (h *Header) UnmarshalJSON(data []byte) error {
	var pair [][]byte
	if err := json.Unmarshal(data, &pair); err != nil {
		return err
	}
	if len(pair) != 2 {
		return fmt.Errorf("header must be [name, value], got %d elements", len(pair))
	}
	if pair[0] == nil || pair[1] == nil {
		return errors.New("header name and value must be base64 strings, not null")
	}
	*h = Header{pair[0], pair[1]}
	return nil
}

// ScoreRequest is a serialised HTTP request. URI is the request target
// including any query string. The harness fixes everything else (HTTP/1.1,
// loopback client and server addresses).
type ScoreRequest struct {
	Op      Op       `json:"op"`
	Method  []byte   `json:"method"`
	URI     []byte   `json:"uri"`
	Headers []Header `json:"headers"`
	Body    []byte   `json:"body"`
	// Truncated marks a body the integration did not receive in full. The
	// oracle refuses such requests (D35): Coraza denies every cut JSON body,
	// foulwaf does not, so the score is not comparable.
	Truncated bool `json:"truncated,omitempty"`
	// ID is the transaction's id, which UNIQUE_ID holds (D228); empty lets
	// Coraza draw one at random.
	ID []byte `json:"id,omitempty"`
	// SamplingPercentage is CRS's tx.sampling_percentage, from 1 to 99; 0
	// leaves the CRS default, 100.
	SamplingPercentage int `json:"sampling_percentage,omitempty"`
}

// Validate reports the first required field that is missing or null, or a
// sampling percentage out of range.
func (r ScoreRequest) Validate() error {
	if err := requireBytes(field{"method", r.Method}, field{"uri", r.URI}); err != nil {
		return err
	}
	if r.Headers == nil {
		return errors.New(`missing or null field "headers"`)
	}
	if r.SamplingPercentage < 0 || r.SamplingPercentage > 99 {
		return fmt.Errorf(`field "sampling_percentage" is %d, not 1 to 99`, r.SamplingPercentage)
	}
	return requireBytes(field{"body", r.Body})
}

// Body limit actions of BodyRequest.Action, as SecRequestBodyLimitAction
// spells them.
const (
	ActionReject         = "Reject"
	ActionProcessPartial = "ProcessPartial"
)

// BodyRequest is a POST with a body, run through Coraza's body intake with
// the request side of coraza.conf-recommended and no CRS. Limit and Action
// replace SecRequestBodyLimit and SecRequestBodyLimitAction when set.
type BodyRequest struct {
	Op      Op       `json:"op"`
	Headers []Header `json:"headers"`
	Body    []byte   `json:"body"`
	// Limit is SecRequestBodyLimit in bytes; absent keeps the recommended
	// 13107200.
	Limit int `json:"limit,omitempty"`
	// Action is ActionReject or ActionProcessPartial; absent keeps Reject.
	Action string `json:"action,omitempty"`
	// Split writes the body in two WriteRequestBody calls, the first of
	// Split bytes; absent, or not inside the body, writes it in one.
	Split int `json:"split,omitempty"`
	// ArgumentsLimit is SecArgumentsLimit; absent keeps the recommended
	// 1000.
	ArgumentsLimit int `json:"arguments_limit,omitempty"`
	// JSONDepthLimit is SecRequestBodyJsonDepthLimit; absent keeps the
	// recommended 1024.
	JSONDepthLimit int `json:"json_depth_limit,omitempty"`
	// DetectionOnly writes SecRuleEngine DetectionOnly after the recommended
	// On; absent keeps On.
	DetectionOnly bool `json:"detection_only,omitempty"`
}

// Validate reports the first required field that is missing or null, and a
// limit or action Coraza would not take.
func (r BodyRequest) Validate() error {
	if r.Headers == nil {
		return errors.New(`missing or null field "headers"`)
	}
	if err := requireBytes(field{"body", r.Body}); err != nil {
		return err
	}
	if r.Limit < 0 {
		return errors.New(`field "limit" must be positive`)
	}
	if r.Split < 0 {
		return errors.New(`field "split" must be positive`)
	}
	if r.ArgumentsLimit < 0 {
		return errors.New(`field "arguments_limit" must be positive`)
	}
	if r.JSONDepthLimit < 0 {
		return errors.New(`field "json_depth_limit" must be positive`)
	}
	if r.Action != "" && r.Action != ActionReject && r.Action != ActionProcessPartial {
		return fmt.Errorf(`field "action" must be %q or %q`, ActionReject, ActionProcessPartial)
	}
	return nil
}

// Pair is one argument: name, then value, both raw bytes.
type Pair [2][]byte

// BodyResponse reports what Coraza made of a BodyRequest after
// ProcessRequestBody. Flags are true when the variable is "1".
type BodyResponse struct {
	// Processor is REQBODY_PROCESSOR; empty when none was chosen.
	Processor []byte `json:"processor"`
	// ArgsPost is ARGS_POST in the order Coraza iterates it: grouped by
	// case-folded name, the names in the order they were first added, the values
	// of one name in the order added (`internal/collections/map.go:34-35`,
	// `:192-215`, `:234-251`). `urlencoded` and `multipart` add in body order
	// (`internal/bodyprocessors/urlencoded.go:29-36`, `multipart.go:331`), `json`
	// in Go's map order, which is random (`json.go:45-49`).
	ArgsPost []Pair `json:"args_post"`
	// XMLAttributes and XMLContent are the values of XML://@* and XML:/*
	// (RequestXML) in order: what the `xml` processor stores under those two
	// keys (`internal/bodyprocessors/xml.go:34-36`).
	XMLAttributes [][]byte `json:"xml_attributes"`
	XMLContent    [][]byte `json:"xml_content"`
	// Files, FilesNames and MultipartPartHeaders are the values of FILES,
	// FILES_NAMES and MULTIPART_PART_HEADERS in collection order; the last
	// is the part's form name and `Key: value` per header, a part's headers
	// in Go's map order, which is random. FilesCombinedSize is
	// FILES_COMBINED_SIZE ("0" when nothing was read).
	// `internal/bodyprocessors/multipart.go:27-351`.
	Files                []Pair   `json:"files"`
	FilesNames           [][]byte `json:"files_names"`
	FilesCombinedSize    []byte   `json:"files_combined_size"`
	MultipartPartHeaders []Pair   `json:"multipart_part_headers"`
	// The three MULTIPART_* flags that are "1" when set.
	MultipartStrictError         bool `json:"multipart_strict_error"`
	MultipartDuplicatePartHeader bool `json:"multipart_duplicate_part_header"`
	MultipartInvalidQuoting      bool `json:"multipart_invalid_quoting"`
	// RequestBody is REQUEST_BODY; RequestBodyLength is REQUEST_BODY_LENGTH.
	RequestBody       []byte `json:"request_body"`
	RequestBodyLength []byte `json:"request_body_length"`
	ReqbodyError      bool   `json:"reqbody_error"`
	ReqbodyErrorMsg   []byte `json:"reqbody_error_msg"`
	// ReqbodyProcessorError and its message are the two variables
	// generateRequestBodyError sets besides REQBODY_ERROR
	// (`transaction.go:2169-2173`).
	ReqbodyProcessorError    bool   `json:"reqbody_processor_error"`
	ReqbodyProcessorErrorMsg []byte `json:"reqbody_processor_error_msg"`
	UrlencodedError          bool   `json:"urlencoded_error"`
	ArgumentsLimit           bool   `json:"arguments_limit_reached"`
	InboundDataError         bool   `json:"inbound_data_error"`
	// MatchedRules lists the logged rules (200002 and 200005 are the ones
	// that read the flags above).
	MatchedRules []int         `json:"matched_rules"`
	Interruption *Interruption `json:"interruption,omitempty"`
}

// InjectionRequest asks for the verdict on each of Inputs. A batch, because
// the differential over libinjection runs millions of inputs.
type InjectionRequest struct {
	Op     Op       `json:"op"`
	Inputs [][]byte `json:"inputs"`
}

// Validate reports a missing or null field, or a null input.
func (r InjectionRequest) Validate() error {
	if r.Inputs == nil {
		return errors.New(`missing or null field "inputs"`)
	}
	for i, input := range r.Inputs {
		if input == nil {
			return fmt.Errorf(`"inputs"[%d] is null`, i)
		}
	}
	return nil
}

// Injection is what one implementation says of one input.
type Injection struct {
	SQLi bool `json:"sqli"`
	// Fingerprint is the SQLi fingerprint, empty when SQLi is false: Coraza's
	// TX:0 after @detectSQLi with `capture`.
	Fingerprint []byte `json:"fingerprint"`
	XSS         bool   `json:"xss"`
}

// InjectionResponse has, for each input in order, the answer of Coraza's
// operators and the answer of C libinjection.
type InjectionResponse struct {
	Coraza []Injection `json:"coraza"`
	C      []Injection `json:"c"`
}

// IPMatchRequest asks for the verdict of `[!]@ipMatch <Argument>` on each of Inputs. An argument Coraza refuses is
// answered with KindLoad.
type IPMatchRequest struct {
	Op       Op       `json:"op"`
	Argument []byte   `json:"argument"`
	Negated  bool     `json:"negated"`
	Inputs   [][]byte `json:"inputs"`
}

// Validate reports a missing or null field, or a null input.
func (r IPMatchRequest) Validate() error {
	if err := requireBytes(field{"argument", r.Argument}); err != nil {
		return err
	}
	if r.Inputs == nil {
		return errors.New(`missing or null field "inputs"`)
	}
	for i, input := range r.Inputs {
		if input == nil {
			return fmt.Errorf(`"inputs"[%d] is null`, i)
		}
	}
	return nil
}

// IPMatchResponse has, for each input in order, whether the rule matched.
type IPMatchResponse struct {
	Matches []bool `json:"matches"`
}

// field is a named byte field, for the messages of Validate.
type field struct {
	name  string
	value []byte
}

func requireBytes(fields ...field) error {
	for _, f := range fields {
		if f.value == nil {
			return fmt.Errorf("missing or null field %q", f.name)
		}
	}
	return nil
}

// Interruption is the disruptive action that stopped the transaction.
type Interruption struct {
	RuleID int    `json:"rule_id"`
	Action string `json:"action"`
	Status int    `json:"status"`
}

// ScoreResponse reports Coraza's verdict for a ScoreRequest.
type ScoreResponse struct {
	// InboundScore is CRS's `tx.blocking_inbound_anomaly_score` after phase 2,
	// the value coraza-spoa exports as `txn.coraza.anomaly_score`; 0 when
	// the transaction was interrupted before CRS computed it.
	InboundScore int64 `json:"inbound_score"`
	// MatchedRules lists, in match order, the id of every matched rule that
	// logs (rules marked `nolog` are left out).
	MatchedRules []int `json:"matched_rules"`
	// Interruption is set only when the transaction was interrupted.
	Interruption *Interruption `json:"interruption,omitempty"`
}

// ErrorKind classifies an error response so a client can tell a harness
// failure from an exclusion that is by design.
type ErrorKind string

const (
	// KindBadRequest: the line is not a valid request.
	KindBadRequest ErrorKind = "bad_request"
	// KindUnknownTransformation: Coraza has no transformation of that name.
	KindUnknownTransformation ErrorKind = "unknown_transformation"
	// KindExcluded: the request is left out of the comparison by design.
	KindExcluded ErrorKind = "excluded"
	// KindNotConfigured: score mode is unavailable (FOULWAF_CRS_DIR unset).
	KindNotConfigured ErrorKind = "not_configured"
	// KindCoraza: Coraza itself failed (load error, body processing error).
	KindCoraza ErrorKind = "coraza"
	// KindLoad: Coraza refused to load the rule the request describes.
	KindLoad ErrorKind = "load"
	// KindInternal: a harness bug; includes recovered panics.
	KindInternal ErrorKind = "internal"
)

// ErrorResponse answers any request the oracle could not serve.
type ErrorResponse struct {
	Error string    `json:"error"`
	Kind  ErrorKind `json:"kind"`
}
