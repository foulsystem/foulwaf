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
}

// Validate reports the first required field that is missing or null.
func (r ScoreRequest) Validate() error {
	if err := requireBytes(field{"method", r.Method}, field{"uri", r.URI}); err != nil {
		return err
	}
	if r.Headers == nil {
		return errors.New(`missing or null field "headers"`)
	}
	return requireBytes(field{"body", r.Body})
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
	// KindInternal: a harness bug; includes recovered panics.
	KindInternal ErrorKind = "internal"
)

// ErrorResponse answers any request the oracle could not serve.
type ErrorResponse struct {
	Error string    `json:"error"`
	Kind  ErrorKind `json:"kind"`
}
