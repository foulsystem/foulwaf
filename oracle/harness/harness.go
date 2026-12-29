// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

// Package harness serves the oracle protocol over a reader and a writer.
package harness

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"github.com/foulsystem/foulwaf/oracle/protocol"
)

// Error is a failure with a protocol kind; Serve turns it into an
// ErrorResponse.
type Error struct {
	Kind protocol.ErrorKind
	Msg  string
}

func (e *Error) Error() string { return e.Msg }

func newError(kind protocol.ErrorKind, format string, args ...any) *Error {
	return &Error{Kind: kind, Msg: fmt.Sprintf(format, args...)}
}

// Harness answers requests. It holds Coraza state, is not safe for
// concurrent use, and is meant to serve one stdin stream.
type Harness struct {
	transformer transformer
	scorer      scorer
	body        bodyRunner
	injector    injector
}

// New returns a Harness. crsDir is the CRS directory for score mode (see
// FOULWAF_CRS_DIR in README.md); empty disables score mode.
func New(crsDir string) *Harness {
	return &Harness{
		transformer: newTransformer(),
		scorer:      scorer{crsDir: crsDir},
	}
}

// Handle decodes one request line and returns the response value to
// marshal: a TransformResponse, a ScoreResponse, a BodyResponse or an ErrorResponse. It
// never panics: a panic inside Coraza becomes a KindInternal error.
func (h *Harness) Handle(line []byte) (resp any) {
	defer func() {
		if r := recover(); r != nil {
			resp = errorResponse(newError(protocol.KindInternal, "panic: %v", r))
		}
	}()
	out, err := h.dispatch(line)
	if err != nil {
		return errorResponse(err)
	}
	return out
}

func (h *Harness) dispatch(line []byte) (any, error) {
	if len(line) == 0 {
		return nil, newError(protocol.KindBadRequest, "empty request line")
	}
	var env protocol.Envelope
	if err := json.Unmarshal(line, &env); err != nil {
		return nil, newError(protocol.KindBadRequest, "invalid JSON: %v", err)
	}
	switch env.Op {
	case protocol.OpTransform:
		var req protocol.TransformRequest
		if err := decodeStrict(line, &req); err != nil {
			return nil, err
		}
		if err := req.Validate(); err != nil {
			return nil, newError(protocol.KindBadRequest, "invalid transform request: %v", err)
		}
		return h.transformer.transform(req)
	case protocol.OpScore:
		var req protocol.ScoreRequest
		if err := decodeStrict(line, &req); err != nil {
			return nil, err
		}
		if err := req.Validate(); err != nil {
			return nil, newError(protocol.KindBadRequest, "invalid score request: %v", err)
		}
		return h.scorer.score(req)
	case protocol.OpBody:
		var req protocol.BodyRequest
		if err := decodeStrict(line, &req); err != nil {
			return nil, err
		}
		if err := req.Validate(); err != nil {
			return nil, newError(protocol.KindBadRequest, "invalid body request: %v", err)
		}
		return h.body.run(req)
	case protocol.OpInjection:
		var req protocol.InjectionRequest
		if err := decodeStrict(line, &req); err != nil {
			return nil, err
		}
		if err := req.Validate(); err != nil {
			return nil, newError(protocol.KindBadRequest, "invalid injection request: %v", err)
		}
		return h.injector.run(req)
	case protocol.OpIPMatch:
		var req protocol.IPMatchRequest
		if err := decodeStrict(line, &req); err != nil {
			return nil, err
		}
		if err := req.Validate(); err != nil {
			return nil, newError(protocol.KindBadRequest, "invalid ipmatch request: %v", err)
		}
		return runIPMatch(req)
	default:
		return nil, newError(protocol.KindBadRequest, "unknown op %q", env.Op)
	}
}

// decodeStrict rejects unknown fields, so a client typo is an error and not
// a silently ignored option.
func decodeStrict(line []byte, into any) error {
	dec := json.NewDecoder(bytes.NewReader(line))
	dec.DisallowUnknownFields()
	if err := dec.Decode(into); err != nil {
		return newError(protocol.KindBadRequest, "invalid %T: %v", into, err)
	}
	return nil
}

func errorResponse(err error) protocol.ErrorResponse {
	var e *Error
	if errors.As(err, &e) {
		return protocol.ErrorResponse{Error: e.Msg, Kind: e.Kind}
	}
	return protocol.ErrorResponse{Error: err.Error(), Kind: protocol.KindInternal}
}

// Serve answers every line of r with one response line on w, in order and
// flushed before the next line is read (lockstep, no pipelining), until r
// reaches EOF. A blank line gets a bad_request error, so requests and
// responses never fall out of step. A line is read whole into memory: there
// is no size limit. Serve returns on a read or write failure; a bad request
// never stops it.
func Serve(r io.Reader, w io.Writer, h *Harness) error {
	in := bufio.NewReader(r)
	out := bufio.NewWriter(w)
	for {
		line, readErr := in.ReadBytes('\n')
		// An empty read is the end of the input, not a line; a blank line
		// still holds its newline.
		if len(line) > 0 {
			encoded, err := json.Marshal(h.Handle(bytes.TrimSpace(line)))
			if err != nil {
				encoded, _ = json.Marshal(errorResponse(newError(protocol.KindInternal, "encoding response: %v", err)))
			}
			if _, err := out.Write(append(encoded, '\n')); err != nil {
				return err
			}
			if err := out.Flush(); err != nil {
				return err
			}
		}
		if readErr == io.EOF {
			return nil
		}
		if readErr != nil {
			return readErr
		}
	}
}
