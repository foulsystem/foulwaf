// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package harness

import (
	"bytes"
	"encoding/json"
	"slices"
	"testing"

	"github.com/foulsystem/foulwaf/oracle/internal/crsfetch"
	"github.com/foulsystem/foulwaf/oracle/protocol"
)

// regressionHeaders are the headers CRS's regression requests carry
// (CRS v4.32.0 `tests/regression/tests/REQUEST-942-APPLICATION-ATTACK-SQLI/942100.yaml:12-15`).
func regressionHeaders(extra ...protocol.Header) []protocol.Header {
	return append([]protocol.Header{
		protocol.NewHeader("Host", "localhost"),
		protocol.NewHeader("User-Agent", "OWASP CRS test agent"),
		protocol.NewHeader("Accept", "text/xml,application/xml,application/xhtml+xml,text/html;q=0.9,text/plain;q=0.8,image/png,*/*;q=0.5"),
	}, extra...)
}

func scoreRequest(method, uri string, headers []protocol.Header, body string) protocol.ScoreRequest {
	return protocol.ScoreRequest{
		Op: protocol.OpScore, Method: []byte(method), URI: []byte(uri), Headers: headers, Body: []byte(body),
	}
}

func TestScoreBenignRequestIsZero(t *testing.T) {
	h := New(crsfetch.Dir(t))
	resp, err := h.scorer.score(scoreRequest("GET", "/", regressionHeaders(), ""))
	if err != nil {
		t.Fatal(err)
	}
	if resp.InboundScore != 0 || len(resp.MatchedRules) != 0 || resp.Interruption != nil {
		t.Fatalf("benign request: %+v", resp)
	}
}

// CRS regression test 942100-1 expects rule 942100 for this request
// (`tests/regression/tests/REQUEST-942-APPLICATION-ATTACK-SQLI/942100.yaml:8-23`,
// CRS v4.32.0).
func TestScoreRegressionRequest(t *testing.T) {
	h := New(crsfetch.Dir(t))
	req := scoreRequest("POST", "/post",
		regressionHeaders(protocol.NewHeader("Content-Type", "application/x-www-form-urlencoded")),
		"var=1234 OR 1=1")
	resp, err := h.scorer.score(req)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(resp.MatchedRules, 942100) {
		t.Errorf("rule 942100 not matched: %+v", resp)
	}
	if resp.InboundScore < 5 {
		t.Errorf("inbound score %d, want at least one critical match (5)", resp.InboundScore)
	}
	if resp.Interruption == nil || resp.Interruption.RuleID != 949110 {
		t.Errorf("want interruption by blocking rule 949110, got %+v", resp.Interruption)
	}
	// The same request again: the harness keeps no state between requests.
	again, err := h.scorer.score(req)
	if err != nil {
		t.Fatal(err)
	}
	if again.InboundScore != resp.InboundScore || !slices.Equal(again.MatchedRules, resp.MatchedRules) {
		t.Errorf("second run differs: %+v vs %+v", again, resp)
	}
}

// CRS samples on UNIQUE_ID, the transaction's id (D228). Rule 901410 keeps the
// first two decimal digits of the id's SHA-1 in hex, and 901450 removes CRS
// from a request whose number is not under tx.sampling_percentage (CRS v4.32.0
// `rules/REQUEST-901-INITIALIZATION.conf:586-619`). The SHA-1 of `7-1-10`
// starts e1568730, so it draws 15; that of `7-1-0` starts 7b40, so 74.
func TestScoreSamplesOnTheTransactionID(t *testing.T) {
	h := New(crsfetch.Dir(t))
	score := func(id string, percentage int) protocol.ScoreResponse {
		req := scoreRequest("POST", "/post",
			regressionHeaders(protocol.NewHeader("Content-Type", "application/x-www-form-urlencoded")),
			"var=1234 OR 1=1")
		req.ID, req.SamplingPercentage = []byte(id), percentage
		resp, err := h.scorer.score(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}
	if resp := score("7-1-10", 50); resp.Interruption == nil || slices.Contains(resp.MatchedRules, 901450) {
		t.Errorf("7-1-10 draws 15, under 50: want CRS to deny, got %+v", resp)
	}
	if resp := score("7-1-0", 50); resp.Interruption != nil || resp.InboundScore != 0 ||
		!slices.Equal(resp.MatchedRules, []int{901450}) {
		t.Errorf("7-1-0 draws 74, not under 50: want only 901450, got %+v", resp)
	}
	// 74 is under 75, and under the default of 100.
	for _, percentage := range []int{75, 0} {
		if resp := score("7-1-0", percentage); resp.Interruption == nil || slices.Contains(resp.MatchedRules, 901450) {
			t.Errorf("7-1-0 at %d: want CRS to deny, got %+v", percentage, resp)
		}
	}
}

func TestScoreParanoiaLevel4(t *testing.T) {
	h := New(crsfetch.Dir(t))
	// Rule 920273 is a paranoia level 4 rule (CRS v4.32.0
	// `rules/REQUEST-920-PROTOCOL-ENFORCEMENT.conf`): it fires only when
	// the harness loads CRS at PL4.
	resp, err := h.scorer.score(scoreRequest("GET", "/get?var=%3Cscript%3E", regressionHeaders(), ""))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(resp.MatchedRules, 920273) {
		t.Errorf("PL4 rule 920273 not matched: %+v", resp)
	}
}

// TestScoreTruncatedIsExcluded needs no CRS: the D35 guard runs first. D35
// excludes truncated JSON bodies only; the other content types still reach
// Coraza, which, without a CRS directory, answers not_configured.
func TestScoreTruncatedIsExcluded(t *testing.T) {
	cases := []struct {
		contentType string
		want        protocol.ErrorKind
	}{
		{"application/json", protocol.KindExcluded},
		{"Application/JSON; charset=utf-8", protocol.KindExcluded},
		{"application/vnd.api+json", protocol.KindExcluded},
		{"application/x-www-form-urlencoded", protocol.KindNotConfigured},
		{"multipart/form-data; boundary=x", protocol.KindNotConfigured},
		{"text/xml", protocol.KindNotConfigured},
		{"text/plain; note=application/json", protocol.KindNotConfigured},
	}
	h := New("")
	for _, c := range cases {
		req := scoreRequest("POST", "/", regressionHeaders(protocol.NewHeader("content-type", c.contentType)), `a=`)
		req.Truncated = true
		got, ok := h.Handle(mustMarshal(t, req)).(protocol.ErrorResponse)
		if !ok || got.Kind != c.want {
			t.Errorf("truncated %q: want %s, got %#v", c.contentType, c.want, got)
		}
	}
}

// A whole JSON body is not excluded.
func TestScoreCompleteJSONIsNotExcluded(t *testing.T) {
	req := scoreRequest("POST", "/", regressionHeaders(protocol.NewHeader("Content-Type", "application/json")), `{"a":1}`)
	got, ok := New("").Handle(mustMarshal(t, req)).(protocol.ErrorResponse)
	if !ok || got.Kind != protocol.KindNotConfigured {
		t.Fatalf("want not_configured, got %#v", got)
	}
}

// Header and URI bytes reach Coraza as they are, not as UTF-8.
func TestScoreRawBytesRoundTripThroughJSON(t *testing.T) {
	req := scoreRequest("GET", "/\xc0\xaf", []protocol.Header{{[]byte("X-\xff"), []byte("\x00\xfe")}}, "")
	var back protocol.ScoreRequest
	if err := json.Unmarshal(mustMarshal(t, req), &back); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(back.URI, req.URI) || !bytes.Equal(back.Headers[0][0], req.Headers[0][0]) ||
		!bytes.Equal(back.Headers[0][1], req.Headers[0][1]) {
		t.Fatalf("bytes changed: %+v", back)
	}
}

func TestScoreWithoutCRSDirIsNotConfigured(t *testing.T) {
	h := New("")
	resp := h.Handle(mustMarshal(t, scoreRequest("GET", "/", []protocol.Header{}, "")))
	got, ok := resp.(protocol.ErrorResponse)
	if !ok || got.Kind != protocol.KindNotConfigured {
		t.Fatalf("want a not_configured error, got %#v", resp)
	}
}

func TestScoreBadCRSDirIsNotConfigured(t *testing.T) {
	h := New(t.TempDir())
	resp := h.Handle(mustMarshal(t, scoreRequest("GET", "/", []protocol.Header{}, "")))
	got, ok := resp.(protocol.ErrorResponse)
	if !ok || got.Kind != protocol.KindNotConfigured {
		t.Fatalf("want a not_configured error, got %#v", resp)
	}
}
