// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package harness

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/foulsystem/foulwaf/oracle/protocol"
)

func mustMarshal(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func transformRequest(name string, input []byte) []byte {
	b, err := json.Marshal(protocol.TransformRequest{Op: protocol.OpTransform, Name: name, Input: input})
	if err != nil {
		panic(err)
	}
	return b
}

func TestTransform(t *testing.T) {
	cases := []struct {
		name  string
		input []byte
		want  []byte
	}{
		{"lowercase", []byte("ABC"), []byte("abc")},
		{"lowercase", []byte{}, []byte{}},
		// Coraza changes ASCII letters only and keeps every other byte
		// (`internal/transformations/uppercase.go:9-21`, Coraza v3.9.0).
		{"uppercase", []byte("abc\xff"), []byte("ABC\xff")},
		{"hexDecode", []byte("4142"), []byte("AB")},
		{"length", []byte("abc"), []byte("3")},
		{"base64Encode", []byte{0, 1, 2, 0xff}, []byte("AAEC/w==")},
		// Names are case-insensitive in Coraza's registry
		// (`internal/transformations/transformations.go:24`).
		{"LOWERCASE", []byte("ABC"), []byte("abc")},
		// `none` is a transformation of its own.
		{"none", []byte("ABC"), []byte("ABC")},
		// A NUL byte survives the round trip.
		{"lowercase", []byte("A\x00B"), []byte("a\x00b")},
	}
	h := New("")
	for _, c := range cases {
		resp := h.Handle(transformRequest(c.name, c.input))
		got, ok := resp.(protocol.TransformResponse)
		if !ok {
			t.Errorf("%s(%q): %#v", c.name, c.input, resp)
			continue
		}
		if !bytes.Equal(got.Output, c.want) {
			t.Errorf("%s(%q) = %q, want %q", c.name, c.input, got.Output, c.want)
		}
	}
}

func TestTransformUnknownName(t *testing.T) {
	h := New("")
	for _, name := range []string{"nope", "lower case", `x" ,t:none,id:2`} {
		resp := h.Handle(transformRequest(name, []byte("x")))
		got, ok := resp.(protocol.ErrorResponse)
		if !ok || got.Kind != protocol.KindUnknownTransformation {
			t.Errorf("name %q: want unknown_transformation, got %#v", name, resp)
		}
	}
}

func TestBadRequests(t *testing.T) {
	h := New("")
	for _, line := range []string{
		`not json`,
		`{}`,
		`{"op":"nope"}`,
		`{"op":"transform","name":"lowercase","input":"!!!"}`,
		`{"op":"transform","name":"lowercase","input":"","extra":1}`,
		`{"op":"transform","name":"lowercase","input":""} {"op":"transform"}`,
		`{"op":"score","method":"R0VU","uri":"Lw==","headers":[["b25seS1uYW1l"]],"body":""}`,
		`{"op":"score","method":"R0VU","uri":"Lw==","headers":[["YQ==",null]],"body":""}`,
		// Header text that is not base64.
		`{"op":"score","method":"R0VU","uri":"Lw==","headers":[["Host","localhost"]],"body":""}`,
	} {
		got, ok := h.Handle([]byte(line)).(protocol.ErrorResponse)
		if !ok || got.Kind != protocol.KindBadRequest {
			t.Errorf("%s: want bad_request, got %#v", line, got)
		}
	}
}

// A missing or null required field is a bad_request that names the field, as
// is a sampling percentage CRS does not sample at.
func TestMissingFieldsAreNamed(t *testing.T) {
	score := func(method, uri, headers, body string) string {
		return `{"op":"score"` + method + uri + headers + body + `}`
	}
	const (
		method  = `,"method":"R0VU"`
		uri     = `,"uri":"Lw=="`
		headers = `,"headers":[]`
		body    = `,"body":""`
	)
	cases := []struct{ line, field string }{
		{`{"op":"transform","name":"lowercase"}`, "input"},
		{`{"op":"transform","name":"lowercase","input":null}`, "input"},
		{`{"op":"transform","input":""}`, "name"},
		{`{"op":"transform","name":"","input":""}`, "name"},
		{score("", uri, headers, body), "method"},
		{score(`,"method":null`, uri, headers, body), "method"},
		{score(method, "", headers, body), "uri"},
		{score(method, uri, "", body), "headers"},
		{score(method, uri, `,"headers":null`, body), "headers"},
		{score(method, uri, headers, ""), "body"},
		{score(method, uri, headers, `,"body":null`), "body"},
		{score(method, uri, headers, body+`,"sampling_percentage":100`), "sampling_percentage"},
		{score(method, uri, headers, body+`,"sampling_percentage":-1`), "sampling_percentage"},
	}
	h := New("")
	for _, c := range cases {
		got, ok := h.Handle([]byte(c.line)).(protocol.ErrorResponse)
		if !ok || got.Kind != protocol.KindBadRequest || !strings.Contains(got.Error, `"`+c.field+`"`) {
			t.Errorf("%s: want bad_request naming %q, got %#v", c.line, c.field, got)
		}
	}
}

// Empty values are valid, unlike missing ones.
func TestEmptyFieldsAreValid(t *testing.T) {
	line := `{"op":"transform","name":"lowercase","input":""}`
	if got, ok := New("").Handle([]byte(line)).(protocol.TransformResponse); !ok || len(got.Output) != 0 {
		t.Errorf("got %#v", got)
	}
}

// Names that differ in case share one compiled WAF.
func TestTransformCachesByLowercasedName(t *testing.T) {
	h := New("")
	for _, name := range []string{"lowercase", "LOWERCASE", "LowerCase"} {
		if _, ok := h.Handle(transformRequest(name, []byte("A"))).(protocol.TransformResponse); !ok {
			t.Fatalf("%s failed", name)
		}
	}
	if n := len(h.transformer.wafs); n != 1 {
		t.Errorf("%d cached WAFs, want 1", n)
	}
}

// Every line, blank ones included, gets one response, so a client never
// falls out of step; a bad line does not end the stream.
func TestServeAnswersEveryLine(t *testing.T) {
	in := strings.Join([]string{
		string(transformRequest("lowercase", []byte("ABC"))),
		``,
		`garbage`,
		string(transformRequest("uppercase", []byte("abc"))),
	}, "\n") // no trailing newline: the last line still counts
	var out bytes.Buffer
	if err := Serve(strings.NewReader(in), &out, New("")); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	want := []string{
		`{"output":"YWJj"}`,
		`{"error":"empty request line","kind":"bad_request"}`,
		`{"error":"invalid JSON: invalid character 'g' looking for beginning of value","kind":"bad_request"}`,
		`{"output":"QUJD"}`,
	}
	if len(lines) != len(want) {
		t.Fatalf("got %d lines, want %d:\n%s", len(lines), len(want), out.String())
	}
	for i := range want {
		if lines[i] != want[i] {
			t.Errorf("line %d = %s, want %s", i, lines[i], want[i])
		}
	}
}

// An empty read at the end of the input is not a request.
func TestServeEndsQuietlyAtEOF(t *testing.T) {
	for _, in := range []string{"", string(transformRequest("lowercase", nil)) + "\n"} {
		var out bytes.Buffer
		if err := Serve(strings.NewReader(in), &out, New("")); err != nil {
			t.Fatal(err)
		}
		if got, want := strings.Count(out.String(), "\n"), strings.Count(in, "\n"); got != want {
			t.Errorf("%q: %d responses for %d requests", in, got, want)
		}
	}
}

func TestServeLargeLine(t *testing.T) {
	input := bytes.Repeat([]byte("A"), 4<<20)
	var out bytes.Buffer
	if err := Serve(bytes.NewReader(append(transformRequest("lowercase", input), '\n')), &out, New("")); err != nil {
		t.Fatal(err)
	}
	var resp protocol.TransformResponse
	if err := json.Unmarshal(out.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(resp.Output, bytes.Repeat([]byte("a"), 4<<20)) {
		t.Fatal("large input mangled")
	}
}
