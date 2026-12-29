// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package harness

import (
	"encoding/json"
	"slices"
	"testing"

	"github.com/foulsystem/foulwaf/oracle/protocol"
)

func bodyRequest(contentType string, body string, limit int, action string) []byte {
	headers := []protocol.Header{protocol.NewHeader("Host", "localhost")}
	if contentType != "" {
		headers = append(headers, protocol.NewHeader("Content-Type", contentType))
	}
	b, err := json.Marshal(protocol.BodyRequest{
		Op: protocol.OpBody, Headers: headers, Body: []byte(body), Limit: limit, Action: action,
	})
	if err != nil {
		panic(err)
	}
	return b
}

func pairs(resp protocol.BodyResponse) []string {
	var out []string
	for _, p := range resp.ArgsPost {
		out = append(out, string(p[0])+"="+string(p[1]))
	}
	slices.Sort(out)
	return out
}

func TestBodyUrlencoded(t *testing.T) {
	const form = "application/x-www-form-urlencoded"
	cases := []struct {
		name, contentType, body string
		want                    []string
		errorFlag               bool
	}{
		{"plus and percent", form, "a=b+c&d=%41", []string{"a=b c", "d=A"}, false},
		{"no equals", form, "flag&x=1", []string{"flag=", "x=1"}, false},
		{"duplicates", form, "a=1&a=2", []string{"a=1", "a=2"}, false},
		// A bad escape keeps its bytes (`internal/url/url.go:111-147`).
		{"bad escape", form, "a=%zz&b=%", []string{"a=%zz", "b=%"}, false},
		{"parameters", "Application/X-WWW-Form-Urlencoded; charset=utf-8", "a=1", []string{"a=1"}, false},
		{"other type", "text/plain", "a=1", nil, false},
	}
	h := New("")
	for _, c := range cases {
		resp, ok := h.Handle(bodyRequest(c.contentType, c.body, 0, "")).(protocol.BodyResponse)
		if !ok {
			t.Errorf("%s: not a BodyResponse", c.name)
			continue
		}
		if got := pairs(resp); !slices.Equal(got, c.want) {
			t.Errorf("%s: ARGS_POST = %q, want %q", c.name, got, c.want)
		}
		if resp.ReqbodyError != c.errorFlag || resp.UrlencodedError {
			t.Errorf("%s: REQBODY_ERROR=%v URLENCODED_ERROR=%v", c.name, resp.ReqbodyError, resp.UrlencodedError)
		}
	}
}

func TestBodyLimit(t *testing.T) {
	h := New("")
	resp, ok := h.Handle(bodyRequest("application/x-www-form-urlencoded", "a=1&b=2", 7, "Reject")).(protocol.BodyResponse)
	if !ok {
		t.Fatal("not a BodyResponse")
	}
	// A body of exactly the limit trips it (`internal/corazawaf/transaction.go:1241`).
	if resp.Interruption == nil || resp.Interruption.Status != 413 || !resp.InboundDataError {
		t.Errorf("Reject at the limit: %+v", resp)
	}
	resp, ok = h.Handle(bodyRequest("application/x-www-form-urlencoded", "a=1&b=2", 5, "ProcessPartial")).(protocol.BodyResponse)
	if !ok {
		t.Fatal("not a BodyResponse")
	}
	if got, want := pairs(resp), []string{"a=1", "b="}; !slices.Equal(got, want) || !resp.InboundDataError || resp.Interruption != nil {
		t.Errorf("ProcessPartial: %q, %+v", got, resp)
	}
	// DetectionOnly makes Reject ProcessPartial (`waf.go:120-133`).
	line, err := json.Marshal(protocol.BodyRequest{
		Op:            protocol.OpBody,
		Headers:       []protocol.Header{protocol.NewHeader("Content-Type", "application/x-www-form-urlencoded")},
		Body:          []byte("a=1&b=2"),
		Limit:         5,
		Action:        protocol.ActionReject,
		DetectionOnly: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	resp, ok = h.Handle(line).(protocol.BodyResponse)
	if !ok {
		t.Fatal("not a BodyResponse")
	}
	if got, want := pairs(resp), []string{"a=1", "b="}; !slices.Equal(got, want) || !resp.InboundDataError || resp.Interruption != nil {
		t.Errorf("DetectionOnly under Reject: %q, %+v", got, resp)
	}
}

func TestBodyBadRequests(t *testing.T) {
	h := New("")
	for _, line := range []string{
		`{"op":"body","body":""}`,
		`{"op":"body","headers":[]}`,
		`{"op":"body","headers":[],"body":"","limit":-1}`,
		`{"op":"body","headers":[],"body":"","action":"Drop"}`,
		`{"op":"body","headers":[],"body":"","split":-1}`,
		`{"op":"body","headers":[],"body":"","extra":1}`,
	} {
		if got, ok := h.Handle([]byte(line)).(protocol.ErrorResponse); !ok || got.Kind != protocol.KindBadRequest {
			t.Errorf("%s: want bad_request, got %#v", line, got)
		}
	}
}

// A body written in two chunks is one body; the second chunk crosses the limit
// and is refused with the intake interruption (status 413, rule 0).
func TestBodySplit(t *testing.T) {
	h := New("")
	request := func(limit, split int) []byte {
		b, err := json.Marshal(protocol.BodyRequest{
			Op:      protocol.OpBody,
			Headers: []protocol.Header{protocol.NewHeader("Content-Type", "application/x-www-form-urlencoded")},
			Body:    []byte("a=%41&b=2"),
			Limit:   limit,
			Split:   split,
		})
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	resp, ok := h.Handle(request(0, 4)).(protocol.BodyResponse)
	if !ok {
		t.Fatal("not a BodyResponse")
	}
	if got, want := pairs(resp), []string{"a=A", "b=2"}; !slices.Equal(got, want) || resp.Interruption != nil {
		t.Errorf("two chunks: %q, %+v", got, resp)
	}
	resp, ok = h.Handle(request(7, 4)).(protocol.BodyResponse)
	if !ok {
		t.Fatal("not a BodyResponse")
	}
	if resp.Interruption == nil || resp.Interruption.RuleID != 0 || resp.Interruption.Status != 413 || !resp.InboundDataError {
		t.Errorf("second chunk over the limit: %+v", resp)
	}
}

// A JSON body is chosen by rules 200001 and 200006 and flattened into ARGS_POST
// (`internal/bodyprocessors/json.go`); a body that is not JSON fails with the
// four variables of generateRequestBodyError (`transaction.go:2169-2173`,
// `:2182-2196`) and rule 200002 denies it; past the depth limit it fails too.
func TestBodyJSON(t *testing.T) {
	h := New("")
	request := func(contentType, body string, depth, arguments int) protocol.BodyResponse {
		b, err := json.Marshal(protocol.BodyRequest{
			Op:             protocol.OpBody,
			Headers:        []protocol.Header{protocol.NewHeader("Content-Type", contentType)},
			Body:           []byte(body),
			JSONDepthLimit: depth,
			ArgumentsLimit: arguments,
		})
		if err != nil {
			t.Fatal(err)
		}
		resp, ok := h.Handle(b).(protocol.BodyResponse)
		if !ok {
			t.Fatalf("%s: not a BodyResponse", body)
		}
		return resp
	}

	resp := request("application/json", `{"a":{"b":[1,"x",null]},"c":true}`, 0, 0)
	want := []string{"json.a.b.0=1", "json.a.b.1=x", "json.a.b.2=", "json.a.b=3", "json.c=true"}
	if got := pairs(resp); !slices.Equal(got, want) || string(resp.Processor) != "JSON" || resp.ReqbodyError {
		t.Errorf("valid: %q, %+v", got, resp)
	}

	resp = request("application/vnd.api+json", `{"a":1,"b":`, 0, 0)
	if got, want := pairs(resp), []string{"json.a=1"}; !slices.Equal(got, want) {
		t.Errorf("cut: ARGS_POST %q, want %q", got, want)
	}
	if !resp.ReqbodyError || !resp.ReqbodyProcessorError ||
		string(resp.ReqbodyErrorMsg) != "JSON: "+string(resp.ReqbodyProcessorErrorMsg) ||
		len(resp.ReqbodyProcessorErrorMsg) == 0 {
		t.Errorf("cut: the four variables: %+v", resp)
	}
	if resp.Interruption == nil || resp.Interruption.RuleID != 200002 || resp.Interruption.Status != 400 {
		t.Errorf("cut: rule 200002 should deny: %+v", resp)
	}

	resp = request("application/json", `[[[1]]]`, 2, 0)
	if !resp.ReqbodyError || string(resp.ReqbodyProcessorErrorMsg) != "max recursion reached while reading json object" {
		t.Errorf("depth limit: %+v", resp)
	}

	// A dropped body argument is a request body error too, but rule 200005,
	// above 200002, denies first (Coraza v3.9.0,
	// `internal/corazawaf/transaction.go:1448-1450`, `coraza.conf-recommended`).
	resp = request("application/json", `{"a":1,"b":2,"c":3}`, 0, 2)
	if !resp.ArgumentsLimit || !resp.ReqbodyError ||
		string(resp.ReqbodyErrorMsg) != "JSON: SecArgumentsLimit exceeded" ||
		resp.Interruption == nil || resp.Interruption.RuleID != 200005 {
		t.Errorf("argument limit: %+v", resp)
	}
}

// An XML body is chosen by rule 200000 and read into XML://@* and XML:/*
// (`internal/bodyprocessors/xml.go`), nothing into ARGS_POST; a malformed one
// fails with Go's message, keeps nothing and is denied by rule 200002, and so
// does a document that ends too soon, unless SecRequestBodyLimit cut it
// (Coraza v3.9.0, `internal/bodyprocessors/xml.go:56-58`, `:377-379`).
func TestBodyXML(t *testing.T) {
	h := New("")
	request := func(body string) protocol.BodyResponse {
		b, err := json.Marshal(protocol.BodyRequest{
			Op:      protocol.OpBody,
			Headers: []protocol.Header{protocol.NewHeader("Content-Type", "application/xml")},
			Body:    []byte(body),
		})
		if err != nil {
			t.Fatal(err)
		}
		resp, ok := h.Handle(b).(protocol.BodyResponse)
		if !ok {
			t.Fatalf("%s: not a BodyResponse", body)
		}
		return resp
	}
	strs := func(values [][]byte) []string {
		out := []string{}
		for _, v := range values {
			out = append(out, string(v))
		}
		return out
	}

	resp := request("<a x=\"1\"> hi <b y='two'>there</b></a>")
	if string(resp.Processor) != "XML" || resp.ReqbodyError || len(resp.ArgsPost) != 0 ||
		!slices.Equal(strs(resp.XMLAttributes), []string{"1", "two"}) ||
		!slices.Equal(strs(resp.XMLContent), []string{"hi", "there"}) {
		t.Errorf("valid: %+v", resp)
	}

	resp = request(`<a>x</b>`)
	if !resp.ReqbodyError || len(resp.XMLContent) != 0 ||
		string(resp.ReqbodyProcessorErrorMsg) != "XML syntax error on line 1: unexpected end element </b>" ||
		string(resp.ReqbodyErrorMsg) != "XML: "+string(resp.ReqbodyProcessorErrorMsg) {
		t.Errorf("malformed: %+v", resp)
	}
	if resp.Interruption == nil || resp.Interruption.RuleID != 200002 {
		t.Errorf("malformed: rule 200002 should deny: %+v", resp)
	}

	resp = request(`<a>x<b>y`)
	if !resp.ReqbodyError || len(resp.XMLContent) != 0 ||
		string(resp.ReqbodyProcessorErrorMsg) != "XML syntax error on line 1: unexpected EOF" {
		t.Errorf("unexpected EOF: %+v", resp)
	}
}

// A multipart body is read into ARGS_POST (fields), FILES, FILES_NAMES,
// FILES_COMBINED_SIZE and MULTIPART_PART_HEADERS, never into REQUEST_BODY
// (`internal/bodyprocessors/multipart.go:27-351`); a body that fails the
// reader sets MULTIPART_STRICT_ERROR and is denied by rule 200003.
func TestBodyMultipart(t *testing.T) {
	h := New("")
	request := func(body string) protocol.BodyResponse {
		b, err := json.Marshal(protocol.BodyRequest{
			Op:      protocol.OpBody,
			Headers: []protocol.Header{protocol.NewHeader("Content-Type", "multipart/form-data; boundary=B")},
			Body:    []byte(body),
		})
		if err != nil {
			t.Fatal(err)
		}
		resp, ok := h.Handle(b).(protocol.BodyResponse)
		if !ok {
			t.Fatalf("%s: not a BodyResponse", body)
		}
		return resp
	}

	resp := request("--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n" +
		"--B\r\nContent-Disposition: form-data; name=\"f\"; filename=\"x.txt\"\r\n\r\nhello\r\n--B--\r\n")
	if string(resp.Processor) != "MULTIPART" || resp.ReqbodyError || resp.MultipartStrictError ||
		len(resp.ArgsPost) != 1 || string(resp.ArgsPost[0][1]) != "1" ||
		len(resp.Files) != 1 || string(resp.Files[0][1]) != "x.txt" ||
		len(resp.FilesNames) != 1 || string(resp.FilesNames[0]) != "f" ||
		string(resp.FilesCombinedSize) != "6" || len(resp.MultipartPartHeaders) != 2 ||
		len(resp.RequestBody) != 0 {
		t.Errorf("valid: %+v", resp)
	}

	resp = request("--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n--B\r\nbad\r\n\r\n")
	if !resp.ReqbodyError || !resp.MultipartStrictError ||
		string(resp.ReqbodyProcessorErrorMsg) != "malformed MIME header: missing colon: \"bad\"" ||
		string(resp.ReqbodyErrorMsg) != "MULTIPART: "+string(resp.ReqbodyProcessorErrorMsg) {
		t.Errorf("malformed: %+v", resp)
	}
	if resp.Interruption == nil {
		t.Errorf("malformed: should be denied: %+v", resp)
	}
}
