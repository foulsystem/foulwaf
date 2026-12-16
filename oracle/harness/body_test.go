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
		// A bad escape keeps its bytes (`internal/url/url.go:100-135`).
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
	// A body of exactly the limit trips it (`internal/corazawaf/transaction.go:992`).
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
