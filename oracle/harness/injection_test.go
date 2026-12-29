// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package harness

import (
	"encoding/json"
	"testing"

	"github.com/foulsystem/foulwaf/oracle/internal/clibinjection"
	"github.com/foulsystem/foulwaf/oracle/protocol"
)

func TestInjection(t *testing.T) {
	inputs := [][]byte{
		[]byte("1' or 1=1--"),
		[]byte("<script>alert(1)</script>"),
		[]byte("hello"),
		{},
		[]byte("a\x00' or 1=1"),
	}
	line, err := json.Marshal(protocol.InjectionRequest{Op: protocol.OpInjection, Inputs: inputs})
	if err != nil {
		t.Fatal(err)
	}
	resp, ok := New("").Handle(line).(protocol.InjectionResponse)
	if !ok {
		t.Fatalf("not an InjectionResponse")
	}
	if len(resp.Coraza) != len(inputs) || len(resp.C) != len(inputs) {
		t.Fatalf("got %d and %d answers for %d inputs", len(resp.Coraza), len(resp.C), len(inputs))
	}
	for i, input := range inputs {
		got, want := resp.Coraza[i], resp.C[i]
		if got.SQLi != want.SQLi || string(got.Fingerprint) != string(want.Fingerprint) || got.XSS != want.XSS {
			t.Errorf("%q: Coraza %+v, C %+v", input, got, want)
		}
	}
	if !resp.C[0].SQLi || len(resp.C[0].Fingerprint) == 0 {
		t.Errorf("C on %q: %+v, want SQLi with a fingerprint", inputs[0], resp.C[0])
	}
	if !resp.C[1].XSS || resp.C[1].SQLi {
		t.Errorf("C on %q: %+v, want XSS only", inputs[1], resp.C[1])
	}
	if resp.C[2].SQLi || resp.C[2].XSS || resp.C[3].SQLi || resp.C[3].XSS {
		t.Errorf("benign inputs flagged: %+v %+v", resp.C[2], resp.C[3])
	}
}

func TestInjectionRejectsNull(t *testing.T) {
	for _, line := range []string{
		`{"op":"injection"}`,
		`{"op":"injection","inputs":[null]}`,
	} {
		if _, ok := New("").Handle([]byte(line)).(protocol.ErrorResponse); !ok {
			t.Errorf("%s: not an error", line)
		}
	}
}

func TestCLibinjectionVersion(t *testing.T) {
	if got := clibinjection.Version(); got != "4.0.3" {
		t.Errorf("version %q, want 4.0.3", got)
	}
}
