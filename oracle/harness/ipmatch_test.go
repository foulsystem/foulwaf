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

func ipMatch(t *testing.T, argument string, negated bool, inputs ...string) any {
	t.Helper()
	req := protocol.IPMatchRequest{Op: protocol.OpIPMatch, Argument: []byte(argument), Negated: negated}
	req.Inputs = make([][]byte, 0, len(inputs))
	for _, input := range inputs {
		req.Inputs = append(req.Inputs, []byte(input))
	}
	line, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	return New("").Handle(line)
}

func TestIPMatch(t *testing.T) {
	for _, tc := range []struct {
		argument string
		negated  bool
		inputs   []string
		want     []bool
	}{
		{"10.0.0.0/8, 192.168.1.1", false, []string{"10.1.2.3", "192.168.1.1", "192.168.1.2", "::ffff:10.0.0.1"}, []bool{true, true, false, true}},
		{"10.0.0.0/8", true, []string{"10.1.2.3", "11.0.0.1", "not an address", ""}, []bool{false, true, true, true}},
		{"", false, []string{"10.0.0.1", ""}, []bool{false, false}},
		{"::/0", false, []string{"::1", "1.2.3.4"}, []bool{true, false}},
	} {
		resp, ok := ipMatch(t, tc.argument, tc.negated, tc.inputs...).(protocol.IPMatchResponse)
		if !ok {
			t.Fatalf("%q: not an IPMatchResponse", tc.argument)
		}
		if !slices.Equal(resp.Matches, tc.want) {
			t.Errorf("%q negated=%v on %q: got %v, want %v", tc.argument, tc.negated, tc.inputs, resp.Matches, tc.want)
		}
	}
}

func TestIPMatchRefusedArgumentIsALoadError(t *testing.T) {
	for _, argument := range []string{"garbage", "10.0.0.1,garbage", "10.0.0.0/33", "%{tx.allowed}", "010.0.0.1"} {
		resp, ok := ipMatch(t, argument, false, "10.0.0.1").(protocol.ErrorResponse)
		if !ok || resp.Kind != protocol.KindLoad {
			t.Errorf("%q: got %+v, want a load error", argument, resp)
		}
	}
}

func TestIPMatchRefusesWhatSecLangWouldRead(t *testing.T) {
	for _, argument := range []string{"10.0.0.1\"", "10.0.0.1\\", "10.0.0.1\n", "10.0.0.1\x00"} {
		resp, ok := ipMatch(t, argument, false, "10.0.0.1").(protocol.ErrorResponse)
		if !ok || resp.Kind != protocol.KindBadRequest {
			t.Errorf("%q: got %+v, want bad_request", argument, resp)
		}
	}
}

func TestIPMatchRejectsNull(t *testing.T) {
	for _, line := range []string{
		`{"op":"ipmatch","inputs":[]}`,
		`{"op":"ipmatch","argument":"MTAuMC4wLjE="}`,
		`{"op":"ipmatch","argument":"MTAuMC4wLjE=","inputs":[null]}`,
	} {
		if _, ok := New("").Handle([]byte(line)).(protocol.ErrorResponse); !ok {
			t.Errorf("%s: not an error", line)
		}
	}
}
