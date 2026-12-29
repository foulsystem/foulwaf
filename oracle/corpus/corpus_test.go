// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package corpus

import (
	"errors"
	"testing"
)

func TestExpandCoversTheMatrix(t *testing.T) {
	cases := Expand("942100-1", []byte("1 OR 1=1"), 7)
	if got, want := len(cases), len(Mutations)*len(Placements); got != want {
		t.Fatalf("got %d cases, want %d", got, want)
	}
	if cases[0].Mutation != MutationNone || cases[0].Placement != PlacementQueryArg {
		t.Errorf("first case %+v, want none at query_arg", cases[0])
	}
}

func TestStubsReportNotImplemented(t *testing.T) {
	if _, err := MutationFullWidth.Apply([]byte("x"), 0); !errors.Is(err, ErrNotImplemented) {
		t.Errorf("mutation: %v", err)
	}
	if _, err := PlacementCookie.Request([]byte("x")); !errors.Is(err, ErrNotImplemented) {
		t.Errorf("placement: %v", err)
	}
	got, err := MutationNone.Apply([]byte("x"), 0)
	if err != nil || string(got) != "x" {
		t.Errorf("none: %q, %v", got, err)
	}
}
