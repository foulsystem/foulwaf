// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package main

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/foulsystem/foulwaf/oracle/internal/crsfetch"
	"github.com/foulsystem/foulwaf/oracle/protocol"
)

// build compiles the oracle binary into a temporary directory.
func build(t *testing.T) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "oracle")
	if out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
	}
	return bin
}

// run spawns the binary, writes lines to its stdin and returns its stdout
// lines.
func run(t *testing.T, bin string, env []string, lines ...string) []string {
	t.Helper()
	cmd := exec.Command(bin)
	cmd.Env = append(os.Environ(), env...)
	cmd.Stdin = strings.NewReader(strings.Join(lines, "\n") + "\n")
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("oracle: %v\n%s", err, stderr.String())
	}
	return strings.Split(strings.TrimSuffix(stdout.String(), "\n"), "\n")
}

func TestBinaryTransformLowercase(t *testing.T) {
	got := run(t, build(t), nil, `{"op":"transform","name":"lowercase","input":"QUJD"}`)
	if want := `{"output":"YWJj"}`; len(got) != 1 || got[0] != want {
		t.Fatalf("got %q, want [%s]", got, want)
	}
}

func TestBinaryScore(t *testing.T) {
	dir := crsfetch.Dir(t)
	req, err := json.Marshal(protocol.ScoreRequest{
		Op: protocol.OpScore, Method: []byte("POST"), URI: []byte("/post"),
		Headers: []protocol.Header{
			protocol.NewHeader("Host", "localhost"),
			protocol.NewHeader("Content-Type", "application/x-www-form-urlencoded"),
		},
		Body: []byte("var=1234 OR 1=1"),
	})
	if err != nil {
		t.Fatal(err)
	}
	got := run(t, build(t), []string{crsfetch.Env + "=" + dir}, string(req))
	var resp protocol.ScoreResponse
	if err := json.Unmarshal([]byte(got[0]), &resp); err != nil {
		t.Fatalf("%s: %v", got[0], err)
	}
	if !slices.Contains(resp.MatchedRules, 942100) || resp.InboundScore == 0 {
		t.Fatalf("CRS regression 942100-1 not scored: %s", got[0])
	}
}
