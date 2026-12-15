// Command oracle is the Coraza differential oracle of foulwaf (D22): a
// test-only process that answers newline-delimited JSON requests on stdin
// with Coraza's results on stdout. See README.md for the protocol.
package main

import (
	"fmt"
	"os"

	"github.com/foulsystem/foulwaf/oracle/harness"
)

// crsDirEnv names the CRS directory score mode loads (see README.md).
const crsDirEnv = "FOULWAF_CRS_DIR"

func main() {
	if err := harness.Serve(os.Stdin, os.Stdout, harness.New(os.Getenv(crsDirEnv))); err != nil {
		fmt.Fprintln(os.Stderr, "oracle:", err)
		os.Exit(1)
	}
}
