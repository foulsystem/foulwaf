// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

// Package crsfetch finds or downloads a CRS release for the oracle's tests.
// It is imported by tests only.
package crsfetch

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

const (
	// Env names the CRS directory a developer or CI provides.
	Env = "FOULWAF_CRS_DIR"

	// Version is the CRS tag the oracle tests against (D21).
	Version = "v4.32.0"

	// tarballURL is the release asset of CRS v4.32.0 without its tests, not
	// the auto-generated tag archive: an asset is a fixed file, an archive is
	// rebuilt by GitHub on demand. Its rules/ and crs-setup.conf.example are
	// the tag's (diffed against the tag archive).
	tarballURL = "https://github.com/coreruleset/coreruleset/releases/download/" + Version + "/coreruleset-4.32.0-minimal.tar.gz"

	// tarballSHA256 is the digest GitHub publishes for that asset
	// (`gh release view v4.32.0 --repo coreruleset/coreruleset --json assets`).
	// A download that does not match is refused. Bump it with Version.
	tarballSHA256 = "becbc0aee4c02ef34916127292805b6cc0fcb3f6335dbf1cfa82dbf8e0576f9c"

	// ciEnv is set by CI runners: a missing CRS then fails the test.
	ciEnv = "CI"
)

// Dir returns a CRS directory (one holding `crs-setup.conf.example` and
// `rules/`). Order: $FOULWAF_CRS_DIR, then `third_party/coreruleset` (the
// repository's submodule) when it is checked out, then
// `oracle/.crs-cache/<version>` (git-ignored), downloaded and checked against
// tarballSHA256 when missing.
//
// When none is available the test is skipped, unless the CI environment
// variable is set: CI never skips a parity test.
func Dir(tb testing.TB) string {
	tb.Helper()
	if dir := os.Getenv(Env); dir != "" {
		return dir
	}
	root, err := oracleDir()
	if err != nil {
		unavailable(tb, "%v", err)
	}
	if submodule := filepath.Join(root, "..", "third_party", "coreruleset"); complete(submodule) {
		return submodule
	}
	cache := filepath.Join(root, ".crs-cache", Version)
	if !complete(cache) {
		if err := download(cache); err != nil {
			unavailable(tb, "set %s, check out third_party/coreruleset, or allow network to download CRS %s: %v", Env, Version, err)
		}
	}
	return cache
}

// unavailable ends the test: a failure in CI, a skip elsewhere.
func unavailable(tb testing.TB, format string, args ...any) {
	tb.Helper()
	if os.Getenv(ciEnv) != "" {
		tb.Fatalf("no CRS: "+format, args...)
	}
	tb.Skipf("no CRS: "+format, args...)
}

// oracleDir returns the directory of the oracle module.
func oracleDir() (string, error) {
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		return "", errors.New("cannot locate the oracle module")
	}
	// file is <oracle>/internal/crsfetch/crsfetch.go
	return filepath.Join(filepath.Dir(file), "..", ".."), nil
}

func complete(dir string) bool {
	for _, p := range []string{"crs-setup.conf.example", "rules"} {
		if _, err := os.Stat(filepath.Join(dir, p)); err != nil {
			return false
		}
	}
	return true
}

// download extracts the setup file and the rules of the release tarball into
// dir, through a temporary directory so a failed download leaves no partial
// cache.
func download(dir string) error {
	client := &http.Client{Timeout: 2 * time.Minute}
	resp, err := client.Get(tarballURL)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("GET %s: %s", tarballURL, resp.Status)
	}
	// The asset is 300 kB: check it whole before extracting any of it.
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	if sum := sha256.Sum256(body); hex.EncodeToString(sum[:]) != tarballSHA256 {
		return fmt.Errorf("%s has sha256 %x, want %s", tarballURL, sum, tarballSHA256)
	}

	parent := filepath.Dir(dir)
	if err := os.MkdirAll(parent, 0o755); err != nil {
		return err
	}
	tmp, err := os.MkdirTemp(parent, ".download-")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(tmp) }()

	if err := extract(bytes.NewReader(body), tmp); err != nil {
		return err
	}
	if !complete(tmp) {
		return errors.New("tarball lacks crs-setup.conf.example or rules/")
	}
	_ = os.RemoveAll(dir)
	return os.Rename(tmp, dir)
}

// extract writes `crs-setup.conf.example` and `rules/**` from a GitHub
// release tarball (one top-level directory) into dst.
func extract(r io.Reader, dst string) error {
	gz, err := gzip.NewReader(r)
	if err != nil {
		return err
	}
	tr := tar.NewReader(gz)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		_, rel, found := strings.Cut(hdr.Name, "/")
		if !found || hdr.Typeflag != tar.TypeReg {
			continue
		}
		if rel != "crs-setup.conf.example" && !strings.HasPrefix(rel, "rules/") {
			continue
		}
		clean := path.Clean(rel)
		if !filepath.IsLocal(clean) {
			return fmt.Errorf("unsafe path in tarball: %q", hdr.Name)
		}
		target := filepath.Join(dst, filepath.FromSlash(clean))
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return err
		}
		if err := writeFile(target, tr); err != nil {
			return err
		}
	}
}

func writeFile(target string, r io.Reader) error {
	f, err := os.Create(target)
	if err != nil {
		return err
	}
	if _, err := io.Copy(f, r); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}
