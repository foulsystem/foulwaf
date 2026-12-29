// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

// Same benchmark as rxcheck, on Go regexp with Coraza's (?sm) prefix.
// Usage: go run main.go [crs_rx.txt]
package main

import (
	"fmt"
	"os"
	"runtime"
	"regexp"
	"strings"
	"time"
)

func main() {
	path := "../crs_rx.txt"
	if len(os.Args) > 1 {
		path = os.Args[1]
	}
	b, _ := os.ReadFile(path)
	var res []*regexp.Regexp
	t := time.Now()
	for _, p := range strings.Split(strings.TrimRight(string(b), "\n"), "\n") {
		re, err := regexp.Compile("(?sm)" + p)
		if err != nil {
			fmt.Println("FAIL", err)
			continue
		}
		res = append(res, re)
	}
	fmt.Println("compiled", len(res), time.Since(t))
	payload := strings.Repeat("GET /index.php?id=12345&name=john+doe&q=hello%20world HTTP/1.1 Mozilla/5.0 (X11; Linux x86_64) ", 40)
	t = time.Now()
	hits := 0
	for i := 0; i < 20; i++ {
		for _, re := range res {
			if re.MatchString(payload) {
				hits++
			}
		}
	}
	runtime.GC(); var ms runtime.MemStats; runtime.ReadMemStats(&ms); fmt.Println("heap KiB", ms.HeapAlloc/1024, len(res))
	fmt.Println("match full pass", time.Since(t)/20, "hits", hits/20)
}
