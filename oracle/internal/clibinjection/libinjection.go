// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

// Package clibinjection is C libinjection v4.0.3 (third_party/libinjection), the reference the Rust port
// `barbacane-libinjection` is checked against (D11, D22). It is built into the oracle only, with cgo.
package clibinjection

/*
#cgo CFLAGS: -O2 -I${SRCDIR}/../../../third_party/libinjection
#include "libinjection.h"
#include <stdlib.h>
*/
import "C"

import (
	"fmt"
	"unsafe"
)

// Version is what libinjection_version reports.
func Version() string { return C.GoString(C.libinjection_version()) }

// pointer is the address of b's first byte; an empty input still gets a valid address, as C expects.
func pointer(b []byte) *C.char {
	if len(b) == 0 {
		var zero C.char
		return &zero
	}
	return (*C.char)(unsafe.Pointer(&b[0]))
}

// SQLi is `libinjection_sqli`: whether input is SQL injection and, if so, its fingerprint (at most 7 bytes, the
// C string without its NUL).
func SQLi(input []byte) (bool, []byte) {
	// `libinjection.h`: "buffer of 8+ characters".
	var fingerprint [16]C.char
	if C.libinjection_sqli(pointer(input), C.size_t(len(input)), &fingerprint[0]) == C.LIBINJECTION_RESULT_FALSE {
		return false, nil
	}
	return true, []byte(C.GoString(&fingerprint[0]))
}

// XSS is `libinjection_xss`. It fails on LIBINJECTION_RESULT_ERROR, which no input should reach.
func XSS(input []byte) (bool, error) {
	switch result := C.libinjection_xss(pointer(input), C.size_t(len(input))); result {
	case C.LIBINJECTION_RESULT_FALSE:
		return false, nil
	case C.LIBINJECTION_RESULT_TRUE:
		return true, nil
	default:
		return false, fmt.Errorf("libinjection_xss returned %d on %q", int(result), input)
	}
}
