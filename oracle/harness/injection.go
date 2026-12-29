// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package harness

import (
	"github.com/corazawaf/coraza/v3"
	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"

	"github.com/foulsystem/foulwaf/oracle/internal/clibinjection"
	"github.com/foulsystem/foulwaf/oracle/protocol"
)

// Coraza's operators and C libinjection, side by side. Citations are paths in Coraza v3.9.0 (`c2d25b48`).
//
// The harness runs the operators through rules, as `transform` does, so that what is compared is what a rule gets:
//
//	SecRule ARGS_GET:x "@detectXSS"  "id:1,phase:1,pass,nolog,setvar:'tx.xss=1'"
//	SecRule ARGS_GET:x "@detectSQLi" "id:2,phase:1,pass,nolog,capture,setvar:'tx.sqli=1'"
//
// `@detectSQLi` writes the fingerprint to TX:0 only when the rule has `capture`
// (`internal/operators/detect_sqli.go:64-70`, `internal/corazawaf/transaction.go:538-547`), and TX:0 stays after the
// rule (`internal/corazawaf/rulegroup.go:338` resets the flag, not the variable). The XSS rule comes first so that
// nothing runs between the capture and the read. `@detectXSS` captures the value under `capture` only
// (`coraza v3.9.0:internal/operators/detect_xss.go:40-47`), which its rule does not have, so it is a verdict here.
//
// Both operators call `corazawaf/libinjection-go` v0.3.7, a Go port. The C side is the reference of D11.

const (
	injectionDirectives = `
SecRule ARGS_GET:x "@detectXSS" "id:1,phase:1,pass,nolog,setvar:'tx.xss=1'"
SecRule ARGS_GET:x "@detectSQLi" "id:2,phase:1,pass,nolog,capture,setvar:'tx.sqli=1'"
`
	injectionArg = "x"
)

type injector struct {
	waf coraza.WAF
}

func (i *injector) wafFor() (coraza.WAF, error) {
	if i.waf != nil {
		return i.waf, nil
	}
	w, err := coraza.NewWAF(coraza.NewWAFConfig().WithDirectives(injectionDirectives))
	if err != nil {
		return nil, newError(protocol.KindCoraza, "loading the detect rules: %v", err)
	}
	i.waf = w
	return w, nil
}

func (i *injector) run(req protocol.InjectionRequest) (protocol.InjectionResponse, error) {
	w, err := i.wafFor()
	if err != nil {
		return protocol.InjectionResponse{}, err
	}
	resp := protocol.InjectionResponse{
		Coraza: make([]protocol.Injection, 0, len(req.Inputs)),
		C:      make([]protocol.Injection, 0, len(req.Inputs)),
	}
	for _, input := range req.Inputs {
		coraza, err := corazaVerdict(w, input)
		if err != nil {
			return protocol.InjectionResponse{}, err
		}
		c, err := cVerdict(input)
		if err != nil {
			return protocol.InjectionResponse{}, err
		}
		resp.Coraza = append(resp.Coraza, coraza)
		resp.C = append(resp.C, c)
	}
	return resp, nil
}

func corazaVerdict(w coraza.WAF, input []byte) (protocol.Injection, error) {
	tx := w.NewTransaction()
	defer func() { _ = tx.Close() }()

	tx.AddGetRequestArgument(injectionArg, string(input))
	tx.ProcessRequestHeaders()

	state, ok := tx.(plugintypes.TransactionState)
	if !ok {
		return protocol.Injection{}, newError(protocol.KindInternal, "transaction is %T, not a TransactionState", tx)
	}
	txVars := state.Variables().TX()
	verdict := protocol.Injection{
		SQLi:        len(txVars.Get("sqli")) > 0,
		Fingerprint: []byte{},
		XSS:         len(txVars.Get("xss")) > 0,
	}
	if verdict.SQLi {
		captured := txVars.Get("0")
		if len(captured) != 1 {
			return protocol.Injection{}, newError(protocol.KindCoraza, "@detectSQLi matched without capturing TX:0 on %q", input)
		}
		verdict.Fingerprint = []byte(captured[0])
	}
	return verdict, nil
}

func cVerdict(input []byte) (protocol.Injection, error) {
	sqli, fingerprint := clibinjection.SQLi(input)
	xss, err := clibinjection.XSS(input)
	if err != nil {
		return protocol.Injection{}, newError(protocol.KindInternal, "%v", err)
	}
	if fingerprint == nil {
		fingerprint = []byte{}
	}
	return protocol.Injection{SQLi: sqli, Fingerprint: fingerprint, XSS: xss}, nil
}
