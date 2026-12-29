// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package harness

import (
	"bytes"
	"fmt"

	"github.com/corazawaf/coraza/v3"
	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"

	"github.com/foulsystem/foulwaf/oracle/protocol"
)

// Coraza's `@ipMatch`, run through a rule as `transform` and `injection` run theirs. Citations are paths in
// Coraza v3.9.0 (`c2d25b48`).
//
// The harness compiles, for each request,
//
//	SecRule ARGS_GET:x "[!]@ipMatch <argument>" "id:1,phase:1,pass,nolog,setvar:'tx.matched=1'"
//
// so that what is compared is what a rule makes of the operator: the argument as `ParseOperator` hands it over
// (`internal/seclang/rule_parser.go:216-243`: blanks around it are cut, and `Cut` splits at the first space only), the
// load refusal of `newIPMatch` (`internal/operators/ip_match.go:48-98`), `net.ParseIP` on the value (`:121-133`) and
// the `!` of the rule (`internal/corazawaf/rule.go:886-896`). A WAF is built per request: the argument changes.
//
// The argument sits inside the quoted operator, so a quote, a backslash or a line break would be read as SecLang.
// A request holding one is refused (`bad_request`): the cases that matter have none.

const ipMatchArg = "x"

// ipMatchLoadRefused marks the error of a rule Coraza refuses to load.
func ipMatchLoadRefused(err error) *Error {
	return newError(protocol.KindLoad, "%v", err)
}

func runIPMatch(req protocol.IPMatchRequest) (protocol.IPMatchResponse, error) {
	if bytes.ContainsAny(req.Argument, "\"\\\r\n\x00") {
		return protocol.IPMatchResponse{}, newError(protocol.KindBadRequest,
			`"argument" holds a quote, a backslash, a line break or a NUL, which SecLang would read`)
	}
	negation := ""
	if req.Negated {
		negation = "!"
	}
	directives := fmt.Sprintf(
		`SecRule ARGS_GET:%s "%s@ipMatch %s" "id:1,phase:1,pass,nolog,setvar:'tx.matched=1'"`,
		ipMatchArg, negation, req.Argument)
	w, err := coraza.NewWAF(coraza.NewWAFConfig().WithDirectives(directives))
	if err != nil {
		return protocol.IPMatchResponse{}, ipMatchLoadRefused(err)
	}
	resp := protocol.IPMatchResponse{Matches: make([]bool, 0, len(req.Inputs))}
	for _, input := range req.Inputs {
		matched, err := ipMatchVerdict(w, input)
		if err != nil {
			return protocol.IPMatchResponse{}, err
		}
		resp.Matches = append(resp.Matches, matched)
	}
	return resp, nil
}

func ipMatchVerdict(w coraza.WAF, input []byte) (bool, error) {
	tx := w.NewTransaction()
	defer func() { _ = tx.Close() }()

	tx.AddGetRequestArgument(ipMatchArg, string(input))
	tx.ProcessRequestHeaders()

	state, ok := tx.(plugintypes.TransactionState)
	if !ok {
		return false, newError(protocol.KindInternal, "transaction is %T, not a TransactionState", tx)
	}
	return len(state.Variables().TX().Get("matched")) > 0, nil
}
