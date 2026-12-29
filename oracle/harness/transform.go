// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package harness

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/corazawaf/coraza/v3"
	"github.com/corazawaf/coraza/v3/experimental/plugins"
	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"

	"github.com/foulsystem/foulwaf/oracle/protocol"
)

// Mode A runs Coraza's own transformation code, through a rule. Citations
// are paths in Coraza v3.9.0 (`c2d25b48`).
//
// Coraza keeps its transformations in `internal/transformations`, which a
// module outside Coraza cannot import, and its public registry only
// registers (`experimental/plugins/transformations.go:13`): there is no
// lookup by name. What is public is the operator registry
// (`experimental/plugins/operators.go:13`). So the harness compiles
//
//	SecRule ARGS_GET:x "@foulwafCapture" "phase:1,t:none,t:<name>"
//
// where `@foulwafCapture` stores the value it is given. That value is what
// the rule pipeline hands every operator after `t:<name>`: the real
// transformation, resolved by name at rule load (`internal/actions/t.go:37`).
// For ARGS_GET the rule runs it through the per-phase cache,
// `Rule.transformArgBudget` (`internal/corazawaf/rule.go:306`, `:510`);
// `Rule.executeTransformations` (`rule.go:309`, `:917`) is the uncached branch.
// Both keep the value as it was before a step that fails (`rule.go:551-556`,
// `:920-925`); the oracle reports what a rule would see.

const (
	captureOperator = "foulwafcapture"
	captureVar      = "foulwaf_capture"
	captureArg      = "x"
)

// transformationName is every transformation name Coraza registers
// (`internal/transformations/transformations.go:31-64`). Restricting the
// charset keeps the name from injecting SecLang into the generated rule.
var transformationName = regexp.MustCompile(`^[A-Za-z0-9]+$`)

func init() {
	plugins.RegisterOperator(captureOperator, func(plugintypes.OperatorOptions) (plugintypes.Operator, error) {
		return capture{}, nil
	})
}

// capture is an operator that always matches and keeps its input in the
// transaction's TX collection.
type capture struct{}

func (capture) Evaluate(tx plugintypes.TransactionState, value string) bool {
	tx.Variables().TX().Set(captureVar, []string{value})
	return true
}

type transformer struct {
	// wafs holds one compiled WAF per lowercased transformation name.
	wafs map[string]coraza.WAF
}

func newTransformer() transformer {
	return transformer{wafs: make(map[string]coraza.WAF)}
}

// waf returns the WAF compiled for transformation name. Coraza matches
// names case-insensitively, so the cache is keyed by the lowercased name.
func (t *transformer) waf(name string) (coraza.WAF, error) {
	if !transformationName.MatchString(name) {
		return nil, newError(protocol.KindUnknownTransformation, "invalid transformation name %q", name)
	}
	name = strings.ToLower(name)
	if w, ok := t.wafs[name]; ok {
		return w, nil
	}
	directives := fmt.Sprintf(
		`SecRule ARGS_GET:%s "@%s" "id:1,phase:1,pass,nolog,t:none,t:%s"`,
		captureArg, captureOperator, name)
	w, err := coraza.NewWAF(coraza.NewWAFConfig().WithDirectives(directives))
	if err != nil {
		// The only way the generated rule fails to load is an unknown `t:`.
		return nil, newError(protocol.KindUnknownTransformation, "transformation %q: %v", name, err)
	}
	t.wafs[name] = w
	return w, nil
}

func (t *transformer) transform(req protocol.TransformRequest) (protocol.TransformResponse, error) {
	w, err := t.waf(req.Name)
	if err != nil {
		return protocol.TransformResponse{}, err
	}
	tx := w.NewTransaction()
	defer func() { _ = tx.Close() }()

	tx.AddGetRequestArgument(captureArg, string(req.Input))
	tx.ProcessRequestHeaders()

	state, ok := tx.(plugintypes.TransactionState)
	if !ok {
		return protocol.TransformResponse{}, newError(protocol.KindInternal, "transaction is %T, not a TransactionState", tx)
	}
	captured := state.Variables().TX().Get(captureVar)
	if len(captured) != 1 {
		return protocol.TransformResponse{}, newError(protocol.KindCoraza, "rule did not run for %q (captured %d values)", req.Name, len(captured))
	}
	// A non-nil slice encodes as "" and not as null.
	return protocol.TransformResponse{Output: append([]byte{}, captured[0]...)}, nil
}
