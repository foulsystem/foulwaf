// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package harness

import (
	"fmt"

	"github.com/corazawaf/coraza/v3"
	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/types"
	"github.com/corazawaf/coraza/v3/types/variables"

	"github.com/foulsystem/foulwaf/oracle/protocol"
)

// Mode C runs a request body through Coraza's intake and body processors
// with the request side of coraza.conf-recommended and no CRS, and reports
// the variables the processor filled. It answers the differential of the
// `urlencoded` processor (M0.11): ARGS_POST, the error variables, the
// limits; XML://@* and XML:/* for the `xml` processor (M1); FILES, FILES_NAMES,
// MULTIPART_PART_HEADERS and the MULTIPART_* flags for `multipart` (M2).
// Citations are paths in Coraza v3.9.0 (`c2d25b48`).

// bodyRunner builds one WAF per request: the limit and the action are part
// of the request, and without CRS a WAF compiles in microseconds.
type bodyRunner struct{}

func (bodyRunner) run(req protocol.BodyRequest) (protocol.BodyResponse, error) {
	var logged []int
	// Rule 200013 denies several Content-Type headers in phase 1; it is
	// removed so that the processor chosen among them stays compared
	// (`internal/corazawaf/transaction.go:464-488`).
	directives := corazaConf + "SecRuleRemoveById 200013\n"
	if req.Limit > 0 {
		// `SecRequestBodyInMemoryLimit` may not exceed the limit
		// (`internal/corazawaf/waf.go:476-484`).
		directives += fmt.Sprintf("SecRequestBodyInMemoryLimit %d\nSecRequestBodyLimit %d\n", req.Limit, req.Limit)
	}
	if req.Action != "" {
		directives += "SecRequestBodyLimitAction " + req.Action + "\n"
	}
	if req.ArgumentsLimit > 0 {
		directives += fmt.Sprintf("SecArgumentsLimit %d\n", req.ArgumentsLimit)
	}
	if req.JSONDepthLimit > 0 {
		directives += fmt.Sprintf("SecRequestBodyJsonDepthLimit %d\n", req.JSONDepthLimit)
	}
	if req.DetectionOnly {
		// The WAF's mode makes both limit actions ProcessPartial (`waf.go:120-133`).
		directives += "SecRuleEngine DetectionOnly\n"
	}
	waf, err := coraza.NewWAF(coraza.NewWAFConfig().
		WithErrorCallback(func(mr types.MatchedRule) { logged = append(logged, mr.Rule().ID()) }).
		WithDirectives(directives))
	if err != nil {
		return protocol.BodyResponse{}, newError(protocol.KindCoraza, "building the WAF: %v", err)
	}
	tx := waf.NewTransaction()
	defer func() { _ = tx.Close() }()

	interruption, err := runSplit(tx, protocol.ScoreRequest{
		Method:  []byte("POST"),
		URI:     []byte("/"),
		Headers: req.Headers,
		Body:    req.Body,
	}, req.Split)
	if err != nil {
		return protocol.BodyResponse{}, newError(protocol.KindCoraza, "%v", err)
	}
	// Phase 5 runs the logging rules, as coraza-spoa does at the end.
	state, ok := tx.(plugintypes.TransactionState)
	if !ok {
		return protocol.BodyResponse{}, newError(protocol.KindInternal, "transaction is %T, not a TransactionState", tx)
	}
	vars := state.Variables()
	var parseErr error
	// The error variables and the processor have no accessor of the public
	// interface, but the collection of any variable is reachable by name.
	single := func(name string) string {
		v, err := variables.Parse(name)
		if err != nil {
			parseErr = err
			return ""
		}
		if m := state.Collection(v).FindAll(); len(m) != 0 {
			return m[0].Value()
		}
		return ""
	}

	resp := protocol.BodyResponse{
		Processor:                    []byte(single("REQBODY_PROCESSOR")),
		ArgsPost:                     []protocol.Pair{},
		XMLAttributes:                [][]byte{},
		XMLContent:                   [][]byte{},
		Files:                        []protocol.Pair{},
		FilesNames:                   [][]byte{},
		FilesCombinedSize:            []byte(single("FILES_COMBINED_SIZE")),
		MultipartPartHeaders:         []protocol.Pair{},
		MultipartStrictError:         single("MULTIPART_STRICT_ERROR") == "1",
		MultipartDuplicatePartHeader: single("MULTIPART_DUPLICATE_PART_HEADER") == "1",
		MultipartInvalidQuoting:      single("MULTIPART_INVALID_QUOTING") == "1",
		RequestBody:                  []byte(single("REQUEST_BODY")),
		RequestBodyLength:            []byte(single("REQUEST_BODY_LENGTH")),
		ReqbodyError:                 single("REQBODY_ERROR") == "1",
		ReqbodyErrorMsg:              []byte(single("REQBODY_ERROR_MSG")),
		ReqbodyProcessorError:        single("REQBODY_PROCESSOR_ERROR") == "1",
		ReqbodyProcessorErrorMsg:     []byte(single("REQBODY_PROCESSOR_ERROR_MSG")),
		UrlencodedError:              single("URLENCODED_ERROR") == "1",
		ArgumentsLimit:               single("ARGUMENTS_LIMIT_REACHED") == "1",
		InboundDataError:             single("INBOUND_DATA_ERROR") == "1",
		MatchedRules:                 append([]int{}, logged...),
	}
	for _, m := range vars.ArgsPost().FindAll() {
		resp.ArgsPost = append(resp.ArgsPost, protocol.Pair{[]byte(m.Key()), []byte(m.Value())})
	}
	for _, m := range vars.Files().FindAll() {
		resp.Files = append(resp.Files, protocol.Pair{[]byte(m.Key()), []byte(m.Value())})
	}
	for _, m := range vars.FilesNames().FindAll() {
		resp.FilesNames = append(resp.FilesNames, []byte(m.Value()))
	}
	for _, m := range vars.MultipartPartHeaders().FindAll() {
		resp.MultipartPartHeaders = append(resp.MultipartPartHeaders, protocol.Pair{[]byte(m.Key()), []byte(m.Value())})
	}
	for _, value := range vars.RequestXML().Get("//@*") {
		resp.XMLAttributes = append(resp.XMLAttributes, []byte(value))
	}
	for _, value := range vars.RequestXML().Get("/*") {
		resp.XMLContent = append(resp.XMLContent, []byte(value))
	}
	if interruption != nil {
		resp.Interruption = &protocol.Interruption{
			RuleID: interruption.RuleID,
			Action: interruption.Action,
			Status: interruption.Status,
		}
	}
	if parseErr != nil {
		return protocol.BodyResponse{}, newError(protocol.KindInternal, "%v", parseErr)
	}
	return resp, nil
}
