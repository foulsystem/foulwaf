// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package harness

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/corazawaf/coraza/v3"
	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/types"

	"github.com/foulsystem/foulwaf/oracle/protocol"
)

// Mode B loads CRS at paranoia level 4 and scores serialised requests the
// way coraza-spoa does. Citations are paths in coraza-spoa v0.9.1+15
// (`381ab07`) and Coraza v3.9.0 (`c2d25b48`).

// Directive order follows Coraza's own CRS test (Coraza
// `testing/coreruleset/coreruleset_test.go:555-566`): Coraza config, test
// overrides, CRS setup, CRS rules. The first two stand in for
// `Include @coraza.conf-recommended` (coraza-spoa
// `example/coraza-spoa.yaml:21`); the loader reads CRS from disk, where
// coraza-spoa embeds it.
const (
	// corazaConf is a subset of `coraza.conf-recommended` (Coraza root), copied
	// for the request side: body access, limits and rules 200000-200007,
	// 200009-200011, 200013 and 200016, in the file's order. The response
	// rule 200012 and the response, audit and data-dir directives are left
	// out, since they cannot change a request's score, and
	// `SecRuleEngine On` stands where the file says `DetectionOnly`, as
	// coraza-spoa has it after its Include (`example/coraza-spoa.yaml:24`).
	//
	// Ported from Coraza v3.9.0 `coraza.conf-recommended`. Copyright 2022
	// Juan Pablo Tosso and the OWASP Coraza contributors, Apache-2.0 (D24).
	corazaConf = `
SecRuleEngine On
SecRxPreFilter Off
SecRequestBodyAccess On
SecRequestBodyJsonDepthLimit 1024
SecArgumentsLimit 1000
SecUploadFileLimit 100
SecRequestBodyLimit 13107200
SecRequestBodyInMemoryLimit 131072
SecRequestBodyLimitAction Reject

SecRule &REQUEST_HEADERS:Content-Type "@gt 1" \
     "id:'200013',phase:1,t:none,deny,status:400,log,msg:'Multiple Content-Type request headers'"
SecRule REQUEST_HEADERS:Content-Type "^[^a-z]*(?:application(?:/soap\+|/)|text/)xml" \
    "id:'200000',phase:1,t:none,t:lowercase,pass,nolog,ctl:requestBodyProcessor=XML"
SecRule REQUEST_HEADERS:Content-Type "^[^a-z]*application/json" \
    "id:'200001',phase:1,t:none,t:lowercase,pass,nolog,ctl:requestBodyProcessor=JSON"
SecRule REQUEST_HEADERS:Content-Type "^[^a-z]*application/[^\s;,]*[+]json" \
    "id:'200006',phase:1,t:none,t:lowercase,pass,nolog,ctl:requestBodyProcessor=JSON"
SecRule URI_PARSE_ERROR "@eq 1" \
    "id:'200009',phase:1,t:none,log,deny,status:400,msg:'URI failed to parse.'"
SecRule ARGUMENTS_LIMIT_REACHED "@eq 1" \
    "id:'200004',phase:1,t:none,log,deny,status:400,msg:'Argument limit reached; request rejected (GET/PATH args)'"
SecRule ARGUMENTS_LIMIT_REACHED "@eq 1" \
    "id:'200005',phase:2,t:none,log,deny,status:400,msg:'Argument limit reached; request rejected (request body)'"
SecRule REQBODY_ERROR "!@eq 0" \
    "id:'200002',phase:2,t:none,log,deny,status:400,msg:'Failed to parse request body.',logdata:'%{reqbody_error_msg}',severity:2"
SecRule REQUEST_HEADERS:Content-Type "@rx charset" \
    "id:'200010',phase:2,t:none,t:lowercase,log,deny,status:400, \
    msg:'Request body charset is not allowed.',logdata:'%{MATCHED_VAR}',severity:2,chain"
    SecRule REQUEST_HEADERS:Content-Type "!@rx charset\s*=\s*\"?(?:utf-8|utf8|us-ascii|iso-8859-1|iso-8859-15|windows-1252)\"?\s*(?:;|$)" \
        "t:none,t:lowercase"
SecRule REQUEST_HEADERS:Content-Type "@rx charset.*charset" \
    "id:'200011',phase:2,t:none,t:lowercase,log,deny,status:400, \
    msg:'Request body charset is declared more than once.',logdata:'%{MATCHED_VAR}',severity:2"
SecRule MULTIPART_STRICT_ERROR "!@eq 0" \
    "id:'200003',phase:2,t:none,log,deny,status:400,msg:'Multipart request body failed strict validation.', \
    logdata:'MULTIPART_DUPLICATE_PART_HEADER=%{MULTIPART_DUPLICATE_PART_HEADER}, \
    MULTIPART_INVALID_QUOTING=%{MULTIPART_INVALID_QUOTING}, \
    MULTIPART_FILE_LIMIT_EXCEEDED=%{MULTIPART_FILE_LIMIT_EXCEEDED}'"
SecRule MULTIPART_FILENAME_CHARSET "!@rx ^(?:utf-8|iso-8859-1|us-ascii)$" \
    "id:'200007',phase:2,t:none,t:lowercase,log,deny,status:400, \
    msg:'Multipart filename* declares a charset outside the allowlist.', \
    logdata:'%{MATCHED_VAR_NAME}=%{MATCHED_VAR}'"
SecRule MULTIPART_PART_HEADERS "@rx (?i)\bname\s*=\s*\x22(?:[^\x22\x5c]|\x5c.)*?\x5c?\bfilename\*?\s*=" \
    "id:'200016',phase:2,t:none,log,deny,status:400, \
    msg:'Multipart: filename parameter inside a quoted part name'"
`

	// crsTestOverrides is rule 900005 of CRS's regression-suite README with
	// the same setvars, minus `ctl:ruleEngine=DetectionOnly` (the harness runs with the
	// engine On, like production) and `ctl:ruleRemoveById=910000` (no such
	// rule in v4.32.0). It sets paranoia level 4 and the limits that enable
	// CRS's size and encoding checks.
	//
	// Ported from OWASP CRS v4.31.0 `tests/regression/README.md:48-61`,
	// Copyright (c) 2006-2020 Trustwave and contributors, Copyright (c)
	// 2021-2026 CRS project, Apache-2.0 (D24).
	crsTestOverrides = `
SecAction "id:900005,\
  phase:1,\
  nolog,\
  pass,\
  setvar:tx.blocking_paranoia_level=4,\
  setvar:tx.crs_validate_utf8_encoding=1,\
  setvar:tx.arg_name_length=100,\
  setvar:tx.arg_length=400,\
  setvar:tx.total_arg_length=64000,\
  setvar:tx.max_num_args=255,\
  setvar:tx.max_file_size=64100,\
  setvar:tx.combined_file_sizes=65535"
`

	// crsSampling is rule 900400 of `crs-setup.conf.example` (CRS v4.32.0,
	// `:881-888`) with a percentage under 100: rule 901450 then skips CRS for
	// the requests whose id does not draw under it.
	crsSampling = `SecAction "id:900400,phase:1,pass,nolog,setvar:tx.sampling_percentage=%d"`

	// The CRS files, relative to FOULWAF_CRS_DIR (a CRS release's layout).
	crsSetup = "crs-setup.conf.example"
	crsRules = "rules/*.conf"

	// scoreVar is the TX variable coraza-spoa exports as the anomaly score
	// (`internal/application.go:709`).
	scoreVar = "blocking_inbound_anomaly_score"

	// The connection every request comes from: the wire carries none.
	clientAddr = "127.0.0.1"
	clientPort = 40000
	serverAddr = "127.0.0.1"
	serverPort = 80
	httpProto  = "HTTP/1.1"
)

type scorer struct {
	crsDir string
	// wafs holds CRS compiled once per tx.sampling_percentage asked for; 0
	// is the CRS default.
	wafs map[int]coraza.WAF
	// logged collects the ids of rules that matched and log, in match order,
	// for the transaction in flight. Coraza calls the error callback only for
	// rules with logging on (`internal/corazawaf/transaction.go:719`), and
	// `MatchedRule` has no public accessor for that flag.
	logged []int
}

// load compiles CRS once per sampling percentage, on the first score request
// that asks for it.
func (s *scorer) load(sampling int) (coraza.WAF, error) {
	if waf, ok := s.wafs[sampling]; ok {
		return waf, nil
	}
	if s.crsDir == "" {
		return nil, newError(protocol.KindNotConfigured, "score mode needs FOULWAF_CRS_DIR, the CRS directory")
	}
	for _, p := range []string{crsSetup, filepath.Dir(crsRules)} {
		if _, err := os.Stat(filepath.Join(s.crsDir, p)); err != nil {
			return nil, newError(protocol.KindNotConfigured, "FOULWAF_CRS_DIR=%q is not a CRS directory: %v", s.crsDir, err)
		}
	}
	cfg := coraza.NewWAFConfig().
		WithRootFS(os.DirFS(s.crsDir)).
		WithErrorCallback(func(mr types.MatchedRule) { s.logged = append(s.logged, mr.Rule().ID()) }).
		WithDirectives(corazaConf).
		WithDirectives(crsTestOverrides)
	if sampling != 0 {
		cfg = cfg.WithDirectives(fmt.Sprintf(crsSampling, sampling))
	}
	cfg = cfg.
		WithDirectives("Include " + crsSetup).
		WithDirectives("Include " + crsRules)
	waf, err := coraza.NewWAF(cfg)
	if err != nil {
		return nil, newError(protocol.KindCoraza, "loading CRS from %q: %v", s.crsDir, err)
	}
	if s.wafs == nil {
		s.wafs = map[int]coraza.WAF{}
	}
	s.wafs[sampling] = waf
	return waf, nil
}

func (s *scorer) score(req protocol.ScoreRequest) (protocol.ScoreResponse, error) {
	// D35: Coraza denies every cut JSON body with 400; foulwaf inspects it as
	// far as it goes. The scores differ by design, so the request is refused
	// before any Coraza work. Only JSON is excluded: Coraza tolerates a cut
	// urlencoded or multipart body, so those still compare. JSON means what
	// rules 200001 and 200006 of corazaConf select.
	if req.Truncated && isJSON(req.Headers) {
		return protocol.ScoreResponse{}, newError(protocol.KindExcluded,
			"truncated JSON bodies are excluded from score parity (D35)")
	}
	waf, err := s.load(req.SamplingPercentage)
	if err != nil {
		return protocol.ScoreResponse{}, err
	}
	s.logged = s.logged[:0]

	// coraza-spoa opens the transaction with the id HAProxy sent
	// (`internal/application.go:169`), and UNIQUE_ID holds it (Coraza
	// `internal/corazawaf/waf.go:309`).
	var tx types.Transaction
	if len(req.ID) != 0 {
		tx = waf.NewTransactionWithID(string(req.ID))
	} else {
		tx = waf.NewTransaction()
	}
	defer func() { _ = tx.Close() }()

	interruption, err := run(tx, req)
	if err != nil {
		return protocol.ScoreResponse{}, newError(protocol.KindCoraza, "%v", err)
	}

	state, ok := tx.(plugintypes.TransactionState)
	if !ok {
		return protocol.ScoreResponse{}, newError(protocol.KindInternal, "transaction is %T, not a TransactionState", tx)
	}
	var score int64
	if values := state.Variables().TX().Get(scoreVar); len(values) != 0 {
		score, err = strconv.ParseInt(values[0], 10, 64)
		if err != nil {
			return protocol.ScoreResponse{}, newError(protocol.KindCoraza, "tx.%s = %q: %v", scoreVar, values[0], err)
		}
	}

	resp := protocol.ScoreResponse{
		InboundScore: score,
		MatchedRules: append([]int{}, s.logged...),
	}
	if interruption != nil {
		resp.Interruption = &protocol.Interruption{
			RuleID: interruption.RuleID,
			Action: interruption.Action,
			Status: interruption.Status,
		}
	}
	return resp, nil
}

// jsonContentType matches the lowercased Content-Type that rules 200001 and
// 200006 of corazaConf route to the JSON body processor.
var jsonContentType = regexp.MustCompile(`^[^a-z]*application/json|^[^a-z]*application/[^\s;,]*[+]json`)

// isJSON reports whether any Content-Type header selects the JSON body
// processor, as corazaConf does.
func isJSON(headers []protocol.Header) bool {
	for _, h := range headers {
		if strings.EqualFold(string(h[0]), "content-type") &&
			jsonContentType.MatchString(strings.ToLower(string(h[1]))) {
			return true
		}
	}
	return false
}

// run drives phases 1 and 2 as coraza-spoa does
// (`internal/application.go:214-248`) and returns the interruption, if any.
func run(tx types.Transaction, req protocol.ScoreRequest) (*types.Interruption, error) {
	return runSplit(tx, req, 0)
}

// runSplit is run with the body written in two WriteRequestBody calls, the
// first of split bytes, when split falls inside the body; it stops at the
// first interruption a write returns.
func runSplit(tx types.Transaction, req protocol.ScoreRequest, split int) (*types.Interruption, error) {
	tx.ProcessConnection(clientAddr, clientPort, serverAddr, serverPort)
	tx.ProcessURI(string(req.URI), string(req.Method), httpProto)
	for _, h := range req.Headers {
		name, value := string(h[0]), string(h[1])
		tx.AddRequestHeader(name, value)
		// coraza-spoa passes the Host header to SetServerName
		// (`internal/application.go:267-269`); HAProxy lowercases names.
		if strings.EqualFold(name, "host") {
			tx.SetServerName(value)
		}
	}
	if it := tx.ProcessRequestHeaders(); it != nil {
		return it, nil
	}
	chunks := [][]byte{req.Body}
	if split > 0 && split < len(req.Body) {
		chunks = [][]byte{req.Body[:split], req.Body[split:]}
	}
	for _, chunk := range chunks {
		it, _, err := tx.WriteRequestBody(chunk)
		if err != nil {
			return nil, fmt.Errorf("writing request body: %w", err)
		}
		if it != nil {
			return it, nil
		}
	}
	it, err := tx.ProcessRequestBody()
	if err != nil {
		return nil, fmt.Errorf("processing request body: %w", err)
	}
	return it, nil
}
