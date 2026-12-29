// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

// Command truncbody measures how Coraza v3 request body processors behave on a
// truncated request body.
//
// It is a research experiment for foulwaf: HAProxy cuts the request body to fit
// one SPOE frame (~16 KB with the default tune.bufsize) while CRS/Coraza expect
// up to SecRequestBodyLimit (13 MB in coraza.conf-recommended).
//
// Coraza is taken from the local clone through a `replace` directive in go.mod:
//
//	replace github.com/corazawaf/coraza/v3 => ../../../../../../corazawaf/coraza
//
// i.e. ~/src/github.com/corazawaf/coraza when this repository lives at
// ~/src/github.com/foulsystem/foulwaf. Results were recorded against
// `git -C ~/src/github.com/corazawaf/coraza describe --tags` = v3.8.1-50-g4e7f9751.
//
// Run with `go run .` from this directory. Output is a Markdown table.
//
// Scenarios, for every body and cut point:
//
//	A  "Coraza at its own limit": SecRequestBodyLimit = cut, ProcessPartial,
//	   the FULL body is fed through WriteRequestBody, Coraza truncates it.
//	B  "coraza-spoa": coraza.conf-recommended limits (13107200, Reject), only
//	   the truncated bytes are fed, as if they were the whole body.
//	C  "spoa with limit = frame size": like B (truncated bytes only) but with
//	   SecRequestBodyLimit = cut and ProcessPartial, to check whether a body that
//	   ends exactly at the limit is treated like scenario A.
//
// Every scenario also carries the original Content-Length header, as HAProxy's
// req.hdrs does.
package main

import (
	"bytes"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"

	"github.com/corazawaf/coraza/v3"
	"github.com/corazawaf/coraza/v3/collection"
	"github.com/corazawaf/coraza/v3/experimental/plugins"
	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/types"
)

const (
	marker      = "attackmarker"
	benign      = "benignmarker" // same length: replacing it keeps every cut point valid
	defaultCap  = 16384
	captureName = "truncbodycapture"
	// Rule ids used by the experiment, besides coraza.conf-recommended ones.
	probeRuleID  = 9000 // pass-only twin of 9001, evaluated BEFORE 200002/200003
	attackRuleID = 9001 // the deny rule requested, evaluated AFTER 200002/200003
)

// snapshot is what the phase 5 capture action reads from the transaction.
type snapshot struct {
	reqbodyProcessor string
	reqbodyError     string
	reqbodyErrorMsg  string
	inboundDataError string
	multipartFlags   []string // MULTIPART_* flags whose value is "1"
	argsLimit        string
	argsPost         []types.MatchData
	files            []types.MatchData
	fileSizes        []types.MatchData
	requestBodyLen   int
	xmlContent       int
	probeMatched     bool
}

// recorder keeps the snapshot of the transaction currently being run.
type recorder struct {
	last snapshot
}

// captureAction copies the transaction variables into its recorder. It runs in
// phase 5, which Coraza evaluates even after a phase 2 interruption
// (internal/corazawaf/rulegroup.go).
type captureAction struct {
	rec *recorder
}

func (a *captureAction) Init(plugintypes.RuleMetadata, string) error { return nil }

func (a *captureAction) Type() plugintypes.ActionType { return plugintypes.ActionTypeNondisruptive }

func (a *captureAction) Evaluate(_ plugintypes.RuleMetadata, tx plugintypes.TransactionState) {
	v := tx.Variables()
	flags := map[string]collection.Single{
		"MULTIPART_STRICT_ERROR":          v.MultipartStrictError(),
		"MULTIPART_DUPLICATE_PART_HEADER": v.MultipartDuplicatePartHeader(),
		"MULTIPART_INVALID_QUOTING":       v.MultipartInvalidQuoting(),
		"MULTIPART_DATA_AFTER":            v.MultipartDataAfter(),
	}
	var set []string
	for name, col := range flags {
		if col.Get() == "1" {
			set = append(set, name)
		}
	}
	sort.Strings(set)
	a.rec.last = snapshot{
		reqbodyProcessor: v.RequestBodyProcessor().Get(),
		reqbodyError:     v.RequestBodyError().Get(),
		reqbodyErrorMsg:  v.RequestBodyErrorMsg().Get(),
		inboundDataError: v.InboundDataError().Get(),
		multipartFlags:   set,
		argsLimit:        v.ArgumentsLimitReached().Get(),
		argsPost:         v.ArgsPost().FindAll(),
		files:            v.Files().FindAll(),
		fileSizes:        v.FilesSizes().FindAll(),
		requestBodyLen:   len(v.RequestBody().Get()),
		xmlContent:       len(v.RequestXML().FindString("/*")),
		probeMatched:     len(v.TX().Get("probe")) > 0,
	}
}

// directives renders the configuration: coraza.conf-recommended's request
// body rules 200000, 200001, 200002, 200003 (logdata dropped), 200005 and
// 200006, plus the experiment's rules.
func directives(limit int, action string) string {
	return fmt.Sprintf(`
SecRuleEngine On
SecRequestBodyAccess On
SecRequestBodyLimit %[1]d
SecRequestBodyInMemoryLimit %[7]d
SecRequestBodyLimitAction %[2]s
SecRequestBodyJsonDepthLimit 1024
SecArgumentsLimit 1000

SecRule REQUEST_HEADERS:Content-Type "^(?:application(?:/soap\+|/)|text/)xml" \
     "id:'200000',phase:1,t:none,t:lowercase,pass,nolog,ctl:requestBodyProcessor=XML"
SecRule REQUEST_HEADERS:Content-Type "^application/json" \
     "id:'200001',phase:1,t:none,t:lowercase,pass,nolog,ctl:requestBodyProcessor=JSON"
SecRule REQUEST_HEADERS:Content-Type "^application/[a-z0-9.-]+[+]json" \
     "id:'200006',phase:1,t:none,t:lowercase,pass,nolog,ctl:requestBodyProcessor=JSON"

SecRule ARGS_POST|REQUEST_BODY|XML:/* "@contains %[3]s" "id:%[4]d,phase:2,pass,nolog,setvar:tx.probe=1"

SecRule REQBODY_ERROR "!@eq 0" \
    "id:'200002', phase:2,t:none,log,deny,status:400,msg:'Failed to parse request body.',logdata:'%%{reqbody_error_msg}',severity:2"
SecRule MULTIPART_STRICT_ERROR "!@eq 0" \
    "id:'200003',phase:2,t:none,log,deny,status:400, \
    msg:'Multipart request body failed strict validation.'"
SecRule ARGUMENTS_LIMIT_REACHED "@eq 1" \
    "id:'200005',phase:2,t:none,log,deny,status:400, \
    msg:'Argument limit reached; request rejected (POST args)'"

SecRule ARGS_POST|REQUEST_BODY|XML:/* "@contains %[3]s" "id:%[5]d,phase:2,deny,status:403"

SecAction "id:9999,phase:5,pass,nolog,%[6]s"
`, limit, action, marker, probeRuleID, attackRuleID, captureName, inMemoryLimit(limit))
}

// inMemoryLimit is coraza.conf-recommended's 131072, lowered to the body limit
// because Coraza refuses an in-memory limit above the body limit.
func inMemoryLimit(limit int) int {
	return min(limit, 131072)
}

// body is a complete, valid request body plus the cut points to test.
type body struct {
	processor   string
	contentType string
	data        []byte
	cuts        []cut
}

type cut struct {
	name string
	at   int
}

func urlencodedBody() body {
	var b strings.Builder
	b.WriteString("user=alice&comment=hello+" + marker + "+world")
	for i := 0; b.Len() < 40*1024; i++ {
		// %41 is "A": the body is full of escapes so a cut can land inside one.
		fmt.Fprintf(&b, "&field%d=%s", i, strings.Repeat("%41b", 200))
	}
	data := []byte(b.String())
	esc := bytes.Index(data[defaultCap:], []byte("%41")) + defaultCap
	sep := bytes.IndexByte(data[defaultCap:], '&') + defaultCap
	return body{
		processor:   "urlencoded",
		contentType: "application/x-www-form-urlencoded",
		data:        data,
		cuts: []cut{
			{"16384", defaultCap},
			{"mid %XX escape", esc + 2},
			{"mid key (after &f)", sep + 2},
		},
	}
}

const boundary = "----foulwafBoundary7MA4YWxkTrZu0gW"

func multipartBody() body {
	var b bytes.Buffer
	fmt.Fprintf(&b, "--%s\r\nContent-Disposition: form-data; name=\"comment\"\r\n\r\nhello %s world\r\n", boundary, marker)
	for i := range 3 {
		fmt.Fprintf(&b, "--%s\r\nContent-Disposition: form-data; name=\"upload%d\"; filename=\"data%d.bin\"\r\nContent-Type: application/octet-stream\r\n\r\n", boundary, i, i)
		b.Write(bytes.Repeat([]byte("0123456789abcdef"), 850)) // 13600 bytes
		b.WriteString("\r\n")
	}
	fmt.Fprintf(&b, "--%s\r\nContent-Disposition: form-data; name=\"after\"\r\n\r\ntrailing field\r\n", boundary)
	fmt.Fprintf(&b, "--%s--\r\n", boundary)
	data := b.Bytes()

	delim := []byte("\r\n--" + boundary)
	firstFileEnd := bytes.Index(data[1024:], delim) + 1024
	secondHeader := bytes.Index(data[firstFileEnd:], []byte(`filename="data1`)) + firstFileEnd
	closing := bytes.LastIndex(data, []byte("\r\n--"+boundary+"--"))
	return body{
		processor:   "multipart",
		contentType: "multipart/form-data; boundary=" + boundary,
		data:        data,
		cuts: []cut{
			{"16384 (mid file 1)", defaultCap},
			{"mid delimiter after file 0", firstFileEnd + 10},
			{"right after file 0 CRLF", firstFileEnd + 2},
			{"mid part header (filename=\"da)", secondHeader + 12},
			{"before closing delimiter", closing},
			{"mid closing delimiter", closing + 12},
			{"closing delim w/o final --", closing + len(delim)},
		},
	}
}

func jsonBody() body {
	var b strings.Builder
	b.WriteString(`{"comment":"hello ` + marker + ` world","items":[`)
	for i := 0; b.Len() < 40*1024; i++ {
		if i > 0 {
			b.WriteString(",")
		}
		fmt.Fprintf(&b, `{"id":%d,"name":"%s","tags":["a","b",{"deep":[1,2,3]}]}`, i, strings.Repeat("x", 400))
	}
	b.WriteString(`]}`)
	data := []byte(b.String())
	str := bytes.Index(data[defaultCap:], []byte(`"name":"`)) + defaultCap
	elem := bytes.Index(data[defaultCap:], []byte(`},{`)) + defaultCap
	return body{
		processor:   "json",
		contentType: "application/json",
		data:        data,
		cuts: []cut{
			{"16384", defaultCap},
			{"mid string value", str + 20},
			{"between array elements (after },)", elem + 2},
		},
	}
}

func xmlBody() body {
	var b strings.Builder
	b.WriteString(`<?xml version="1.0"?><root><comment>hello ` + marker + ` world</comment>`)
	for i := 0; b.Len() < 40*1024; i++ {
		fmt.Fprintf(&b, `<item id="%d" kind="thing"><name>%s</name></item>`, i, strings.Repeat("y", 120))
	}
	b.WriteString(`</root>`)
	data := []byte(b.String())
	tag := bytes.Index(data[defaultCap:], []byte(`<item id=`)) + defaultCap
	text := bytes.Index(data[defaultCap:], []byte(`<name>`)) + defaultCap
	return body{
		processor:   "xml",
		contentType: "application/xml",
		data:        data,
		cuts: []cut{
			{"16384", defaultCap},
			{"mid tag (<ite)", tag + 4},
			{"mid attribute value (id=\")", tag + 10},
			{"mid text", text + 30},
		},
	}
}

type scenario struct {
	name      string
	limit     func(c cut) int
	action    string
	feedTrunc bool // true: feed data[:cut], false: feed the full body
}

// control runs the complete body with coraza.conf-recommended limits.
var control = scenario{name: "B", limit: func(cut) int { return 13107200 }, action: "Reject", feedTrunc: false}

type result struct {
	interruption string
	matched      []int
	snap         snapshot
}

// outcome is one case run twice: once with the attack marker in the first
// field, once with it replaced by a benign string of the same length.
type outcome struct {
	benign result
	attack result
}

func runCase(rec *recorder, sc scenario, bd body, c cut) (outcome, error) {
	payload := bd.data
	if sc.feedTrunc {
		payload = bd.data[:c.at]
	}
	attack, err := run(rec, sc.limit(c), sc.action, bd, payload)
	if err != nil {
		return outcome{}, err
	}
	benignRes, err := run(rec, sc.limit(c), sc.action, bd, bytes.ReplaceAll(payload, []byte(marker), []byte(benign)))
	if err != nil {
		return outcome{}, err
	}
	return outcome{benign: benignRes, attack: attack}, nil
}

func run(rec *recorder, limit int, action string, bd body, payload []byte) (result, error) {
	waf, err := coraza.NewWAF(coraza.NewWAFConfig().WithDirectives(directives(limit, action)))
	if err != nil {
		return result{}, fmt.Errorf("creating WAF: %w", err)
	}
	rec.last = snapshot{}
	tx := waf.NewTransaction()
	tx.ProcessConnection("127.0.0.1", 40000, "127.0.0.1", 80)
	tx.ProcessURI("/upload", "POST", "HTTP/1.1")
	tx.AddRequestHeader("Host", "example.com")
	tx.AddRequestHeader("Content-Type", bd.contentType)
	tx.AddRequestHeader("Content-Length", strconv.Itoa(len(bd.data)))
	if it := tx.ProcessRequestHeaders(); it != nil {
		return result{}, fmt.Errorf("unexpected phase 1 interruption by rule %d", it.RuleID)
	}
	// Same sequence as coraza-spoa internal/application.go:235-247.
	if _, _, err := tx.WriteRequestBody(payload); err != nil {
		return result{}, fmt.Errorf("writing body: %w", err)
	}
	if _, err := tx.ProcessRequestBody(); err != nil {
		return result{}, fmt.Errorf("processing body: %w", err)
	}
	tx.ProcessLogging()

	var res result
	if it := tx.Interruption(); it != nil {
		res.interruption = fmt.Sprintf("%s %d by %d", it.Action, it.Status, it.RuleID)
	}
	for _, mr := range tx.MatchedRules() {
		switch id := mr.Rule().ID(); id {
		case 200002, 200003, 200005, attackRuleID:
			res.matched = append(res.matched, id)
		}
	}
	res.snap = rec.last
	if err := tx.Close(); err != nil {
		return result{}, fmt.Errorf("closing transaction: %w", err)
	}
	return res, nil
}

func summariseCollections(s snapshot) string {
	var parts []string
	if len(s.argsPost) > 0 {
		total := 0
		withMarker := 0
		for _, m := range s.argsPost {
			total += len(m.Value())
			if strings.Contains(m.Value(), marker) {
				withMarker++
			}
		}
		parts = append(parts, fmt.Sprintf("ARGS_POST n=%d bytes=%d with-marker=%d", len(s.argsPost), total, withMarker))
	}
	if len(s.files) > 0 {
		var f []string
		sizes := map[string]string{}
		for _, m := range s.fileSizes {
			sizes[m.Key()] = m.Value()
		}
		for _, m := range s.files {
			f = append(f, fmt.Sprintf("%s(%s)", m.Value(), sizes[m.Value()]))
		}
		parts = append(parts, "FILES "+strings.Join(f, " "))
	}
	if s.requestBodyLen > 0 {
		parts = append(parts, fmt.Sprintf("REQUEST_BODY %dB", s.requestBodyLen))
	}
	if s.xmlContent > 0 {
		parts = append(parts, "XML:/* yes")
	}
	if len(parts) == 0 {
		return "none"
	}
	return strings.Join(parts, "; ")
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func main() {
	rec := &recorder{}
	plugins.RegisterAction(captureName, func() plugintypes.Action { return &captureAction{rec: rec} })

	scenarios := []scenario{
		{name: "A", limit: func(c cut) int { return c.at }, action: "ProcessPartial", feedTrunc: false},
		{name: "B", limit: func(cut) int { return 13107200 }, action: "Reject", feedTrunc: true},
		{name: "C", limit: func(c cut) int { return c.at }, action: "ProcessPartial", feedTrunc: true},
	}
	bodies := []body{urlencodedBody(), multipartBody(), jsonBody(), xmlBody()}

	fmt.Println("| processor | cut | sc | benign: interruption | attack: interruption | attack: matched | REQBODY_ERROR (msg) | INBOUND_DATA_ERROR | MULTIPART flags | marker inspected (probe 9000) | collections (attack run) |")
	fmt.Println("|---|---|---|---|---|---|---|---|---|---|---|")
	exit := 0
	for _, bd := range bodies {
		complete := cut{name: fmt.Sprintf("complete (%dB)", len(bd.data)), at: len(bd.data)}
		if o, err := runCase(rec, control, bd, complete); err != nil {
			fmt.Fprintf(os.Stderr, "%s complete: %v\n", bd.processor, err)
			exit = 1
		} else {
			printRow(bd.processor, complete.name, control.name, o)
		}
		for _, c := range bd.cuts {
			for _, sc := range scenarios {
				o, err := runCase(rec, sc, bd, c)
				if err != nil {
					fmt.Fprintf(os.Stderr, "%s %s %s: %v\n", bd.processor, c.name, sc.name, err)
					exit = 1
					continue
				}
				printRow(bd.processor, fmt.Sprintf("%s @%d", c.name, c.at), sc.name, o)
			}
		}
	}
	os.Exit(exit)
}

func printRow(processor, cutName, sc string, o outcome) {
	r := o.attack
	matched := make([]string, 0, len(r.matched))
	for _, id := range r.matched {
		matched = append(matched, strconv.Itoa(id))
	}
	reqErr := r.snap.reqbodyError
	if r.snap.reqbodyErrorMsg != "" {
		reqErr += " (" + r.snap.reqbodyErrorMsg + ")"
	}
	probe := "no"
	if r.snap.probeMatched {
		probe = "yes"
	}
	fmt.Printf("| %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s |\n",
		processor, cutName, sc, orDash(o.benign.interruption), orDash(r.interruption),
		orDash(strings.Join(matched, ",")),
		orDash(strings.ReplaceAll(reqErr, "|", "/")), orDash(r.snap.inboundDataError),
		orDash(strings.Join(r.snap.multipartFlags, ",")), probe, summariseCollections(r.snap))
}
