# References

Upstream source is the source of truth. A path written `~/src/<host>/<owner>/<repo>/…` in these docs points to a local clone: make it with `git clone https://<host>/<owner>/<repo> ~/src/<host>/<owner>/<repo>` (or a `git_clone` tool that clones to the same place), then `git -C ~/src/<host>/<owner>/<repo> checkout <version read>` from the table below. A citation written `v2.8.0:src/flt_spoe.c:803` is a file and line at that tag of the repository the note names; `zentinel-modsec v0.19.0:src/bytes.rs` names the project too; a bare path such as `internal/operators/rx.go:66` is in Coraza; `go1.26.1 unicode/utf8/utf8.go:219` is a path under `src/` of that Go release, and `golang.org/x/net v0.64.0 html/entity.go:17` names the module. When a research note and upstream code disagree, the code wins: fix the note.

## Research notes

Notes with file:line citations into upstream code, taken at the versions below. Read the matching note before working in its area.

- [`docs/research/summary.md`](docs/research/summary.md): the question, the short answer and where each part is argued. **Read first.**
- [`docs/research/crs-inventory.md`](docs/research/crs-inventory.md): what "compatible" means, the regression suite, and every directive, operator, transformation, variable, action and `ctl:` CRS uses, with counts. **Read before** adding to the CRS profile or revisiting D2.
- [`docs/research/regex.md`](docs/research/regex.md): CRS's RE2 policy, the 335 `@rx` operators of the pinned CRS on `regex::bytes`, byte vs Unicode mode, `(?m)`, throughput against Go `regexp`. **Read before** touching `@rx`, the prefilter, or revisiting D8, D36, D45, D46.
- [`docs/research/prior-art.md`](docs/research/prior-art.md): Coraza's design, zentinel-modsec, parapet, their scores, line counts, shortcuts and stalls; the reasons not to fork. **Read before** revisiting D1 or borrowing their code.
- [`docs/research/libinjection.md`](docs/research/libinjection.md): Rust ports, our differential test against C v4.0.3 on 2.3M inputs, speed. **Read before** touching `@detectSQLi`/`@detectXSS` or revisiting D11.
- [`docs/research/haproxy-spoe.md`](docs/research/haproxy-spoe.md): HAProxy integration options, SPOE on HAProxy 3.1+, the body limit, the agent. **Read before** working on the agent or revisiting D14–D18, D35, D37, D38.
- [`docs/research/haproxy-2.8-n42.md`](docs/research/haproxy-2.8-n42.md): n42-gateway's Coraza SPOE hook, running it with an external HAProxy 3.2, and why 2.8/3.0 were dropped. **Read before** working on the agent's handshake, the configs, or revisiting D16, D19, D20, D37.
- [`docs/research/crowdsec.md`](docs/research/crowdsec.md): the CrowdSec LAPI stream, the bouncer's contract, the ban-list data structure and effort. **Read before** touching `foulwaf-crowdsec` or revisiting D41.
- [`docs/research/waf-checker.md`](docs/research/waf-checker.md): waf-checker and GoTestWAF as oracles, and why neither runs in CI. **Read before** revisiting D42 or building the corpora of D22, D23 and D33.
- [`docs/research/linker.md`](docs/research/linker.md): mold against lld on the musl targets, the measurement behind D48.
- [`docs/research/checkers.md`](docs/research/checkers.md): checkers proposed for CI (RustSec, `cargo fmt`, rustqual, code-buster, Kani, Creusot, Verus, MIRAI, Shuttle, loom, Miri, cargo-shear, cargo-machete, cargo-hack, cargo-nextest, OpenSSF Scorecard, Semgrep, Bearer, lockbud, Dylint, GCC `-fanalyzer`): which run already and why the others do not.
- [`docs/research/experiments/`](docs/research/experiments/README.md): the programs behind the measurements, and how to rerun them.

## Upstream

| Repo | Version read | Use for |
|---|---|---|
| `coreruleset/coreruleset` | v4.31.0 (the pinned tag, D21); `5623d6e4c` (4.32.0-dev, after v4.31.0) for the research notes | the rules, `crs-setup.conf.example`, the regression suite (`tests/regression/tests`), its Coraza overrides (`tests/regression/coraza-overrides.yaml`) and its rig (`tests/docker-compose.yml`, the marker rule and the engine mode of the HTTP check, D109) |
| `coreruleset/documentation` | `8f688ca` | contribution rules (RE2 policy), exclusion mechanisms, paranoia levels, plugins |
| `coreruleset/crslang` | v0.2.0+17 (`05a7523`) | CRS's planned YAML rule language; not used yet |
| `coreruleset/website` | `8a2e3d3` | project context only |
| `coreruleset/go-ftw` | v2.8.0 (`5901274`) | the regression-test runner: what it sends for a stage (`ftwhttp/request.go`, `test/types.go`, `test/defaults.go`), what it checks (`runner/check_logs.go`, `runner/check_status.go`), the test sanity rules (`runner/run.go`); the in-process runner mirrors it (D21). The HTTP check (D109) runs its image: the log markers and the rule-id regexes (`waflog/read.go:29`, `:35`, `:55-103`, `:302-303`), the marker request (`runner/run.go:270-305`, `utils/generic.go:16-26`), an ignored test never run (`runner/run.go:146-151`), the config keys (`config/types.go`) |
| `coreruleset/ftw-tests-schema` | v3.0.1 (`7bb8f9d`) | the YAML schema of the tests (`types/types.go`) and of the engine overrides (`types/overrides/types.go`) the in-process runner parses strictly (D21, D52) |
| `corazawaf/coraza` | v3.8.1+50 (`4e7f9751`) | reference semantics: transformations, body processors, operators, `coraza.conf-recommended`; the differential oracle (D22); moves only through a milestone (D97) |
| `corazawaf/coraza.io` | `d2ffe17` | Coraza's documentation |
| `corazawaf/coraza-spoa` | v0.9.1+15 (`381ab07`) | the SPOE wire contract (D15), the NOTIFY arguments (`internal/agent.go:66-167`, `internal/application.go:80-250`: the id `:159-167`, the request target `:216-225`, the protocol `:224`; D100), the string form of the headers argument (`internal/application.go:252-275`, D99), its go-ftw skip list (`ftw/ftw.yml`) and marker rule (`ftw/coraza-spoa.yaml:39-45`, ported to `e2e/foulwaf.yaml`, D109), config keys (`example/coraza-spoa.yaml`, `config.go:54-65`, D30), its example SPOE and HAProxy configs (`example/haproxy/coraza.cfg:6`, `:24-25`, `haproxy.cfg:42-43`; D100), the ACK's variables (`internal/agent.go:132-135`, `internal/application.go:203`, `:704`, `:718`, `:723`; D101, D108) and its `error` codes (`internal/application.go:620-625`), the attack-rule filter of the SPOE rule-id export (`internal/application.go:672-693`; the metric counts every matched rule, `internal/metrics.go:96-98`) and the metric labels (`internal/metrics.go:78-124`, D32, D69), SIGHUP reload (`main.go:43-49`, `:155-161` (the flags, the metrics server's timeouts; D106), `main.go:180-198`, D31), the D33 baseline |
| `dropmorepackets/haproxy-go` | v0.1.1 | the SPOP decoder coraza-spoa `381ab07` uses: a NULL argument reads as empty bytes (`pkg/encoding/kvscanner.go:181`, `:194`, `:213-214`; D99, D100) |
| `haproxy/haproxy` | v3.2.0, v3.5.0 | SPOE and SPOP on 3.1+ (`src/flt_spoe.c`, `src/mux_spop.c`, `doc/SPOE.txt`, `doc/configuration.txt`); the test encoder of `apps/spoa/src/spec.rs` is written from `doc/SPOE.txt` § 3 (frames, typed data, varint) and `doc/configuration.txt:25629-25640` (`req.hdrs_bin`), with HAProxy's source where the text is silent: `include/haproxy/intops.h:551-612`, `include/haproxy/spoe-t.h:49-97`, `include/haproxy/spoe.h:103-118`, `src/mux_spop.c:1390-1455` (HELLO), `:715-717`, `:1294-1305`, `:1897-1899` (the stream limit, the streams failed by a closed connection, an AGENT-DISCONNECT received; D106), `src/flt_spoe.c:1222` and `src/http_fetch.c:522-527`, `:575-588` (D99), `doc/SPOE.txt:949-954` and `:1066-1080` (the ACK and `set-var`, D101), `src/http_fetch.c:1263-1294` (the `query` fetch), `src/sample.c:2770-2776` and `src/flt_spoe.c:628` (`bytes(0)` of an empty input, an empty sample sent as BINARY; D100), `src/mux_spop.c:1061-1082`, `:1550`, `:1770-1775`, `:2083-2084`, `:2132-2133`, `:2148-2149`, `:2196-2197`, `:2232-2240`, `:2274-2276`, `:3238`, `include/haproxy/spoe-t.h:50`, `:124-132` and `doc/SPOE.txt:681-686`, `:718-724`, `:754-779`, `:1102-1126` (the frame-header pre-check and the statuses of `apps/spoa/src/codec.rs`, D98), `doc/configuration.txt:10883-10899`, `src/tcpcheck.c:764-957`, `:5053-5125` and `doc/SPOE.txt:890-893`, `:932-937` (`option spop-check`, D108), `doc/SPOE.txt:306` (`option set-on-error`, D37), `src/http_fetch.c:726-740`, `:1085-1114`, `doc/configuration.txt:25434-25443`, `:25927-25934` (`url` and `pathq`), `src/http_ana.c:836`, `:4238-4243` (the buffered request), `src/mux_spop.c:646` (the idle timeout of a SPOP connection; D108), `src/h1.c:136-145`, `:222-268`, `:535-544`, `:978-983`, `include/haproxy/htx.h:492` and `src/http_fetch.c:1085-1105` (what HAProxy rejects or rewrites before SPOE, the reasons of `e2e/ftw.yml`; D109) |
| `git.haproxy.org/git/haproxy-2.8` | v2.8.0, v2.8.32 | SPOE on 2.8, evidence for D16 (`src/flt_spoe.c`, `include/haproxy/channel-t.h`) and for D98 (ABORT belongs to fragmentation: `src/flt_spoe.c:585`, `:993`) |
| `n42-gateway/n42-gateway` | v0.16.4 (production), v0.17.0; `upstream/master` `c2cd6303` | the Coraza SPOE templates (`rootfs/etc/templates/modsecurity/`), WAF annotations, HAProxy version per release, external HAProxy mode (D19); `c2cd6303` is the base of the drafts in `docs/upstream/n42-gateway/` (D20) |
| `crowdsecurity/cs-haproxy-spoa-bouncer` | v0.4.1 (`f3a79a1`) | the bouncer foulwaf's ban list replaces: decision pulling, lookup, usage metrics (D41) |
| `crowdsecurity/go-cs-bouncer` | v0.0.21 | the LAPI stream client the bouncer uses (D41) |
| `crowdsecurity/crowdsec` | v1.7.5 | the LAPI handlers and `pkg/models/localapi_swagger.yaml` (D41) |
| `SecH0us3/waf-checker` | 1.10.0 (`a293ce6`) | the WAF tester D42 takes ideas from |
| `wallarm/gotestwaf` | v0.5.11 (`5daeba0`) | a WAF tester with an MIT corpus (D42) |
| `spnngl/speculaire` | `397c06bd` | release profile, allocator, linker and CI tooling we copy (D27, D47, D48, D75) |
| `saschaontour/rustqual` | 1.8.3 (`0dc1e18`) | a checker weighed in `docs/research/checkers.md` |
| `tool-bunker/code-buster` | 1.0.2 (`c62ccf5`) | a checker weighed in `docs/research/checkers.md` |
| `creusot-rs/creusot` | v0.16.0+ (`057eef99f`) | a checker weighed in `docs/research/checkers.md` |
| `verus-lang/verus` | 0.2026.12.13+ (`6e62e815b`) | a checker weighed in `docs/research/checkers.md` |
| `endorlabs/mirai` | v1.1.12 (`aae0a56`) | a checker weighed in `docs/research/checkers.md` |
| `tokio-rs/loom` | 0.7.3 (`d450c26`) | a checker weighed in `docs/research/checkers.md` |
| `ossf/scorecard-action` | v2.6.0 (`23f22cd`) | `scorecard.yml` and the restrictions on a publishing workflow (D76) |
| `ossf/scorecard` | v5.7.0+ (`315fcf48`) | the checks D76 measured |
| `semgrep/semgrep` | v1.165.0+ (`b311e7bbe`) | a checker weighed in `docs/research/checkers.md` |
| `bearer/bearer` | v2.1.3+ (`fe001dfa`) | a checker weighed in `docs/research/checkers.md` |
| `BurtonQin/lockbud` | `aa38408` | a checker weighed in `docs/research/checkers.md` |
| `trailofbits/dylint` | v6.7.0+ (`6b20b33e`) | a checker weighed in `docs/research/checkers.md` |
| `spnngl/dedens` | `7d9feca0` | the allocator measurements behind speculaire's D46 (D47) |
| Go (`golang/go`) | go1.26.1 | the standard-library code the transformation ports copy (D55): `path.Clean` (`src/path/path.go`), the case tables and `ToLower` (`src/unicode/tables.go`, `letter.go`), `utf8` decoding (`src/unicode/utf8/utf8.go`), `strings.Map`, `bytes.TrimSpace` (`src/bytes/bytes.go:1104-1133`) and `bufio.Scanner` (`src/bufio/scan.go:82`, the 64 KiB line limit) as `apps/spoa/src/headers.rs` meets them (D99); `encoding/xml` (`src/encoding/xml/xml.go`: the `Decoder`'s `rawToken`, `Token`, `text`, `nsname`, `HTMLEntity` `:1607-1868`, `HTMLAutoClose` `:1876-1894`) ported in `crates/engine/src/state/xml.rs` (D65); the reader of `mime/multipart` (`src/mime/multipart/multipart.go`, `:74-86`, `:119-128`, `:194-477`), with `net/textproto` (`src/net/textproto/reader.go`: `readMIMEHeader` `:516-603`, `canonicalMIMEHeaderKey` `:748-795`), `bufio` (`src/bufio/bufio.go`), `mime.ParseMediaType` (`src/mime/mediatype.go:98-378`, `grammar.go`) and `mime/quotedprintable` (`src/mime/quotedprintable/reader.go`) ported in `crates/engine/src/state/multipart/` (D68); `regexp/syntax/perl_groups.go:13-17` (`\s` is `[\t\n\f\r ]`, no vertical tab, D67); the oracle is built with it (D22). Its Unicode version is `unicode.Version`, 15.0.0 (`src/unicode/tables.go:6`) |
| `golang.org/x/net` | v0.64.0 | the HTML entity tables and `html.UnescapeString` that `htmlEntityDecode` ports (D55): `html/entity.go`, `html/escape.go` |
| `spnngl/agent-skills` | `1aeb53a` | the rs-coding skill (D39) |
| `spnngl/.github` | `b0925da` | the shared workflows until D94 (D27) |
| `foulsystem/.github` | `9f0d0b0` | the shared workflows (`rust-ci.yml`, the scans) and the Renovate preset called at `@main` (D94) |
| `zentinelproxy/zentinel-modsec` | v0.19.0 | prior art: in-process FTW runner, regex requirements, TX snapshot |
| `barbacane-dev/parapet` | v0.1.2 | prior art: Coraza differential test, `barbacane-libinjection` |
| `libinjection/libinjection` | v4.0.3 (`40946c5`) | the C reference for the libinjection differential, vendored unchanged in `third_party/libinjection/` with its `tests/` and built by the oracle with cgo (D62); `data/` (not vendored) for the full run; `libinjection_xss.c:1028-1054` (attribute names) |
| `corazawaf/coraza` `internal/bodyprocessors/xml.go` | `4e7f9751` | the XML processor: `readXML` `:33-65` (`Strict = false`, `AutoClose = HTMLAutoClose`, `Entity = HTMLEntity`), `ProcessRequest` `:18-27` (D65); rule 200000 of `coraza.conf-recommended` picks it |
| `corazawaf/coraza` `internal/bodyprocessors/multipart.go` | `4e7f9751` | the multipart processor: `ProcessRequest` `:22-203` (the flags, `FILES*`, `ARGS_POST`, the end of a cut body `:50-55`, `:204-211`), `originFileName` and its helpers `:285-554` (D68); the reader it calls is Go's `mime/multipart` (the Go row) |
| `tidwall/gjson` | v1.18.0 | what Coraza's JSON processor reads through (D63): `gjson.go` `Parse`, `ForEach`, `squash`, `Valid` and the string and number scanners, ported with their quirks in `crates/engine/src/state/json/lexer.rs` |
| `corazawaf/libinjection-go` | v0.3.7 | the Go port Coraza calls for `@detectSQLi` and `@detectXSS`, which the oracle runs beside C (D62): `xss_helpers.go:95-127` (`isBlackAttr`, differs from C), `sqli.go:913-927`, `xss.go:128-139`; Coraza's own operators are `internal/operators/detect_sqli.go` and `detect_xss.go` |
| crate `barbacane-libinjection` | 0.1.4 | the libinjection port we use (D11) |
| crate `spop` | 0.14.0 | SPOP framing for the agent (D17, D98); `src/parser.rs:66-93`, `:135-136`, `src/frame.rs:206-214` and nbari/spop#18 (`DecodeError::status`) for the statuses of `apps/spoa/src/codec.rs` |
| crate `tokio-util` | 0.7.20 | the codec traits `apps/spoa` implements; `src/codec/decoder.rs:144-151`, the default `decode_eof` that `apps/spoa/src/codec.rs` replaces (D98) |
| crate `regex` / `regex-syntax` | 1.13.2 / 0.8.12 | byte-mode matching and the prefilter's literal extraction (D8, D10) |
| crate `aho-corasick` | 1.1.5 | `@pm` / `@pmFromFile`: ASCII-case-insensitive leftmost-longest search (D12, D61); Coraza's twin is `petar-dambovaliev/aho-corasick` |
| crate `regex-automata` | 0.4.19 | the lazy-DFA cache limit (D45) |
| crate `serde-saphyr` | 3.1.0 | the YAML config (D44) and the conformance runner's test files, skip list and Coraza overrides (D21, D52) |
| crate `anyhow` | 1.0.105 | error reporting of binaries, here the conformance runner's `main` (D39) |
| crate `arc-swap` | 1.9.5 | the reload swap (D31) |
| crate `sha2` | 0.11 | the config hash (D31, D39) |
| crate `metrics` / `tracing` / `oneshot` | 0.25.1 / 0.1.45 / 0.2.1 | the runtime's metrics and log facades (D32) and the one-shot reply of a pooled evaluation (D40, D69); the exporter and the subscriber live in the apps |
| crate `hyper` / `hyper-util` / `http-body-util` | 1.13.1 / 0.1.22 / 0.1.5 | the ops endpoint (D84, D106): `hyper` `src/server/conn/http1.rs:139` and `:370` (`graceful_shutdown`, `header_read_timeout`, default 30 s); `hyper-util` `src/server/conn/auto/mod.rs:222`, `:420` and `:784` (the auto connection, its graceful shutdown, the header timeout) |
| crate `metrics-exporter-prometheus` | 0.19.0 | the recorder and its text rendering behind `/metrics` (D32, D106): `src/exporter/builder.rs:515` (`install_recorder`), `src/recorder.rs:439` (`render`), `:491` (`run_upkeep`); its listener is the `http-listener` feature (`Cargo.toml:72`), which this build leaves off |
| crate `tracing-subscriber` | 0.3.24 | the apps' log subscriber (D32, D106): `src/fmt/format/json.rs:100-102` (`Json::flatten_event`) |
| crate `tokio` | 1.54.2 | the agent's runtime (D17, D103, D106): `src/signal/unix.rs:398` (`signal`); features `io-util`, `macros`, `net`, `rt`, `rt-multi-thread`, `signal`, `sync`, `time`, and `test-util` in the tests |
| crate `serde_json` | 1.0.157 | the audit line's escaping of untrusted bytes (D71) |
| crate `sha1` | 0.11.0 | `t:sha1` (D12, D55): the digest Coraza takes from Go's `crypto/sha1` |
| crate `ureq` / `prefix-trie` / `ipnet` | 3.6.0 / 0.10.2 / 2.12.3 | the LAPI client and the ban-list ranges (D41) |
| crate `mimalloc` / `nix` | 0.1.52 / 0.32.0 (speculaire's pins at `397c06bd`) | the musl allocator and the `prctl` call (D47) |
