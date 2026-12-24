# Decisions: operations

How an integration binary is configured, reloaded, observed and audited. All of it lives in `foulwaf-runtime` (D29), so every integration behaves the same; the engine stays free of it (D10). Evidence: coraza-spoa at v0.9.1+15 (`config.go`, `main.go`, `internal/metrics.go`, `example/coraza-spoa.yaml`).

## D13: The audit log is JSON lines (amended by D31, D71)

- **Decision:** the runtime's audit writer (D29) writes one JSON line per logged transaction: the integration's request id (HAProxy `unique-id` over SPOE), client, request line, matched rules (id, msg, data, tags, severity), anomaly scores and the verdict. The engine supplies the matched rules and scores in its verdict. `SecAuditEngine`, `SecAuditLogRelevantStatus` and `SecAuditLogParts` are honoured; the other `SecAuditLog*` directives are parsed and ignored with a warning. No ModSecurity native format.
- **Because:** the user asked for JSON; the native format is a subsystem of its own. Writing a file is I/O, which the engine never does (D10).
- **Revisit when:** a consumer needs another format.

## D30: One YAML file, a superset of coraza-spoa's (amended by D40, D41, D77, D85, D87, D103, D107, D170, D171, D190)

- **Decision:** the agent reads one YAML file, given by `--config`, and the application files it names (D107). It accepts coraza-spoa's keys with the same meaning:
  - `bind`, `log_level`, `log_format`;
  - `default_application`, and `applications[]` with `name` and `directives` (inline SecLang).

  The integration supplies the application name with each request (over SPOE, the `app` argument, D15). A request naming an unknown application uses `default_application`; without one, the request fails with `error` set. coraza-spoa keys that mean nothing here (`response_check`, `transaction_ttl_ms`, `log_file`, per-application `log_*`) are accepted with a warning. foulwaf's own keys sit at the top level: `workers`, `queue_size`, `max_in_flight` (D103), `queue_timeout` (D40), `evaluation_timeout` and `on_timeout` (D85, also per application), `audit_log`, `metrics.bind`, `reload.check_interval` (D31), `crowdsec` (D41, only with the `crowdsec` feature). Any other key is an error, and so is a value of the wrong type.

  The file is parsed into typed values at the boundary: `RawConfig` is `#[serde(deny_unknown_fields)]`, with each ignored coraza-spoa key declared as `Option<serde::de::IgnoredAny>` (present means warn), and `Config` is built from it, after the files of D107 are read. Fields are typed: `bind` as `Bind::{Unix(PathBuf), Tcp(SocketAddr)}`, `workers` and `queue_size` as `NonZeroUsize`, durations as `Duration`.

  `Include @coraza.conf-recommended`, `@crs-setup.conf.example` and `@owasp_crs/<file or glob>` resolve to copies of those files, at the CRS tag the conformance suite runs (D21), compiled into the binary. Any other `Include` path is read from disk, relative to the file that holds the directives: the config file, or an application file (D107).
- **Because:** an existing coraza-spoa config then runs unchanged, which completes D15's drop-in story for the A/B test (D19). Rejecting unknown keys follows D2: a typo must fail at load, not silently disable something. The embedded CRS is exactly the one the conformance suite runs.
- **Cost:** about 1 MB of embedded rules and data files in the binary. A serde YAML dependency in the runtime (D44).
- **Revisit when:** a second integration needs settings of its own: they go under a key named after it, not at the top level.

## D31: Reload on SIGHUP, or when the content hash changes (amends D13; amended by D69, D103, D111, D170)

- **Decision:** the runtime reloads when it receives SIGHUP. It can also poll: with `reload.check_interval` set (off by default), it recomputes the hash on that schedule and reloads when the hash changed.
  - **Hash:** SHA-256 (`sha2`, D39) over the config file and every input of the load, in load order, each as its length-prefixed name and length-prefixed contents. An embedded file enters as its path and the SHA-256 of its bytes, computed once at load (D70), so a poll never re-hashes it. A glob the load expanded enters as `glob:<dir>/<pattern>` and the SHA-256 of the names it matched, so a file appearing under an `Include *` moves the poll hash too; without it, only a SIGHUP reload would see the new file.
  - **Unchanged hash:** the reload is a no-op, logged.
  - **Changed hash:** a dedicated thread builds every application's program off the request path. If anything fails, the old programs stay and the error is logged and counted. On success they replace the old ones in one atomic swap, an `arc_swap::ArcSwap` (crate `arc-swap` 1.9.5). Transactions already running finish on the program they started with: each holds its own `Arc<Program>`.
  - **Settings that cannot change live** (`bind`, `workers`, `queue_size`, `max_in_flight`, `metrics.bind`): a change is logged as needing a restart and ignored.
  - **Where the hash shows up:** startup and reload logs, the `foulwaf_ruleset_info` metric (D32) and every audit line (D13), so a verdict can be traced to the exact rules that produced it.
- **Because:** the user asked for a signal and a config SHA-256. SIGHUP rather than SIGUSR1, the user's suggestion:
  - coraza-spoa reloads on SIGHUP, so the operations tooling carries over (D15);
  - SIGUSR1 means "graceful stop" to HAProxy and "reopen logs" to nginx.

  Polling the hash covers Kubernetes ConfigMap updates without a file-watching dependency (D12's spirit; coraza-spoa needs fsnotify for this) and without a container that can send signals. Hashing the content rather than file timestamps survives ConfigMap symlink swaps, and makes an unchanged reload free.
- **Cost:** while a reload runs, memory briefly holds two sets of programs. A poll re-reads and hashes every file read from disk.
- **Revisit when:** reloads must be faster than a full recompile, or memory headroom cannot fit two sets of programs.

## D32: Metrics through `metrics`, logs through `tracing` (amended by D40, D41, D85, D152, D160, D161, D162, D163, D170, D171, D190)

- **Decision:**
  - **Metrics:** `foulwaf-runtime` records through the `metrics` facade. Only the apps depend on an exporter, `metrics-exporter-prometheus`, served on `metrics.bind` (off when unset).
  - **Metric names:** coraza-spoa's names and labels, prefixed `foulwaf_` instead of `coraza_` (`requests_total`, `transactions_total{application,mode,outcome,suspicious}`, `rule_matches_total{application,rule_id,severity}`, `inbound_anomaly_score` with the same buckets, `handle_spoe_duration_seconds`, `ruleset_info`).
  - **Our own metrics:** `ruleset_info` gains a `sha256` label (D31). Added: `queue_depth`, `queue_rejected_total`, `evaluation_duration_seconds{application,phase}` (engine time only), `reload_total{result}`, `audit_dropped_total` (D40) and `errors_total{kind}` (`kind="panic"` and `kind="expired"` from D40). The CrowdSec metrics are D41's.
  - **Logs:** the runtime and the apps log through `tracing`; only the apps depend on `tracing-subscriber`, with text or JSON output (`log_format`). Nothing is logged per request at info level or above; per-request spans exist at debug and trace.
  - **Audit log:** it stays its own JSON-lines writer (D13), not a `tracing` layer.
  - **Engine:** it depends on neither crate. The runtime measures time around it and reads the matched rules and scores from its verdict.
- **Because:**
  - The user chose `metrics` and `tracing`. Each is a facade: the exporter and the subscriber stay in the binaries, and the runtime remains usable in-process.
  - Matching coraza-spoa's names and labels makes the D19 A/B a single query (`{__name__=~"(coraza|foulwaf)_requests_total"}`). Our own prefix avoids a misleading `coraza_` in a product that is not Coraza.
  - The audit log is a data contract with a schema; a log-level filter must never drop it.
  - Keeping both crates out of the engine respects D12's dependency budget and keeps instrumentation off the per-rule hot path.
- **Revisit when:** tuning false positives needs per-rule evaluation traces like Coraza's debug log: add them to the engine behind a cargo feature, off by default.


## D44: `serde-saphyr` reads the YAML config

- **Decision:** the runtime parses the config (D30) with `serde-saphyr` 3.1.0.
- **Because:** `serde_yaml` is archived. `serde-saphyr` is maintained, pure Rust, and deserialises straight into serde types, which D30's typed parse needs.
- **Cost:** MSRV 1.89, the highest of our dependencies (D39).
- **Revisit when:** it goes unmaintained.

## D69: The runtime's pool, reload and reply (amends D29, D31, D40; amended by D77, D78, D85, D161, D170, D190)

- **Decision:** `foulwaf-runtime` is a library with one handle, `Runtime`; the apps own the process, the signals and the sockets.
  - **API:** `Runtime::start(ConfigFile)`, `submit(Request) -> oneshot::Receiver<Result<Summary, Failure>>`, `reload()`, `poll()`, `sha256()`, `stats()`. A `Request` is the engine's terms (method, target, headers, body, connection) plus the application name and the integration's id. A `Summary` is the denial (status, rule id), the attack-rule ids coraza-spoa exports (`internal/application.go:672-726`) and the blocking score. A `Failure` is what the integration answers with `error` set (D37): `QueueFull`, `Expired`, `Panicked`, `UnknownApplication`, `Engine`, `Stopped`.
  - **Pool:** `workers` `std::thread`s (default: the available parallelism) behind one `std::sync::mpsc::sync_channel` of `queue_size` slots. `submit` uses `try_send`: a full queue answers `QueueFull` at once, without blocking the integration's task. The workers share the receiver behind a `Mutex` held only while a worker waits for a job, never while it evaluates. No `crossbeam-channel`: one consumer lock costs nothing at the rates one agent sees, and it is one dependency fewer.
  - **Program choice:** at `submit`, the request is bound to the application's current `Arc<Program>` and its hash, so a reload never moves a queued job to other rules. An unknown application takes `default_application` (D30), else fails `UnknownApplication`.
  - **Evaluation:** request headers, then the body unless the headers interrupted, then logging; each phase is timed around the call. Each job, the metrics, the audit line and the summary included, runs inside `catch_unwind`, so a panic anywhere in it answers that one request with `Panicked` and the thread keeps serving (D40). Only tests replace the evaluator, to hold a thread or make it panic.
  - **Reload:** `reload()` re-reads the config file and every file it includes, compiles every application, and swaps config and programs together in one `ArcSwap` (D31). It runs on the caller's thread (the app's SIGHUP task, or the poller thread the runtime starts when `reload.check_interval` is set), serialised by a mutex, and not on a thread of its own: both callers are already off the request path. A failure to read, parse or compile keeps the old state, is returned for the caller to log, and is counted (`reload_total{result="error"}`). An unchanged hash is `result="unchanged"`. The outcome's `restart_required` names the settings of D31 that differ and were ignored.
  - **Shutdown:** dropping `Runtime` stops the poller, closes the queue, lets the workers finish what is queued, then lets the audit writer drain and flush.
- **Because:** one handle with three verbs keeps every integration identical (D29). Rejecting in `submit`, not in the worker, is what makes `QueueFull` immediate, which HAProxy's `timeout processing` needs (D37). Binding the program at submission makes a reload invisible to a queued job and removes a race.
- **Cost:** the receiver mutex serialises the wake-up of idle workers. `poll()` re-reads and hashes every file read from disk.
- **Revisit when:** a profile shows the receiver lock, or the queue needs a second consumer: move to `crossbeam-channel` then, through D12's process.

## D70: The CRS is embedded by a build script

- **Decision:** `crates/runtime/build.rs` lists `third_party/coraza.conf-recommended`, `third_party/coreruleset/crs-setup.conf.example` and every regular file of `third_party/coreruleset/rules/`, and generates `$OUT_DIR/embedded.rs`: a sorted table of names and `include_bytes!`. The names are `@coraza.conf-recommended`, `@crs-setup.conf.example` and `@owasp_crs/<file>` (D30). The runtime's `Resolver` answers an `Include` starting with `@` from the table and any other path from disk, relative to the config file (D30). A glob is a `*` in the last component only, expanded in lexical order; one that matches nothing loads nothing and logs a warning (D66). An embedded file enters the content hash (D31) as its name and the SHA-256 of its bytes.
- **Because:** the table is generated, so a CRS bump (D21) needs no edit. `include_bytes!` puts the files in `.rodata` with no run-time I/O and no new dependency (`include_dir` would add one for what a 40-line script does). The files are the ones the conformance suite runs.
- **Cost:** a build script, and the CRS checkout must exist at build time (the build fails naming the directory when it does not).
- **Revisit when:** the runtime is published as a crates.io package: `third_party/` is outside the package, and the files must be vendored into the crate.

## D71: The audit line (amends D13; amended by D79, D85, D89, D109, D151)

- **Decision:** the audit writer (D13) logs a transaction when it matched a rule, was interrupted or would have been (DetectionOnly); a clean request leaves no line. A line is one JSON object, built by the evaluation thread so that the writer only does I/O:
  - `ts` (UTC, RFC 3339, milliseconds), `sha256` (the active content hash, D31), `application`, `id`, `client`, `client_port`, `method`, `uri`, `proto` (lossy UTF-8);
  - `action` (`deny` or `pass`, or `error` when a timeout is answered with an error, D85), with `status` when denied and `interrupted_by` when a rule denied, and `would_deny` (`rule_id`, `status`) when DetectionOnly recorded an interruption;
  - `blocking_score`, `detection_score`;
  - `rules`: for each matched rule `id`, `severity` (when set), `msg`, `data`, `tags`;
  - `queue_us`, `eval_us`: the wait in the queue and the engine time, in microseconds.

  The sink is `audit_log`: `/dev/stdout`, `/dev/stderr` or a file path, opened for append at start (rotation is the operator's, by restart). `Runtime::start_with_audit_sink` takes any `Write + Send`. One writer thread reads a channel of `queue_size` lines (D40) and flushes when the channel runs empty. A full channel, or a failed write, drops that line and counts `audit_dropped_total`; the first failure and the recovery are logged once each, and the first write after a failure starts with a newline, so a line the failure cut stays alone on its line and every whole line stays parseable. Headers and bodies are not logged. `SecAuditEngine`, `SecAuditLogRelevantStatus` and `SecAuditLogParts` (D13) do not steer the runtime yet (TODECIDE).
- **Because:** a line per attack and none per clean request keeps the volume proportional to what an operator reads. The hash and the id tie a verdict to its rules and to its HAProxy request (D31). `serde_json` (in the lock already through D11's build script) does the escaping of untrusted bytes that we would otherwise hand-roll.
- **Cost:** `serde_json` joins the runtime's dependencies. A false positive on a body cannot be reproduced from the log alone.
- **Revisit when:** an operator needs the matched value or the headers in the line, or the log must be lossless (D40).


## D77: Routes choose the application (amends D30, D69)

- **Decision:** a top-level `routes:` list in the config (D30) chooses the application of each request inside the runtime.
  - **A route:** `name` (unique; it labels the audit line and the metrics), a `match` of conditions, and either an `application` (with the optional `shadow` and `shadow_sample` of D78) or an `action`. A route matches when every condition in its `match` holds; a condition given a list holds when one item does. An empty `match` matches every request, and is a load error unless the route is the last one.
  - **Conditions,** on what every integration decodes before the body (D15):
    - `host`: the `Host` header, lowercased, without its port or a trailing dot; `exact`, `suffix` (on a label boundary: `example.com` matches `a.example.com` and `example.com`, not `badexample.com`) or `regex`;
    - `path`: the target before `?`, as sent; `exact`, `prefix` or `regex`;
    - `query`: the target after `?`, as sent; `regex`;
    - `method` and `proto`: exact values;
    - `header`: `name` (case-insensitive) with `present`, `exact` or `regex`, holding when one of that header's values does;
    - `client` and `server`: addresses or CIDR ranges of the connection; `server_port`: ports;
    - `client_list`: names of lists (D81) holding the client address.

    Regexes are `regex::bytes`, compiled at load with the crate's default size limit; they run in linear time. The body, cookies and arguments are not conditions: routing runs before evaluation, and reading them is the program's job.
  - **Actions:** `deny` answers with the integration's normal deny (403, D38) and `allow` answers pass; neither evaluates the request. The summary names the route. A `deny` is logged at every audit level, an `allow` under `all` and `verbose` (D79, the top-level level).
  - **Order:** the first route that matches wins, so an allow route placed before a deny route exempts its clients from it. With none, the integration's application name (over SPOE, the `app` argument) applies as before, then `default_application`, then `UnknownApplication` (D30, D69).
  - **Where:** in `Runtime::submit`, on the caller's thread, before the request is queued, so the program is still bound at submission (D69).
  - **Load:** routes are parsed into typed matchers. An unknown application or list, a duplicate name, a bad regex, address or port, a route with both or neither of `application` and `action`, `shadow` on an action route, or an empty route not in last place fails the load, and a reload keeps the old state (D31).
  - **Where it shows:** the audit line gains `route` when a route chose (D71); `transactions_total` gains a `route` label, empty when none did (D32).
- **Because:** the user wants several pipelines in one agent, chosen by request, for integrations that cannot choose and so that every integration chooses the same way. HAProxy's ACLs stay usable through `app`. A typed list fails at load where VRL (`vectordotdev/vrl`) would fail at run time, and VRL is a language runtime evaluated on every request. CIDR parsing is hand-written (about 40 lines); `regex` is in the lock through the engine already (D8).
- **Cost:** a route that loosens the rules by `path` can be evaded by a path the backend normalises differently (`/static/../admin`); the path is compared as sent, as the engine's `REQUEST_FILENAME` is. An `allow` route skips CRS for its traffic. The client address is the connection's: behind a CDN or another proxy, HAProxy must restore the real one first (`http-request set-src` from trusted networks, in the reference config), or `client` and `client_list` see the proxy. Every request pays one pass over the routes, on the integration's thread.
- **Out of scope:** GeoIP conditions (TODECIDE), body conditions, computed routing.
- **Revisit when:** a condition needs data the request does not carry, or the route list grows past what a linear pass costs.

## D78: Shadow evaluation (amends D69)

- **Decision:** a route may name `shadow` applications. A request that route chose is also evaluated by each of them, and their verdicts never reach the reply.
  - **Sampling:** `shadow_sample` on the route, a percentage from 0 to 100, default 100. One counter per route picks evenly spaced requests (request n is mirrored when `⌊n·rate⌋` moves), with no randomness.
  - **Threads:** shadow jobs go to their own `sync_channel` of `shadow_queue_size` slots (default `queue_size`), served by `shadow_workers` threads (default `workers`). The reply is sent when the routed application's job finishes, and never waits for a shadow job. A full shadow queue, or a shadow job older than `queue_timeout`, drops that job and counts `shadow_dropped_total{application,reason}`; nothing is answered with `error` for it.
  - **Rules and request:** every evaluation of one request is bound to the same snapshot at submission (D69), so a reload cannot split them across versions. The request, owned by the runtime already, is shared as one `Arc<Request>`.
  - **Output:** each shadow evaluation writes its own audit line, marked `shadow: true` with the routed application in `shadow_of`, and logs every request (D79). Metrics carry a `shadow` label. Lines of one request share its `id`, which is how a shadow verdict is compared with the enforced one.
  - Panic isolation and catch-unwind apply as for any job (D40).
- **Because:** the user wants to test a pipeline on live traffic without enforcing it, at 100 % by default, with the reply waiting only on the enforcing application. The runtime has no async executor (D29), so a separate bounded queue and threads keep shadow work from queueing ahead of enforcing work.
- **Cost:** each shadow application adds one evaluation per mirrored request. Shadow threads share the CPU with the enforcing ones: without priorities, a saturated host slows enforcing evaluations, which `shadow_sample` and `shadow_workers` bound. Twice the threads by default. The `Arc` holds each mirrored request until its last evaluation ends.
- **Revisit when:** a profile shows shadow threads delaying enforcing ones (give them `SCHED_IDLE`, through a decision on the syscall, since `unsafe` is denied), or an operator needs an online disagreement count rather than joining audit lines.

## D79: Audit levels (amends D71; amended by D89, D151, D152)

- **Decision:** what the audit writer (D71) logs is an `audit` level, set at the top level of the config and overridden per application:
  - `relevant`: D71's rule, a line when a rule matched or the transaction was or would have been interrupted;
  - `all`: a line for every transaction, clean ones included;
  - `verbose`: `all`, plus the request headers in order and, in each rule of `rules`, its `matches` (`variable` with its key, as `ARGS:foo`, and the matched `value`). The body is never logged.

  The default is `relevant` for an application whose program runs `SecRuleEngine On` and `all` for one running `DetectionOnly`; a shadow evaluation (D78) logs at its application's level, and at least `all`.
  - **Redaction:** `audit_redact`, a list of header names (default `authorization`, `proxy-authorization`, `cookie`), replaces those headers' values with `[redacted]` in `headers`, and the matched value of a `REQUEST_HEADERS` key in the list, or of `REQUEST_COOKIES`, in `matches`. A matched argument value is logged as it is, as CRS's `logdata` already does in `data` (D71).
  - **Engine:** a `MatchedRule` gains the variable, key and value of each match, copied when the rule matches (D57's snapshot-on-match), so no copy is made for a value that does not match.
- **Because:** the user wants every request logged by an application that only audits, and a verbose level for everything. Matched values and headers make a false positive explainable from the log, which D71 named as its cost. Redaction keeps credentials out by default (`SECURITY.md`).
- **Cost:** `all` and `verbose` write one line per request: the writer drops and counts lines when it cannot keep up (D71), so the log is not lossless. `verbose` writes request data on purpose: an operator turning it on accepts that the audit log holds what the redaction list does not cover. A `MatchedRule` grows by one allocation per match.
- **Revisit when:** a deployment needs a lossless log (D40), or the body itself in the line.

## D80: Capture and replay (amends D25; amended by D88, D89, D90)

Since D88–D90, captures are records in daily JSON-lines files (D89), not go-ftw YAML, and the replay is `foulwaf replay` (D90), not `foulwaf-replay`.

- **Decision:**
  - **Capture:** a writer, separate from the audit log, that records whole requests into `capture.dir` as test files.
    - **Triggers:** per application, `capture: matched` records a transaction that matched a rule, at most `capture.limit` per application and minute (default 60). On demand, `capture.requests`: entries with a `name`, a `match` in the grammar of D77, an optional `application` and a `count`, each recording the next `count` requests it matches; a reload (D31) adds, removes or restarts entries.
    - **Content:** one file per request, `<dir>/<application>/<UTC timestamp>-<id>.yaml`, in go-ftw's test format, which the conformance runner reads (D21): one stage whose input is the request as received (`encoded_request`, base64 of the request line, headers and the body as far as it was sent), and whose output is the recorded verdict (`expect_ids`: every matched rule; `status` when denied). The file also records the content hash, the route, the application, the connection and whether the body was truncated.
    - **Redaction:** the headers of `audit_redact` (D79) and every cookie lose their value, except a value a rule matched: an attack payload stays replayable and a session token does not.
    - **Writer:** its own thread and bounded channel; a full channel or a failed write drops the capture and counts `capture_dropped_total{reason}`.
  - **Replay:** a binary `foulwaf-replay` in `apps/replay`, the one app that is not an integration. It loads a config through the runtime and evaluates each capture file in process:
    - against its recorded verdict: the matched rule ids must be the same set, and the status the same; it prints each difference and exits non-zero on any;
    - with `--against <config>`: through both configs, printing each request whose application, matched ids or status differ;
    - with `--update`: rewriting each file's recorded verdict to the one the config gives.

    Captures are routed by the config's routes (D77), so a routing change shows too. A deployment keeps its captures in its own repository and runs the replay in its CI.
- **Because:** the user wants requests from real traffic to become regression tests for rule and pipeline changes. The audit line has no headers or body (D71) and cannot be replayed; a separate writer keeps the audit log's content rules intact (`SECURITY.md`). go-ftw's format is what CRS's own regression tests use, so a capture also runs under go-ftw against a live stack.
- **Cost:** request data lands on disk, redacted as above; arguments are not redacted. A replay judges a set of ids, which a rule set's normal evolution changes: a CRS bump (D21) needs recorded verdicts reviewed and rewritten (`--update`). A request whose body HAProxy cut replays as cut.
- **Revisit when:** captures need sampling beyond these triggers, or replay needs the HAProxy side (then run the files with go-ftw against D23's stack).


## D81: Lists of addresses, from several sources (amends D41)

- **Decision:** a top-level `lists:` key names sets of IPv4 and IPv6 addresses and CIDR ranges. Routes read them through `client_list` (D77), which is how a list allows, denies or picks an application.
  - **Sources:** a list is the union of its sources:
    - `file`: a path, read at load; it enters the content hash (D31), so a changed file reloads like any include;
    - `http`: an `https` URL, fetched every `interval` (default 1 h) with `If-None-Match` and `If-Modified-Since`, at most `max_bytes` (default 32 MiB);
    - `crowdsec`: D41's puller (LAPI stream, deltas, expiry), its settings moved under the source; its `ban` decisions on the `Ip` and `Range` scopes fill the list.
  - **Formats** of `file` and `http`: `text`, one address or range per line, the first whitespace-separated token, `#` and `;` starting a comment; `jsonl`, one JSON object per line, the address read from the key `field` names.
  - **Checks:** a line that does not parse, and an entry broader than `/8` for IPv4 or `/32` for IPv6 (a list's `min_prefix` overrides), are skipped and counted, not the whole source. IPv4-mapped IPv6 addresses are stored and looked up as IPv4.
  - **Lookup:** per family, the ranges merged into sorted, disjoint `(start, end)` pairs (`u32`, `u128`), searched by binary search. A changed source rebuilds its list off the request path and swaps it in whole (`arc-swap`, D31), so a lookup takes no lock.
  - **Fetching:** one thread for every `http` source, blocking `ureq` (D41); the CrowdSec puller keeps its own thread. Startup does not wait for a fetch: an `http` list starts empty, and a failed fetch keeps the last good copy, logged and counted. A reload that changes a list's sources restarts that list's fetchers; one that leaves them unchanged keeps them and their data (D41's rule).
  - **Features:** the `http` source is behind the runtime's `lists-http` feature (`ureq`, rustls), `crowdsec` behind `crowdsec` (D41). A config naming a source whose feature is not built fails at load.
  - **Metrics:** `list_entries{list,source}`, `list_fetch_total{list,source,result}`, `list_rejected_total{list,source,reason}`; D41's CrowdSec metrics stay.
- **Because:** the user wants allow and block lists, downloaded from several sources. Making them route conditions gives one mechanism for applications, lists and CrowdSec, instead of a module with its own place in the request path, and lets a list pick a stricter application rather than block. Merged ranges and binary search need no dependency, which replaces D41's `HashMap` and `prefix-trie`. The prefix cap keeps a broken or hostile list from covering the internet.
- **Cost:**
  - whoever serves a deny list can block your clients, and whoever serves an allow list can exempt any address from the WAF: `https` only, and the prefix cap;
  - after a restart, an `http` list is empty until its first fetch succeeds, since nothing is cached on disk; a deny list fails open, an allow list fails closed;
  - fetched contents are not in the content hash (D31): their state shows in the metrics only.
- **Revisit when:** lists of AS numbers or countries are wanted (GeoIP, TODECIDE), a restart must not lose the lists (a disk cache), or a source format is missing.

## D82: An application without request rules fails to load (amended by D91)

- **Decision:** an application whose program has no operation in phases 1 and 2 (`Program::request_ops`) fails the load (`LoadError::NoRequestRules`), and a reload keeps the old state (D31). This covers an empty `directives`, an `Include` glob that matched nothing (D66, D70) and a file holding only setup.
- **Because:** such a program passes every request: a typo (`Include rules/*.cof`) turned the WAF off without an error. A deliberate pass-through is a route with `action: allow` (D77), which says so.
- **Cost:** a config holding an application kept empty on purpose must drop it or give it a rule.
- **Revisit when:** an application needs to run phase 5 rules only.

## D83: `--check` validates a config without starting (amended by D90, D106)

- **Decision:** every binary takes `--check --config <file>`. It loads the config as a start would (parse, compile every application, routes, the `file` sources of lists), without binding, fetching an `http` or `crowdsec` source, or starting a thread. It prints the warnings (D4) and the errors, and exits 0 when the load succeeds, 1 when it fails. The runtime exposes it as `Runtime::check(ConfigFile) -> Result<Vec<Warning>, LoadError>`.
- **Because:** the user wants a config checked in CI and before a deploy, with the same code that loads it at start.
- **Revisit when:** a check needs the remote lists.

## D85: Evaluation timeout (amends D10, D30, D32, D40, D69, D71; amended by D108, D143, D190)

- **Decision:** an evaluation stops at a deadline.
  - **Settings:** `evaluation_timeout` (default 50 ms) and `on_timeout` (`error`, the default, `pass` or `deny`), at the top level of the config and overridden per application. `queue_timeout` keeps its meaning, the wait before evaluation (D40); the two are separate budgets, and their defaults, 50 ms each, sum to 100 ms, within the 200 ms of D37's `timeout processing`.
  - **Deadline:** set when a worker takes the job, `evaluation_timeout` later. A shadow job (D78) has its own application's deadline once D78 is implemented; no code or test covers it before.
  - **Engine:** `Program::transaction(connection, deadline)` takes an optional deadline (an `Instant`), fixed for the transaction. The engine reads the monotonic clock before each operation, before the body processor, and every `STEPS` (1024) steps. A step is a selected value (twice: transformed, then matched), a hit (counted after it is replayed), or a token of an XML walk or an item of a JSON walk (a JSON container weighs the bytes its skip scanned, so the quadratic nesting of D63 reads the clock once per level). The other body processors are single linear passes and are not checked.
  - **What a stop keeps:** an operation that matched before the deadline ends as matched: each hit is replayed, then counted, and a deadline found after a hit or in the next target's values ends the operation there instead of failing it, so a deny rule that matched still interrupts. An operation that had not matched stops with the deadline. A JSON or XML walk that passes the deadline ends, and the collections take nothing of it: no rule reads half a body. The phases return `Outcome::{Continue, Interrupted(Interruption), DeadlineExceeded}`; `Err` stays for the failures of `Error`. The rules that already ran keep their effects, `process_logging` runs no rule once the deadline passed and still yields the verdict so far, and `Verdict::deadline_exceeded` holds the first phase the deadline stopped. `Verdict::rule_engine` holds `SecRuleEngine` at the end, after any `ctl:ruleEngine`. An interruption reached before the deadline is answered as usual.
  - **Answer:** `on_timeout` applies only when phase 1 or 2 was stopped and no interruption came before: a deadline that passes only in phase 5 leaves the answer as the verdict gives it, the request having been inspected. `error` answers with `error` set, whatever `SecRuleEngine` is, so HAProxy denies it with 504, for every application (D37, D108); `pass` answers pass; `deny` answers the normal deny (D38) while `SecRuleEngine` is `On`, and passes under `DetectionOnly` and `Off`, which enforce nothing. A shadow job answers nothing.
  - **Output:** the audit line is written at every audit level, with `timeout: true`, a deadline that passed in any phase included, and the rules matched so far (D79), and its `action` is the answer: `error`, `pass` or `deny` (D71). `evaluation_timeout_total{application}` counts every evaluation that passed its deadline, whatever the phase and the answer; `errors_total{kind="timeout"}` counts it too when `on_timeout: error` answers it, and `transactions_total` takes `outcome="error"`.
- **Because:** nothing bounded an evaluation once it started: a large or deeply nested body holds a worker for seconds (TODECIDE, D63), long after HAProxy stopped waiting, and a few such requests starve the pool. The user wants the budget and the answer per application. Reading the monotonic clock is not I/O, so the engine stays within D10.
- **Cost:** one clock read per operation and per `STEPS` values, hits or walk steps, about 20 ns each through the vDSO. The answer after a timeout depends on where the deadline fell, so a timed-out request is not reproducible. `on_timeout: pass` lets an attacker skip the remaining rules with an expensive request; `deny` blocks a legitimate large request. `queue_timeout` plus `evaluation_timeout` must stay within HAProxy's `timeout processing` for the answer to matter; the defaults do, and a config that raises either must raise that timeout too. A loop that never reaches a check, an engine bug, is not stopped.
- **Revisit when:** a profile shows the clock reads, or a stuck worker is seen: then a watchdog metric of workers busy past their deadline.


## D89: One record for the audit log and captures (amends D71, D79, D80; amended by D92, D151)

- **Decision:** an audit line (D71) and a capture (D80) are the same JSON object, a record, which D88 reads as a test case.
  - **Shape:** `v` (1), `ts`, `sha256`, `id`, `route`, `application`, `shadow_of` (D78), then:
    - `request`: `client` and `server` (address and port), `method`, `uri`, `proto`, `headers`, `body`, `body_len`, `body_truncated` (the size the client sent, at least, only for a truncated body: D92);
    - `verdict`: `action`, `status`, `interrupted_by`, `would_deny`, `blocking_score`, `detection_score`, `timeout` (D85) and `rules` (D71, with D79's `matches`);
    - `queue_us`, `eval_us`.

    Byte strings are written as D88 says, not lossily.
  - **What a record holds:** the audit levels `relevant` and `all` (D79) leave out `headers` and `body`; `verbose` adds `headers`; a capture adds `headers` and `body`. `body_len` is always there, so a reader knows what is missing. The audit log never holds a body.
  - **Redaction, one rule for both:** the headers of `audit_redact` lose their value, and so does each cookie of `Cookie`, except a value a rule matched, in `headers` and in `matches` alike. A verbose line therefore keeps a matched cookie or header, as a capture does (D80), so it replays a detection on it.
  - **Type:** the record is defined in `foulwaf-format` (D87, D88), which reads it; the runtime fills and writes it.
  - **Captures:** appended to `<capture.dir>/<application>/<UTC date>.jsonl`, one record per line, instead of one go-ftw file per request; triggers, limits and the writer stay D80's.
  - **Replay:** reads audit logs and captures alike (D88): a `verbose` line of a request without a body replays exactly; a line without headers, or missing its body, is skipped and counted.
- **Because:** the user wants audit logs to be a source of test cases, captures and audit lines in one format, and the matched values kept in verbose lines. A capture is then a verbose record with its body, written where bodies may go, so the audit log, which is shipped to log collectors, still holds none (`SECURITY.md`).
- **Cost:** the audit line's fields move (`client` and `client_port` become `request.client`), a breaking change before 1.0. A matched cookie or header value, a session token among them when a rule matched it, now lands in a verbose audit log. A replayed redacted cookie is `[redacted]`, so a rule that reads it may match differently than it did live.
- **Revisit when:** a log collector needs the flat shape, or a deployment must keep matched credentials out of the log.

## D91: An `Include` of an application's directives that matches nothing fails the load (amends D66, D82)

- **Decision:** a pattern in an `Include` written in an application's `directives` that matches no file fails the load (`LoadError::IncludeMatchesNothing`, with the application and the pattern as written); a reload keeps the old state (D31). An `Include` inside an included file keeps D66: it loads nothing and logs a warning. D82's check stays, for an application with no `Include` at all.
- **Because:** D82 alone misses the typo it was written for. `third_party/coraza.conf-recommended:34-135` holds eight `SecRule` of phases 1 and 2 and `third_party/coreruleset/crs-setup.conf.example:947` (CRS v4.31.0) a `SecAction` of phase 1, so `Include @owasp_crs/*.cof` after them compiles a program with request operations and without CRS. CRS's own plugin globs (`plugins/*-before.conf`) sit inside its files and match nothing until a plugin is installed, so they cannot fail.
- **Cost:** an operator who writes an empty glob in `directives` on purpose, such as `Include plugins/*-before.conf` before installing a plugin, gets a load error and must drop the line until the plugin exists.
- **Revisit when:** a deployment needs an empty glob in its `directives`, or a plugin directory is meant to start empty.

## D107: An application may live in a file of its own (amends D30; amended by D111)

- **Decision:** an entry of `applications[]` is either an application written in the config file, as D30 says, or `file: <path>`, which names a YAML file holding exactly one application, an *application file*.
  - **Path:** relative to the directory of the config file, or absolute. It is joined as written, with no normalisation and no symlink check, and must name a regular file. A `file` with no path (`file:`, `file: ''`) is an error, and so is any other key beside `file` in an entry.
  - **Content:** the keys of an inline application, with `name` required in the file, so that it can be grepped. A `file` key in an application file is an unknown key. A top-level `evaluation_timeout` or `on_timeout` (D85) applies to an application file as to an inline one.
  - **Mixing:** the two forms may share one list. `applications` keeps list order, and a name is unique across both: the error is raised at the later entry, names its file, and names the file of the first.
  - **Directives:** a relative `Include` in an application file's `directives` is relative to the directory of that file, not of the config file; in an inline application it stays relative to the config file (D30). D91's check applies to both.
  - **Errors:** an error names the file at fault, the config or the application file, and the line of the entry or key at fault. The engine reports a compile error as `{file}:{line}` with a line of the `directives`, so an application file's directives are named `file:<path>#directives`: the line does not read as a line of the YAML file.
  - **Reload:** an application file is an input of the load, named by its path (D31): a reload and a poll read it again, so a change to it alone moves the hash, and a broken or missing one fails the reload and keeps the old state.
  - **No glob, no directory:** each application is listed by its path.
- **Because:** the user asked that the central YAML take paths to the other files, to keep a config of many applications readable and each application owned, reviewed and reloaded on its own. An explicit list keeps the order of the applications and the choice of the default (D30), the routes (D77) and the shadows (D78) readable in one place. A glob would load whatever a directory holds: a file left behind enlarges the config, a typo that matches nothing loads no application and no error, which is the failure D82 and D91 exist to refuse.
- **Cost:** an entry has every key optional, so that one shape serves both forms, and an application file has its own shape that repeats the keys: serde-saphyr gives a line to the error of a `TryFrom` on an element or a field, and not on a document. A deployment of many applications lists each path.
- **Revisit when:** a deployment keeps its applications in a directory it does not want to list, or applications must share a block of directives (use `Include`, D30, meanwhile).


## D111: The load and the poll read only regular files (amends D31, D107)

- **Decision:** every file the runtime reads from disk, by the load and by the poll alike (the config file, an application file, a file an `Include` names), must be a regular file. One that is not fails as a missing file does: the load reports it with its error, the poll computes no hash and the reload that follows reports it, an `Include` warns and loads nothing for it. A glob still lists every name it matches; the read refuses the file that is not regular. One function, `crates/runtime/src/disk.rs` `read_regular`, does every such read.
- **Because:** a FIFO or a device would block the read, or never end. D107 refused one only at an application file's first load; the poll re-read every file with a plain read, so a watched path swapped for a FIFO blocked the poll thread for good and stopped every later reload without an error, against D40.
- **Cost:** the check and the read are two system calls, so a file swapped between them is read as it then is. Closing that window needs an open that does not block, with `O_NONBLOCK`, a constant of `libc`, which the runtime does not depend on.
- **Revisit when:** a deployment needs to read a config through a pipe or a process substitution.

## D151: The audit record, version 1: D79's levels and D89's record built, argument redaction, a published schema (amends D71, D79, D89, D142; amended by D152)

- **Decision:** the audit log writes D89's record at D79's levels, with these choices where the two leave one open or cannot be built yet.
  - **Record:** `v` (1), `ts`, `sha256`, `id`, `application`, `request` (`client` and `server`, each `address` and `port`; `method`, `uri`, `proto`; `headers` at `verbose`, a list of `[name, value]` in order; `body_len`; `body_truncated`), `verdict` (`action`, `status`, `interrupted_by`, `would_deny`, `blocking_score`, `detection_score`, `timeout`, `rules`, each `id`, `severity`, `msg`, `data`, `tags` and, at `verbose`, `matches`), `queue_us`, `eval_us`. A field with nothing to say is left out, never `null`.
    - **Left out until built:** `route`, `shadow_of` and `body`. Routes (D77), shadow evaluation (D78) and captures (D80) do not exist; each adds its field and the schema's with it.
    - **Where the type lives:** `crates/runtime/src/audit/record.rs`, not `foulwaf-format` (D89), which does not exist yet; it moves there with D88's reader. It serialises from the request and the verdict, borrowing their bytes, and copies only what redaction changes and the `NAME:key` of a match (D7).
    - **Bytes:** as D88: a JSON string when UTF-8, else `{"base64": "…"}` (RFC 4648 § 4, padded), never lossy as D71 was.
    - **`matches`:** D150's `MatchedValue`, `variable` written as `NAME:key` (the key as spelled) or `NAME`, `value` the transformed value the operator read.
    - **Version:** `v` changes when a field changes meaning or goes; a new optional field keeps it.
  - **Server end:** `Request::server` (a `SocketAddr`), filled by `apps/spoa` from `dst-ip` and `dst-port` (D100), which it no longer drops; the engine's `Connection` keeps the client's address only, as D142's **Revisit when** says.
  - **Levels:** `audit` at the top level and per application, the application's winning, as D79. Unset, the level is `all` when the transaction ended under `DetectionOnly` (`Verdict::rule_engine`, after any `ctl:ruleEngine`, D85) and `relevant` otherwise, so a request that a `ctl:ruleEngine=DetectionOnly` exclusion turns to detection is logged as D79 means for a detecting application. `relevant` keeps D71's rule plus a deadline passed (D85).
  - **Redaction:** one `Redaction` for the URI, `headers`, `matches`, `msg` and `data`; `[redacted]` replaces a hidden value.
    - `audit_redact`, header names in any case, default D79's `authorization`, `proxy-authorization`, `cookie`, plus `set-cookie`, which a request may carry by mistake: as D89, a listed header's value is hidden, and for `Cookie` each cookie's value, except a value a rule matched.
    - `audit_redact_args`, new, at the top level: parts of an argument's name, in any case, default `pass`, `pwd`, `secret`, `token`, `apikey`, `api_key`. The value of an argument whose name holds one is hidden in the URI's query, in `matches` (`ARGS`, `ARGS_GET`, `ARGS_POST`), and in `msg` and `data`, wherever the value a rule matched appears and wherever a `name=value` pair names it. A matched value is hidden too: this ends D79's "a matched argument value is logged as it is" for those names.
    - An empty list hides nothing; an empty name is refused at load.
  - **Schema:** `crates/runtime/schema/audit-record-v1.json`, JSON Schema 2020-12, `additionalProperties: false` at every level, one file per `v`. `crates/runtime/tests/schema/mod.rs` checks the lines of the CRS tests against it with a hand-written check of the keywords the schema uses, refusing any other, and a test that it fails a broken record per field.
  - **`SecAuditEngine`, `SecAuditLogRelevantStatus`, `SecAuditLogParts`:** they still parse and select nothing; the levels are the runtime's keys (the TODECIDE question, settled on its proposed default).
  - **Fuzz:** `audit_record` (D22) feeds arbitrary bytes as the URI, a `Cookie`, an `Authorization` and a form body through a `verbose` runtime whose rule matches every argument, cookie and header and copies them into `msg` and `logdata`, and fails on a panic of the record's building.
- **Because:** the user asked for D79 and D89 as decided. Passwords sent as arguments are credentials as much as an `Authorization` header (`SECURITY.md`), and CRS's `logdata` copies a matched argument into `data`; D79 named the redaction of credentials as a goal and left arguments out. Basing the default level on the transaction's own engine mode costs nothing more than the program's and follows what the transaction enforced. A published schema lets a log collector check the shape and keeps the record from changing by accident; a hand check needs no dependency (D12) for the few keywords the schema uses.
- **Cost:**
  - D71's flat line is gone: `client`, `client_port`, `method`, `uri` and `proto` move under `request`, the verdict under `verdict`. A breaking change for a reader of the log, before 1.0.
  - A deployment under `DetectionOnly` that sets no level now writes a line per request (D79's default), where D71 wrote one per detection: the volume follows the traffic, and the writer drops when it cannot keep up (D71).
  - Redaction by name parts hides some values that are not credentials (`passenger`, `tokenizer`), and misses a credential whose name holds none of them. The masking of `msg` and `data` hides the transformed value a rule matched: a credential that a rule did not match, or that it read through another variable, is hidden in them only as a `name=value` pair.
  - A hidden argument value is not replayable from a `verbose` line (D88): its `[redacted]` is what the replay sends.
- **Revisit when:** a deployment needs a credential in its log, or one the redaction misses; routes, shadow evaluation or captures are built (their fields); `foulwaf-format` exists (the type moves).

## D152: A slow transaction is logged; audit lines are counted, drops by reason (amends D32, D40, D79, D151)

- **Decision:**
  - **Slow trigger:** `audit_slow_threshold`, a duration at the top level and per application, the application's winning, as `audit` (D79). A transaction whose evaluation took that long or longer (`eval_us`, the engine time of its phases) is logged whatever its level, `relevant` included; unset, none is logged for its time. Zero is refused, as every duration of the config. The wait in the queue does not count: it measures the load, which `queue_depth` and `handle_spoe_duration_seconds` already show, and counting it would add a line for every request exactly when the runtime is overloaded.
  - **Record:** two fields, optional in the schema, so `v` stays 1 (D151):
    - `reasons`: why the line is written besides its level, from `relevant` (D71's rule plus a deadline passed) and `slow`, in that order; left out when the level alone wrote it (`all` or `verbose` and neither holds).
    - `phases_us`: the engine time of `request_headers`, `request_body` and `logging`, in whole microseconds, in every record. A slow record keeps its level's content: no headers or matches below `verbose`.
  - **Metrics:** `foulwaf_audit_dropped_total` gains `reason`: `full` when the channel is full, `write_error` when the sink refuses the line or the writer thread is gone. `foulwaf_audit_lines_total` counts the lines written. Each line built is written or dropped once: `lines + dropped{full} + dropped{write_error}` is the lines built. Drop-and-count stays (D40, D71): no option blocks or keeps every line.
  - **Destination and writer:** unchanged, `audit_log` (stdout in the deployment, which routes it) and the record's own JSON writer, not a `tracing` layer (D32).
- **Because:** an evaluation that takes long and matches nothing is invisible at `relevant`, yet it is what a ReDoS, a pathological body or a slow rule look like; the per-phase times show which phase. Telling a full channel (the writer cannot keep up) from a failing sink (a disk or pipe gone) tells the operator what to fix, and the written-lines counter gives the drops a rate to compare with.
- **Cost:** a threshold set below the usual evaluation time logs most requests; the line volume follows it, bounded by the channel, which drops. `phases_us` adds about 70 bytes to every record. `audit_dropped_total` without a label is gone: a query on it sums the reasons.
- **Revisit when:** a deployment needs the queue wait in the trigger, or a slow record needs more than its level holds.

## D160: Latencies are native histograms, served in protobuf (amends D32, D106; amended by D191)

- **Decision:**
  - **Histograms:** every histogram whose name ends in `_seconds` is a Prometheus native histogram, with no classic bucket: today `foulwaf_handle_spoe_duration_seconds{application,phase,result}` and `foulwaf_evaluation_duration_seconds{application,phase}`. Its buckets grow by a factor of 1.1 (schema 3), at most 160 of them, merged when there are more, and a zero bucket up to 2⁻¹²⁸: client_golang's suggested factor and zero threshold (`v1.24.1:prometheus/histogram.go:278`, `:432`) and the bucket limit its docs give as an example (`:465-471`). `foulwaf_inbound_anomaly_score` stays a classic histogram with coraza-spoa's buckets (D32).
  - **Exporter:** `metrics-exporter-prometheus` 0.19.0 gains its `protobuf` feature, and `set_native_histogram_for_metric(Matcher::Suffix("_seconds"), …)` (`apps/spoa/src/app.rs`). It renders a native histogram only in the protobuf exposition (`render_protobuf`); its text render leaves the metric out.
  - **Endpoint (amends D106):** `/metrics` answers the delimited protobuf exposition, `Content-Type: application/vnd.google.protobuf; proto=io.prometheus.client.MetricFamily; encoding=delimited`, when an `Accept` line lists that type with a weight above 0 and no other `proto` or `encoding`; any other request gets the text exposition, as before (`Exposition::negotiate`, `apps/spoa/src/ops.rs`). This is the type Prometheus asks for first when it scrapes native histograms (`v3.16.0:config/config.go:597`, `scrape/scrape.go:794-810`).
  - **Prometheus:** a server that ingests these histograms must scrape native histograms: `scrape_native_histograms: true` (global or per scrape config) from 3.8, where the feature became stable (`CHANGELOG.md`, 3.8.0); `--enable-feature=native-histograms` from 2.40 to 3.7. A server that scrapes text sees no latency at all; one that scrapes protobuf without ingesting native histograms sees one `+Inf` bucket, `_count` and `_sum` (`v3.16.0:docs/configuration/configuration.md:212-222`).
  - **Against coraza-spoa (D139):** its `coraza_handle_spoe_duration_seconds` is classic, on `prometheus.DefBuckets` (`v0.9.2:internal/metrics.go:20-24`). Both answer `histogram_quantile`: `histogram_quantile(0.99, sum by (le) (rate(coraza_handle_spoe_duration_seconds_bucket[5m])))` against `histogram_quantile(0.99, sum(rate(foulwaf_handle_spoe_duration_seconds[5m])))`. A mean is `histogram_sum(rate(…))` over `histogram_count(rate(…))` on ours, `_sum` over `_count` on theirs.
  - **Tests:** the tests decode the protobuf exposition with `prost` (client_model `v0.6.3:io/prometheus/client/metrics.proto`; `apps/spoa/src/exposition.rs`, test-only): `app/tests.rs` for the native and classic histograms, `ops/tests.rs` for the negotiation, and the e2e for a protobuf scrape of a running agent.
  - **Fuzzing (D22, amends D106):** the `Accept` header is parsed by `ops.rs`, so it gets the `spoa_accept` target (`fuzz/seeds/spoa_accept/`).
  - **Dependencies (app only, D12 untouched):** the `protobuf` feature adds `prost`, `prost-types` and `mime` to the binary, and `prost-build` and `protox`, with their trees, to the exporter's build script; `prost` with `derive` is a dev-dependency of `apps/spoa`. The lock gains 26 crates, all cargo-vet exemptions (D95): `beef`, `either`, `fixedbitset`, `foldhash` 0.1, `hashbrown` 0.15, `heck`, `itertools`, `logos` (two versions, each with `logos-codegen` and `logos-derive`), `miette`, `miette-derive`, `mime`, `multimap`, `petgraph`, `prost`, `prost-build`, `prost-derive`, `prost-reflect`, `prost-types`, `protox`, `protox-parse` and `unicode-width` 0.1.
- **Because:** the user wants the latencies as real histograms, and native ones: a summary cannot be aggregated across agents, and classic buckets fix the resolution in advance; coraza-spoa's `DefBuckets` start at 5 ms, above most of our evaluations. Exponential buckets keep a relative error of about 5 % at any scale for at most 160 buckets per series. The exporter already builds both expositions, so the feature and the negotiation are the smallest change; a classic fallback in the text exposition would need a second recorder. Negotiating keeps a text scrape, `curl` included, working for everything else.
- **Cost:** a scrape that does not ask for protobuf has no latency. 26 crates to vet, most of them run only at build time to generate the exporter's protobuf types. The protobuf exposition is not human-readable.
- **Revisit when:** the exporter renders native histograms in a text format (OpenMetrics 2.0), or a deployment's Prometheus cannot scrape protobuf.

## D161: The runtime's gauges are set at each scrape, and a gauge no scrape sets is gone (amends D32, D69)

- **Decision:**
  - **New metrics:** `foulwaf_build_info{version}` (1), `foulwaf_workers`, `foulwaf_queue_capacity`, `foulwaf_workers_busy` (the workers evaluating a job now), `foulwaf_rules{application}` (the operations of phases 1 and 2, `Program::request_ops`), `foulwaf_ruleset_warnings{application}` (the rules of phases 3 and 4 that never run, D4), all gauges; `foulwaf_queue_wait_seconds{application}` (a job's time in the queue, expired jobs included) and `foulwaf_ruleset_load_seconds` (reading and compiling the config at start and at each reload that finds a change, a failed one excepted), native histograms (D160).
  - **Gauges at scrape time:** the runtime sets no gauge as it runs. It counts the queue depth and the busy workers in atomics; `Runtime::gauges()` returns a `Gauges` handle whose `publish()` sets every gauge of the runtime from the active state. The app calls it before each render of `/metrics`, one scrape at a time (`Scrape`, `apps/spoa/src/app.rs`).
  - **Stale series:** the exporter is built with `idle_timeout(MetricKindMask::GAUGE, Some(Duration::ZERO))`. A render drops a gauge that has not been set since the render before (metrics-util `v0.21.0:src/registry/recency.rs:375`; the exporter's renders, text and protobuf, both pass through it, `metrics-exporter-prometheus` `v0.19.0:src/recorder.rs:83-130`, and its upkeep does not, `:338-341`). After a reload, `publish` sets the new program's `foulwaf_ruleset_info{application,sha256}` only, so the old series is gone from the next scrape instead of being left at 0 (D32's coraza-spoa practice). An application removed by a reload loses its `foulwaf_rules` and `foulwaf_ruleset_warnings` the same way.
  - **Rule for every later gauge:** any gauge, in the runtime or an app, is set in the publish that precedes a render, never on the request path: one set elsewhere and not at the next scrape vanishes.
  - **Dependency (app only):** `metrics-util` 0.21.0, for `MetricKindMask`, becomes a direct dependency of `apps/spoa`; the exporter already depends on that version, so the lock gains no crate.
  - **Tests:** `crates/runtime/tests/metrics.rs` (`the_runtime_records_the_metrics_of_d32`: every new metric, one `ruleset_info` after a changing reload, and no gauge left of the application it removed), `telemetry.rs` (`the_depth_and_the_busy_workers_follow_the_pool`), `apps/spoa/src/app/tests.rs` (`a_scrape_after_a_reload_shows_only_the_new_program`, `a_scrape_keeps_every_gauge_still_published`) and the e2e (one `ruleset_info` after the SIGHUP reload).
- **Because:**
  - The user wants the replaced `ruleset_info` removed, not left at 0: a series at 0 per past hash grows without bound across reloads and breaks `count(foulwaf_ruleset_info)`. `metrics` 0.25 has no call to remove a series and the exporter none either; its idle timeout is the one mechanism. Setting every gauge before each render makes a timeout of zero exact, where a longer one would keep a stale series for that long and drop a live one that a slow path forgot to set.
  - A gauge set at scrape time costs nothing per request; the queue depth was set on each submission and each dequeue before.
  - The exporter's histograms and counters keep no idle timeout: a counter that vanished would reset a `rate()`.
- **Cost:** scrapes are serialised, and two Prometheus servers scraping one agent wait for each other's render. A gauge set outside `publish` disappears at the next scrape.
- **Revisit when:** `metrics` gains a removal call, or a gauge has to move faster than the scrape interval.

## D162: The SPOE layer counts its connections, its NOTIFYs in flight, its disconnects and its own errors (amends D32)

- **Decision:**
  - **New metrics, recorded in `apps/spoa` only (D29):** `foulwaf_spoe_connections` (gauge, the HAProxy connections open) and `foulwaf_spoe_connections_total` (counter, the connections accepted), health checks included in both; `foulwaf_spoe_in_flight` (gauge, the NOTIFYs submitted to the runtime and not answered yet, on every connection: a slot of D103's bound is taken until the request's task ends, its ACK built or the task aborted); `foulwaf_spoe_disconnects_total{side,status}` (counter, the DISCONNECT frame that ended a connection); `foulwaf_errors_total{kind="bad_notify"}` (a NOTIFY that is not a request, answered with `error` set, which was a debug log only) and `foulwaf_errors_total{kind="task_failed"}` (a request's task that ended without its ACK, which HAProxy times out).
  - **`side`:** `agent` for an AGENT-DISCONNECT the agent sends first, a violation of the protocol (its status, `SPOE.txt:964-975`) or the end of the drain (`0`); `haproxy` for a HAPROXY-DISCONNECT, with HAProxy's status, `0` for a normal end, and SPOE's `99` (`unknown`) when the frame has none. The agent's answer to a HAPROXY-DISCONNECT is not counted again.
  - **Bounded labels:** `status` is the number of one of the statuses SPOE assigns (spop `0.14.0:src/status.rs:39-72`, `0` to `13` and `99`), `other` for any other number HAProxy sends; `side` and `kind` take the values above only. No label carries a connection or a stream.
  - **Gauges at scrape time (D161):** the accept loop and the connections hold a guard in a shared `Load` (`apps/spoa/src/telemetry.rs`) for each connection and each request in flight; `Load::publish` sets the two gauges before each render, with the runtime's.
  - **Dependency (app only):** `metrics` 0.25.1, a dev-dependency of `apps/spoa` until now (D160), becomes a normal one; the lock gains no crate.
  - **Unchanged:** the wire contract (D15), and the logs: a violation and HAProxy's non-zero status stay warnings, a NOTIFY that is not a request stays a debug line.
  - **Tests:** `apps/spoa/src/telemetry/tests.rs` (`the_gauges_count_what_is_held`, `a_disconnect_is_counted_by_side_and_by_a_bounded_status`, `each_metric_of_the_spoe_layer_has_its_help`), `apps/spoa/src/connection/tests.rs` (`connection_refuses_a_first_frame_that_is_not_hello`, `connection_counts_haproxys_disconnect_and_warns_only_of_an_abnormal_one`, `a_failed_request_does_not_close_the_connection`, `connection_stops_reading_at_the_in_flight_bound_and_resumes`), `apps/spoa/src/agent/tests.rs` (`the_loop_counts_its_connections_what_is_in_flight_and_its_goodbyes`) and the e2e (the gauges and the counter after one request).
- **Because:**
  - Without them, a connection storm, a HAProxy that ends connections with an error, or a backend whose NOTIFYs are malformed shows only in the logs, and the debug log of a bad NOTIFY is off in production. coraza-spoa v0.9.2 publishes no metric of its SPOE layer's connections or frames (its metrics, `internal/metrics.go:13-51`, are the rule sets, the handling latency, the requests, the transactions, the rule matches, the anomaly score and the uncorrelated responses), so there is no name to keep.
  - `foulwaf_errors_total` already counts the requests answered with an error by `kind` (D40); a bad NOTIFY is one, and a failed task is the one request with no answer at all, so both join it rather than a counter of their own.
  - The number of HAProxy's status is read off the wire: a label that took any `u32` would let a peer grow the series without bound.
- **Cost:** one atomic increment and decrement per connection and per request in flight; one counter per DISCONNECT and per error.
- **Revisit when:** a status outside SPOE's list needs telling apart, or a connection-level latency (the handshake, the drain) is wanted.

## D163: The process and its async executor are published at each scrape (amends D32)

- **Decision:**
  - **Process metrics, Linux only (D49):** `process_cpu_seconds_total` (counter, whole seconds), `process_open_fds`, `process_max_fds`, `process_virtual_memory_bytes`, `process_virtual_memory_max_bytes`, `process_resident_memory_bytes`, `process_start_time_seconds` and `process_threads` (gauges), under the names, unprefixed, that client_golang gives them and that coraza-spoa serves through its default registry (client_golang `v1.25.0:prometheus/process_collector.go:71-101`, `prometheus/registry.go:60-62`; coraza-spoa `v0.9.2:main.go:145`). A limit that is unlimited reads 0. They are read from `/proc` by `metrics_process::collector::collect` at each scrape, before the render, as every gauge is (D161). Other targets build without them.
  - **Async executor metrics:** `foulwaf_executor_workers`, `foulwaf_executor_tasks` (the tasks alive) and `foulwaf_executor_queue_depth` (the tasks in the global queue), gauges, from Tokio's stable `RuntimeMetrics` (`num_workers`, `num_alive_tasks`, `global_queue_depth`, tokio `1.55.0:src/runtime/metrics/runtime.rs:48-100`) of the executor that serves `/metrics`, the one that runs the SPOE layer too. Set at each scrape, not on the upkeep tick: a gauge set on the 5 s tick and absent from the scrape after it is dropped by D161's idle timeout.
  - **Where:** `apps/spoa/src/telemetry/process.rs` (`Process::publish`), called by `Scrape::render` with the SPOE layer's and the runtime's gauges (D29).
  - **Dependency (app only, D12 untouched):** `metrics-process` 2.4.3, without its default `metrics-rs` feature, a Linux-only dependency of `apps/spoa`. That feature records through `metrics` 0.24, a recorder other than our 0.25 one (`v2.4.3:Cargo.toml`), so `apps/spoa` records what the collector returns itself, and truncates the CPU seconds as the crate's own collector does (`v2.4.3:src/lib.rs:201`). On Linux it builds `metrics-process` and `procfs` with `procfs-core`; the lock, resolved for every target, gains 26 crates, most for macOS (`libproc` with `bindgen`, `clang-sys`, `libloading`, `nom` 7, `minimal-lexical`, `cexpr`, `glob`, `itertools` 0.13, `rustc-hash`, `shlex`, `mach2`, `rlimit`) and Windows (`windows` 0.62 and its nine `windows-*` crates). cargo vet (D95): `bindgen`, `cexpr`, `nom`, `procfs-core` and `shlex` pass on imported audits; the other 21 are exemptions.
  - **Tests:** `apps/spoa/src/telemetry/process/tests.rs` (`the_executor_is_published_with_its_workers_and_tasks`, `outside_an_executor_only_the_process_is_published`, `the_process_is_published_from_proc` on Linux, `each_metric_of_the_process_has_its_help`) and the e2e (the executor's gauges, and on Linux `process_threads` and `process_resident_memory_bytes`, in a scrape of a running agent).
- **Because:** the user wants the process's cost and the executor's load on the same scrape as the rest, under the names a dashboard for coraza-spoa already queries. The user accepted `metrics-process`; its `metrics` 0.25 release (3.0.0) is not published, so its collector alone is used. Tokio's unstable metrics need `--cfg tokio_unstable`, which a release build does not set.
- **Cost:** each scrape reads `/proc/self/stat`, `/proc/self/limits` and lists `/proc/self/fd`. 21 more exemptions, most for targets we do not build (D49). Go's `go_*` metrics and `process_network_*` have no counterpart.
- **Revisit when:** `metrics-process` 3 is published, whose `Collector` records through `metrics` 0.25; or a worker's busy time (Tokio's 64-bit `worker_total_busy_duration`) is wanted.

## D170: `log_filter`, applied by a reload, and the spans of a request (amends D30, D31, D32, D69, D106; amended by D171)

- **Decision:**
  - **Key:** `log_filter` (amends D30), `tracing-subscriber` `EnvFilter` directives: `info,foulwaf_runtime=debug`, or `warn,[notify{id=abc}]=trace` for one request. Set, it takes the place of `log_level`; unset, `log_level` filters alone, as before. A field value in a directive matches the value as displayed, unquoted (`id` is recorded with `Display`): regular expressions are off (`with_regex(false)`).
  - **Checked with the config (amends D32):** `foulwaf-runtime` parses the key into `LogFilter` when it parses the file, so a bad or empty filter fails a start, `--check` and a reload, at its line, like any bad value; the runtime then depends on `tracing-subscriber` with `env-filter`, which D32 kept in the apps. The app still installs the subscriber.
  - **Applied by a reload (amends D31, D69):** `Runtime::on_config(observer)` calls `observer` with the active config, then with each config a reload makes active, from SIGHUP or the poll, on the reloading thread, under the reload's mutex, before the swap. A failed reload calls nothing: the filter before stays. `foulwaf-spoa`'s observer swaps the filter of its subscriber through `tracing_subscriber::reload`, a per-layer filter on the `fmt` layer. `log_level` applies the same way when no `log_filter` is set; `log_format` still needs a restart.
  - **Spans (amends D106):** `foulwaf-spoa` opens `spoe_connection{connection}` (debug) around a connection and `notify{id}` (debug) around one NOTIFY, from its decoding to its ACK; `id` is the request's id (D100), recorded before the request is submitted. The runtime's `evaluate{application,id}` (debug) is a child of `notify`, and the phases that run, `request_headers`, `request_body` and `logging` (trace), are children of `evaluate`:

    ```text
    spoe_connection{connection=7}
      notify{id=7-1-1}
        evaluate{application="main" id=7-1-1}      worker thread
          request_headers / request_body / logging
    ```

    The thread hop is explicit: `Pool::submit` keeps `Span::current()` in the job, and the worker enters it around the evaluation, so the tree holds and a directive on `notify`'s fields reaches the worker's spans.
  - **Lines:** a span is no line of its own, only the context of the lines written in it: the runtime writes `evaluated` (debug, `elapsed`, `ok`) at the end of `evaluate`, and `phase done` (trace, `elapsed`) at the end of each phase. No line at a span's close (`FmtSpan::CLOSE`): `EnvFilter` enables a span that a directive names whatever its fields, so with `[notify{id=abc}]=trace` every request's `notify` would write its close.
  - **D32's rule stands:** nothing per request at `info` or above. A test checks it at `info`, before and after a filter.
- **Because:** one global level is all or nothing: `debug` for one request is `debug` for every request and every module. Directives per target and per span field narrow it to a module or a request id, and the reload that already exists applies them without a restart, which is when they are needed. Parsing in the runtime keeps D31's promise for this key too (a bad file fails the reload and changes nothing); applying in the app keeps the subscriber, a process-wide choice, in the binary (D29). The phase spans give, for one request, the split `evaluation_duration_seconds{phase}` gives in aggregate.
- **Cost:**
  - `env-filter` adds `matchers` to what the binaries link, and `matchers` turns on `regex-automata`'s `dfa-build` and `dfa-search`. Cargo unifies features, so the engine's `regex` gets them too: its meta engine then builds a full DFA for a small pattern, where it used the lazy DFA alone (D8, D45). No crate is new to the lockfile, and cargo-vet and cargo-deny pass unchanged.
  - **Measured** (2026-12-23, `aarch64-unknown-linux-musl` release build of `just musl-build`, Apple M-series Docker VM, one application with `coraza.conf-recommended` and CRS v4.32.0, five runs each): the stripped binary grows from 7,070,688 to 7,353,440 bytes (+282,752, +4.0%); idle RSS 8 s after start from 35.1 to 37.1 MB (median; +2.0 MB, +5.7%), with or without a `log_filter`; peak RSS of `--check` from 33.3 to 34.4–34.8 MB. A build of `main` with the feature alone and no code change measures the same: the cost is the feature, through the engine's regexes. Without CRS (one rule), idle RSS does not move (9.4–9.6 MB). Load time stays within the run-to-run noise (0.14–0.45 s).
  - At the default level, a span that no directive enables costs a callsite check. A directive with span fields makes the filter track the spans each thread enters, on every request.
  - At `debug`, one line more per request; at `trace`, three more.
- **Revisit when:** spans are exported elsewhere than the log (OpenTelemetry), or a step of the connection needs a line of its own.

## D171: The spans of a request exported over OTLP, kept at its end (amends D30, D32, D170)

- **Decision:**
  - **Key:** `tracing` (amends D30); unset, nothing changes: no layer, no thread, no span recorded for export. Changing it needs a restart, which a reload reports as it does for `bind`.

    ```yaml
    tracing:
      otlp_endpoint: http://alloy:4318   # OTLP/HTTP; without a path, /v1/traces
      sample_ratio: 0.01                 # default
      slow: 25ms                         # default: half the default evaluation_timeout
    ```

    `otlp_endpoint` is `http://` with a host, no user and no TLS: the collector is a neighbour (the cluster's Alloy receiver, which forwards to Tempo).
  - **What is exported:** D170's spans from `notify` down: `notify` is the root of a trace, `evaluate` its child across the thread hop, the phases the children of `evaluate`. `spoe_connection` is left out (one connection carries thousands of requests for hours), and so are events and other crates' spans. The export has its own per-layer filter: `log_filter` and `log_level` do not change what is exported. `id` is exported as `foulwaf.request_id` (HAProxy's unique-id, the access log's trace id, D100) and `application` as `foulwaf.application`. `notify` gains an `error` field, recorded when the runtime fails the request (D40) or the NOTIFY is not a request; it sets the root's status to `Error` with its text. No location, thread, target or busy/idle attributes. The resource is `service.name=foulwaf-spoa` and `service.version`.
  - **Kept at the end:** every span of a request is recorded, and the decision falls when `notify` ends. The trace is kept when the request failed, when `notify` lasted `slow` or more (from the NOTIFY's decoding to its ACK), or when its trace id falls within `sample_ratio`, by the SDK's `TraceIdRatioBased` (opentelemetry_sdk 0.33.1, `src/trace/sampler.rs:404-412`), so the ratio's share is a function of the trace id. Otherwise its spans are dropped. The children end before the root (the job keeps a handle of `notify` until the worker is done, D170), so a span processor of foulwaf-spoa holds the ended children by trace id until their root ends. A head sampler cannot do this: when a request starts, its time and its outcome are unknown.
  - **Off the request path:** a kept trace goes into a bounded queue that a thread of its own, `foulwaf-otlp`, reads; it posts batches (up to 512 spans, or what came within 1 s of the first) as OTLP/HTTP protobuf with hyper's HTTP/1 client on a current-thread tokio runtime, a connection per post, within 10 s. Nothing on the request path waits. Past 1024 traces held, a child is dropped; past 256 kept traces queued, a trace is dropped; a failed post drops its batch, without a retry. Each is counted in `foulwaf_otlp_dropped_total{reason}` (`buffer_full`, `queue_full`, `export_failed`), in spans (amends D32). A failed post writes a warning when the failures start and an info line when a post succeeds again, not one per post. At exit the queue is not flushed: up to a second of kept traces is lost.
  - **Trace context:** each request starts a trace of its own. The NOTIFY carries no `traceparent` (D15 stays unchanged), and HAProxy emits no trace; were one added, it would come from the client, untrusted: a link at most, never the parent. A trace and an access log line meet through `foulwaf.request_id`.
  - **Dependencies** (foulwaf-spoa only, always built): `opentelemetry` and `opentelemetry_sdk` 0.33.1 (`trace`), `opentelemetry-proto` 0.33.1 (`gen-tonic-messages` and `trace`: the prost messages and the SDK-to-protobuf transform, no tonic), `tracing-opentelemetry` 0.34.0 (no default features: no `tracing-log`, no metrics), `prost` 0.14.6; hyper gains its `client` feature. New to the lockfile: these and `either`, `futures-executor`, `futures-macro`, `getrandom` 0.3, `itertools`, `percent-encoding`, `prost-derive`, `r-efi` 5, `rand` 0.9, `rand_chacha`, `rand_core` 0.9, `wasip2`, `web-time`, `wit-bindgen` (the last four for targets foulwaf does not build). `rand` 0.9 sits beside metrics-util's 0.10 in the binary. cargo-vet takes them as exemptions; cargo-deny passes, the duplicates as warnings.
- **Because:** a slow or failed request is the one to look at, and a 1% head sampler drops 99% of them; deciding in the agent, at the end, exports about `sample_ratio` of the traffic plus the slow and the failed, without a tail-sampling collector. Not `opentelemetry-otlp`: its HTTP exporter needs `opentelemetry-http` and a client of its own (reqwest, or hyper-util's legacy client), and its `http-proto` feature turns the metrics signal on (opentelemetry-otlp 0.33.1, `Cargo.toml` `[features] http-proto`); posting protobuf is forty lines on the hyper the agent already links. Not the SDK's `BatchSpanProcessor`: it decides nothing at a trace's end, and its count of dropped spans is private, written only at shutdown (`src/trace/span_processor.rs:870`, `:930-935`). No cargo feature: the cost below is small, and one binary keeps D138's release whole.
- **Cost:**
  - **Measured** (2026-12-23, as D170: `aarch64-unknown-linux-musl` release build of `just musl-build`, Apple M-series Docker VM, one application with `coraza.conf-recommended` and CRS v4.32.0, five runs each, median): the stripped binary grows from 7,353,440 to 7,821,552 bytes (+468,112, +6.4%); idle RSS 8 s after start from 37.05 MB to 37.24 MB without `tracing` (+0.19 MB) and 37.72 MB with it (+0.67 MB), the export thread waiting on an empty queue.
  - With `tracing` set, every request records its three to five spans in the SDK (allocations, a mutex of the processor), whatever is kept; unset, the subscriber has no export layer.
  - A child that ended after its root would be lost; none does today.
- **Revisit when:** HAProxy propagates a trace context over SPOE, a collector does the tail sampling, the collector needs TLS, or the cost with `tracing` set shows in `bench/`.

## D190: The rule profile: what each rule costs (amends D30, D32, D69, D85, D106; amended by D191)

- **Decision:** the engine measures what each rule costs, into a *rule profile* its caller owns; the runtime keeps one per evaluation thread and application, and serves it on demand.
  - **Engine:** `RuleProfile` (`crates/engine/src/profile.rs`) holds, per op of phases 1, 2 and 5, its rule id (a chain's first), the evaluations and the nanoseconds. `Program::rule_profile()` builds one, which is the only allocation; `Program::profiled_transaction(connection, deadline, &mut profile)` lends it to a transaction, which adds to it, and rebuilds a profile made for another program first. `Program::transaction` is unchanged and lends none. `RuleProfile::{costs, add, reset}` read, sum and empty it.
  - **Clock:** the evaluator reads the clock before each op for the deadline (D85); that reading is reused, and the time between two readings is charged to the op that ran between them. The op that ends a phase, by its end, an interruption, the deadline or an error, runs to one more reading when the phase ends. Without a deadline, a profiled transaction reads the clock itself; an unprofiled one reads it no more than before. A removed op (`ctl:ruleRemove*`) and an op a `skipAfter` jumps over are not evaluations.
  - **Zero cost without a profile:** the phase loop is generic over a `Meter`; `()` does nothing, so a transaction lent no profile runs its own copy of the loop, with `eval_op` inlined into each copy as it was into the only one before.
  - **What a rule is charged:** what it cost in that transaction. A transformation the per-transaction cache already holds (D55) is charged to the first rule that needed it; the body processor, before the first op of phase 2, to none.
  - **Runtime:** with the profile on, each evaluation thread keeps a `RuleProfile` per application, built when the thread first evaluates with the application's program and dropped once a reload replaced that program: the costs start again from zero at each reload that changes the program. `Runtime::rule_costs()` gives a `RuleCosts` handle, which sums the threads' profiles of each active program when read, holding each thread's lock for the copy only.
  - **Config:** `metrics.rule_profile.endpoint` and `metrics.rule_profile.prometheus`, booleans, both off by default; either turns the profile on, both need `metrics.bind`. A change needs a restart.
  - **Endpoint:** `endpoint: true` serves `GET /debug/rules?application=<name>&top=<n>` on the ops port (D106): a JSON document `{"application", "sha256", "rules": [{"rule_id", "phase", "evaluations", "seconds", "mean_micros"}]}`, the `top` rules (default 20, at most 10,000) by total time, those never evaluated left out. A missing or repeated parameter, an unknown one or a bad `top` answer 400; an unknown application 404; the endpoint answers 404 when off. Only `application` is percent-decoded.
  - **Metrics:** `prometheus: true` adds two counters to `/metrics`, `foulwaf_rule_evaluation_seconds_total{application,rule_id}` and `foulwaf_rule_evaluations_total{application,rule_id}`, one series each per rule of each active program, rendered from the profiles at the scrape rather than through the `metrics` facade. A reload that changes the program resets them, which Prometheus reads as a counter reset.
- **Because:** tuning a CRS deployment and finding a pathological rule both need the cost of each rule on real traffic, which the phase histograms (D32) do not give. A plain profile the caller owns keeps `metrics` and `tracing` out of the engine (D32, D12), its state out of globals and its allocation off the request path (D7, D10). Reusing the deadline's reading keeps a profiled evaluation at one clock read per op, the cost D85 already accepted. One profile per thread needs no lock contention on the request path. The endpoint and the series are opt-in because the series multiply by the rules (several hundred per CRS application) and the endpoint discloses the rule set's hot spots.
- **Cost:** a profiled evaluation of `evaluate.clean_pl1` costs about 2 % more instructions under gungraun (D112) than an unprofiled one (2.5 % on aarch64, 2.3 % on CI's x86_64), and two clock reads per op without a deadline. An unprofiled evaluation runs the same steps as before, but its code is laid out anew: against `main` (4c586ac), the four `evaluate` benchmarks count -0.07 to +0.13 % instructions on aarch64 and 0.7 to 1.2 % more on CI''s x86_64. The per-op time includes what the cache shifted to it, so a rule's cost depends on the rules before it. Each thread's lock is held for a whole evaluation, so a read of `/debug/rules` or a scrape waits for the evaluations in progress. The profile lives in memory: a restart and a reload lose it.
- **Revisit when:** per-request rule costs are wanted in the audit line (`slowest_rules`, `docs/TODECIDE.md`), or the scrape's wait on the threads' locks shows in its latency.

## D191: The rule metrics in the protobuf exposition too (amends D160, D190)

- **Decision:**
  - **Protobuf (amends D190):** with `metrics.rule_profile.prometheus` on, a protobuf scrape of `/metrics` (D160) ends with two more length-delimited `MetricFamily` messages after the exporter''s, `foulwaf_rule_evaluation_seconds_total` and `foulwaf_rule_evaluations_total`, each of type `COUNTER` with its `help` and one `Metric` per rule, labelled `application` and `rule_id`, its `Counter.value` the double the text exposition prints. A text scrape is unchanged. Both are rendered from one `RuleMetrics` (`apps/spoa/src/exposition.rs`), built from `RuleCosts::all()` at the scrape, so the two expositions carry the same samples. A family with no rule is still sent; Prometheus skips an empty one (`v3.16.0:model/textparse/protobufparse.go:438-442`).
  - **Messages (amends D160):** the `prost` messages of client_model `v0.6.3:io/prometheus/client/metrics.proto` move from the tests into `apps/spoa/src/exposition.rs`, a module of the library, which gains `help` (tag 2), `Metric.counter` (tag 3, `Counter.value` tag 1) and the `COUNTER` type (0). The decoding helpers stay test-only, in `apps/spoa/src/scraped.rs`. `prost` with `derive` moves from the dev-dependencies of `apps/spoa` to its dependencies; the exporter''s `protobuf` feature already built `prost-derive` into the binary, so the lock is unchanged.
  - **Tests:** `exposition/tests.rs` for the text and the encoding, `app/tests.rs` for a scrape of each exposition from one runtime''s costs, with the profile on and off, and the e2e for a protobuf scrape of a running agent.
- **Because:** the deployment''s Prometheus asks for protobuf first, to get the native histograms (D160), and the exporter''s protobuf render leaves out what is appended to its text: the rule metrics would be invisible there. A concatenation of delimited messages is a valid exposition, so appending needs no change to the exporter. Deriving the messages, already written and checked against client_model by the tests, is shorter and less error-prone than encoding the tags by hand with `prost::encoding`, and adds no crate.
- **Cost:** a protobuf scrape with the rule metrics encodes several hundred more series per CRS application, as the text one prints them.
- **Revisit when:** the exporter can render series it does not record, or the rule metrics go through the `metrics` facade.
