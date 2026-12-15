# Decisions: operations

How an integration binary is configured, reloaded, observed and audited. All of it lives in `foulwaf-runtime` (D29), so every integration behaves the same; the engine stays free of it (D10). Evidence: coraza-spoa at v0.9.1+15 (`config.go`, `main.go`, `internal/metrics.go`, `example/coraza-spoa.yaml`).

## D13: The audit log is JSON lines (amended by D31)

- **Decision:** the runtime's audit writer (D29) writes one JSON line per logged transaction: the integration's request id (HAProxy `unique-id` over SPOE), client, request line, matched rules (id, msg, data, tags, severity), anomaly scores and the verdict. The engine supplies the matched rules and scores in its verdict. `SecAuditEngine`, `SecAuditLogRelevantStatus` and `SecAuditLogParts` are honoured; the other `SecAuditLog*` directives are parsed and ignored with a warning. No ModSecurity native format.
- **Because:** the user asked for JSON; the native format is a subsystem of its own. Writing a file is I/O, which the engine never does (D10).
- **Revisit when:** a consumer needs another format.

## D30: One YAML file, a superset of coraza-spoa's (amended by D40, D41)

- **Decision:** the agent reads one YAML file, given by `--config`. It accepts coraza-spoa's keys with the same meaning:
  - `bind`, `log_level`, `log_format`;
  - `default_application`, and `applications[]` with `name` and `directives` (inline SecLang).

  The integration supplies the application name with each request (over SPOE, the `app` argument, D15). A request naming an unknown application uses `default_application`; without one, the request fails with `error` set. coraza-spoa keys that mean nothing here (`response_check`, `transaction_ttl_ms`, `log_file`, per-application `log_*`) are accepted with a warning. foulwaf's own keys sit at the top level: `workers`, `queue_size`, `queue_timeout` (D40), `audit_log`, `metrics.bind`, `reload.check_interval` (D31), `crowdsec` (D41, only with the `crowdsec` feature). Any other key is an error, and so is a value of the wrong type.

  The file is parsed into typed values at the boundary: `Config` deserialises through `#[serde(try_from = "RawConfig")]`, and `RawConfig` is `#[serde(deny_unknown_fields)]`, with each ignored coraza-spoa key declared as `Option<serde::de::IgnoredAny>` (present means warn). Fields are typed: `bind` as `Bind::{Unix(PathBuf), Tcp(SocketAddr)}`, `workers` and `queue_size` as `NonZeroUsize`, durations as `Duration`.

  `Include @coraza.conf-recommended`, `@crs-setup.conf.example` and `@owasp_crs/<file or glob>` resolve to copies of those files, at the CRS tag the conformance suite runs (D21), compiled into the binary. Any other `Include` path is read from disk, relative to the config file.
- **Because:** an existing coraza-spoa config then runs unchanged, which completes D15's drop-in story for the A/B test (D19). Rejecting unknown keys follows D2: a typo must fail at load, not silently disable something. The embedded CRS is exactly the one the conformance suite runs.
- **Cost:** about 1 MB of embedded rules and data files in the binary. A serde YAML dependency in the runtime (D44).
- **Revisit when:** a second integration needs settings of its own: they go under a key named after it, not at the top level.

## D31: Reload on SIGHUP, or when the content hash changes (amends D13)

- **Decision:** the runtime reloads when it receives SIGHUP. It can also poll: with `reload.check_interval` set (off by default), it recomputes the hash on that schedule and reloads when the hash changed.
  - **Hash:** SHA-256 (`sha2`, D39) over the config file and every file the load read, in load order, each as its length-prefixed path and length-prefixed contents. An embedded file enters as its path and a SHA-256 computed once at build time, so a poll never re-hashes it.
  - **Unchanged hash:** the reload is a no-op, logged.
  - **Changed hash:** a dedicated thread builds every application's program off the request path. If anything fails, the old programs stay and the error is logged and counted. On success they replace the old ones in one atomic swap, an `arc_swap::ArcSwap` (crate `arc-swap` 1.9.5). Transactions already running finish on the program they started with: each holds its own `Arc<Program>`.
  - **Settings that cannot change live** (`bind`, `workers`, `queue_size`, `metrics.bind`): a change is logged as needing a restart and ignored.
  - **Where the hash shows up:** startup and reload logs, the `foulwaf_ruleset_info` metric (D32) and every audit line (D13), so a verdict can be traced to the exact rules that produced it.
- **Because:** the user asked for a signal and a config SHA-256. SIGHUP rather than SIGUSR1, the user's suggestion:
  - coraza-spoa reloads on SIGHUP, so the operations tooling carries over (D15);
  - SIGUSR1 means "graceful stop" to HAProxy and "reopen logs" to nginx.

  Polling the hash covers Kubernetes ConfigMap updates without a file-watching dependency (D12's spirit; coraza-spoa needs fsnotify for this) and without a container that can send signals. Hashing the content rather than file timestamps survives ConfigMap symlink swaps, and makes an unchanged reload free.
- **Cost:** while a reload runs, memory briefly holds two sets of programs. A poll re-reads and hashes every file read from disk.
- **Revisit when:** reloads must be faster than a full recompile, or memory headroom cannot fit two sets of programs.

## D32: Metrics through `metrics`, logs through `tracing` (amended by D40, D41)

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
