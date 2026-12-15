# Decisions: operations

Index: `docs/decisions/README.md`. How an integration binary is configured, reloaded and observed. All of it lives in `foulwaf-runtime` (D29), so every integration behaves the same; the engine stays free of it (D12). Evidence: coraza-spoa at v0.9.1+15 (`config.go`, `main.go`, `internal/metrics.go`, `example/coraza-spoa.yaml`).

## D30: One YAML file, a superset of coraza-spoa's

- **Decision:** the agent reads one YAML file, given by `--config`. It accepts coraza-spoa's keys with the same meaning:
  - `bind`, `log_level`, `log_format`;
  - `default_application`, and `applications[]` with `name` and `directives` (inline SecLang).

  The integration supplies the application name with each request (over SPOE, the `app` argument, D15). A request naming an unknown application uses `default_application`; without one, the request fails with `error` set. coraza-spoa keys that mean nothing here (`response_check`, `transaction_ttl_ms`, `log_file`, per-application `log_*`) are accepted with a warning. foulwaf's own keys sit at the top level: `workers`, `queue_size`, `audit_log`, `metrics.bind`, `reload.check_interval` (D31). Any other key is an error, and so is a value of the wrong type.

  `Include @coraza.conf-recommended`, `@crs-setup.conf.example` and `@owasp_crs/<file or glob>` resolve to copies of those files, at the CRS tag the conformance suite runs (D21), compiled into the binary. Any other `Include` path is read from disk, relative to the config file.
- **Because:** an existing coraza-spoa config then runs unchanged, which completes D15's drop-in story for the A/B test (D19). Rejecting unknown keys follows D2: a typo must fail at load, not silently disable something. The embedded CRS is exactly the one the conformance suite runs.
- **Cost:** about 1 MB of embedded rules and data files in the binary. A serde YAML dependency in the runtime: `serde_yaml` is archived, so the crate is chosen when the runtime is written.
- **Revisit when:** a second integration needs settings of its own: they go under a key named after it, not at the top level.

## D31: Reload on SIGHUP, or when the content hash changes (amends D13)

- **Decision:** the runtime reloads when it receives SIGHUP. It can also poll: with `reload.check_interval` set (off by default), it recomputes the hash on that schedule and reloads when the hash changed.
  - **Hash:** SHA-256 over the config file and every file the load read, embedded ones included, each as path and contents, in load order.
  - **Unchanged hash:** the reload is a no-op, logged.
  - **Changed hash:** a dedicated thread builds every application's program off the request path. If anything fails, the old programs stay and the error is logged and counted. On success they replace the old ones in one atomic swap. Transactions already running finish on the program they started with: each holds its own `Arc<Program>`.
  - **Settings that cannot change live** (`bind`, `workers`, `queue_size`, `metrics.bind`): a change is logged as needing a restart and ignored.
  - **Where the hash shows up:** startup and reload logs, the `foulwaf_ruleset_info` metric (D32) and every audit line (D13), so a verdict can be traced to the exact rules that produced it.
- **Because:** the user asked for a signal and a config SHA-256. SIGHUP rather than SIGUSR1, the user's suggestion:
  - coraza-spoa reloads on SIGHUP, so the operations tooling carries over (D15);
  - SIGUSR1 means "graceful stop" to HAProxy and "reopen logs" to nginx.

  Polling the hash covers Kubernetes ConfigMap updates without a file-watching dependency (D12's spirit; coraza-spoa needs fsnotify for this) and without a container that can send signals. Hashing the content rather than file timestamps survives ConfigMap symlink swaps, and makes an unchanged reload free.
- **Cost:** while a reload runs, memory briefly holds two sets of programs. A poll re-reads every rule file, about 1 MB of SHA-256 per interval.
- **Revisit when:** reloads must be faster than a full recompile, or memory headroom cannot fit two sets of programs.

## D32: Metrics through `metrics`, logs through `tracing`

- **Decision:**
  - **Metrics:** `foulwaf-runtime` records through the `metrics` facade. Only the apps depend on an exporter, `metrics-exporter-prometheus`, served on `metrics.bind` (off when unset).
  - **Metric names:** coraza-spoa's names and labels, prefixed `foulwaf_` instead of `coraza_` (`requests_total`, `transactions_total{application,mode,outcome,suspicious}`, `rule_matches_total{application,rule_id,severity}`, `inbound_anomaly_score` with the same buckets, `handle_spoe_duration_seconds`, `ruleset_info`).
  - **Our own metrics:** `ruleset_info` gains a `sha256` label (D31). Added: `queue_depth`, `queue_rejected_total`, `evaluation_duration_seconds{application,phase}` (engine time only), `reload_total{result}` and `errors_total{kind}`.
  - **Logs:** the runtime and the apps log through `tracing`; only the apps depend on `tracing-subscriber`, with text or JSON output (`log_format`). Nothing is logged per request at info level or above; per-request spans exist at debug and trace.
  - **Audit log:** it stays its own JSON-lines writer (D13), not a `tracing` layer.
  - **Engine:** it depends on neither crate. The runtime measures time around it and reads the matched rules and scores from its verdict.
- **Because:**
  - The user chose `metrics` and `tracing`. Each is a facade: the exporter and the subscriber stay in the binaries, and the runtime remains usable in-process.
  - Matching coraza-spoa's names and labels makes the D19 A/B a single query (`{__name__=~"(coraza|foulwaf)_requests_total"}`). Our own prefix avoids a misleading `coraza_` in a product that is not Coraza.
  - The audit log is a data contract with a schema; a log-level filter must never drop it.
  - Keeping both crates out of the engine respects D12's dependency budget and keeps instrumentation off the per-rule hot path.
- **Revisit when:** tuning false positives needs per-rule evaluation traces like Coraza's debug log: add them to the engine behind a cargo feature, off by default.
