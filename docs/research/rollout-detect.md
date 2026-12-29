# Research: the detect-mode rollout

Status: measurements for D139. The verdicts of the trial will be added here.

## Sizing the sidecar

The question is what requests and limits the foulwaf sidecar needs beside the first HAProxy release of D139, where at
most 17.5 req/s per pod arrive (the 30-day peak of 5-minute rates).

**Setup:** run on 2026-12-23 with `ghcr.io/foulsystem/foulwaf:v0.1.0` (arm64) behind `haproxy:3.2.29`, using the
reference config `apps/spoa/haproxy/`, in Docker Desktop's VM (10 CPUs). The agent's config is the rollout's:

```yaml
audit_log: /dev/stdout
applications:
  - name: main
    directives: |
      Include @coraza.conf-recommended
      SecRuleEngine DetectionOnly
      Include @crs-setup.conf.example
      Include @owasp_crs/*.conf
```

- **Memory:** read from `docker stats`, which reports the container's cgroup memory.
- **Load:** `ab`, plus go-ftw v2.8.0 `run --cloud`, which sends CRS's 5328 regression tests.
- **Start:** the CRS loads in about 120 ms, with one warning: the 149 rules of phase 3 or 4 never run.

| Load | `workers` | Throughput | Memory |
|---|---|---|---|
| idle, after start | 10 (default) / 2 | | 31 / 30 MiB |
| `GET /search?q=hello+world&page=2&lang=en`, 20k requests, 16 at a time | 10 | 7690 req/s | 54 MiB |
| go-ftw, the 5328 CRS tests | 10 / 2 | | 104 / 51 MiB |
| urlencoded body of 2000 arguments (about 30 KB), 16 at a time | 10 | 227 req/s, 10 CPUs busy | peak 257–304 MiB, then about 250 MiB |
| the same body, one at a time | 10 | 21 ms per request | |
| the same body, 16 at a time | 2 | 210 req/s, about 60% of requests expired in the queue (the then default `queue_timeout`, 50 ms) | peak 86–88 MiB, then about 74 MiB |

- **Memory grows with workers, not with requests.** After the same load, it settles near 250 MiB with 10 workers and
  near 74 MiB with 2. Repeated rounds left it at the same plateau, so this is the allocator keeping memory, not a
  leak.
- **The default `workers` is the available parallelism.** In a pod with no CPU limit, that is the node's CPU count.
  The sidecar should therefore set `workers` itself.
- **A request with many arguments is costly.** It takes about 21 ms of one CPU. Under detect mode's
  `timeout processing 100ms`, a burst of such requests waits for a worker past HAProxy's deadline and passes
  unchecked. This is D139's fail-open. It is counted in `transactions_total{outcome="expired"}` only when the job
  is dropped at dequeue, that is when `queue_timeout` is 100 ms or less (D206).

**What the sidecar should get:**

- **`workers: 2`.**
- **`queue_timeout: 50ms`.** The default is 200 ms since D206, which with the default `evaluation_timeout` of 50 ms
  is 250 ms, past detect mode's `timeout processing 100ms`: a job that waited 100 to 200 ms would be evaluated after
  HAProxy had passed the request, wasting a worker, and would not count as `expired`. 50 ms keeps D139's order
  (50 + 50 = 100 ms).
- **Memory:** 64 Mi request, 256 Mi limit. That leaves headroom over the 88 MiB peak seen with two workers.
- **CPU:** 50m request and no limit. That covers 17.5 req/s of ordinary requests with room to spare.

## Side by side with Coraza

The question is what foulwaf costs against Coraza on the same requests, under the same rules.

**Setup:** run on 2026-12-23. foulwaf is `ghcr.io/foulsystem/foulwaf:v0.1.0` (CRS v4.31.0) with `workers: 2`, as in
[Sizing the sidecar](#sizing-the-sidecar). Coraza is `ghcr.io/corazawaf/coraza-spoa:0.9.2` (Coraza v3.9.0, CRS v4.32.0),
with `SecAuditEngine Off` and `response_check: false`. Both get the same directives (`coraza.conf-recommended`,
`DetectionOnly`, `crs-setup.conf.example`, the CRS), and HAProxy sends every request to both agents.

- **Time:** each agent's `handle_spoe_duration_seconds` (sum over count). It is the time from receiving the frame to
  writing the ACK.
- **CPU:** the container's cgroup CPU time, divided by the requests.
- **Requests:**
  - `get-benign`: `GET /?page=1&sort=name&lang=en`.
  - `get-attack`: a `GET` with XSS and SQLi in two arguments.
  - `form-4k`: an urlencoded body of 4 arguments, 5.6 KB.
  - `json-14k`: a JSON body of 85 objects, about 600 arguments, 13 KB.
  - `json-100k`: the same body with 640 objects, 97 KB. `SecArgumentsLimit 1000` of `coraza.conf-recommended` stops
    both engines at 1000 arguments.

**In the staging pods** (two pods of D139's first release, amd64 nodes, `oha` at 20 req/s for 60 s per request type,
about 1210 requests each):

| Request | foulwaf time | Coraza time | foulwaf CPU | Coraza CPU |
|---|---|---|---|---|
| `get-benign` | 0.59 ms | 1.63 ms | 0.76 ms | 2.12 ms |
| `get-attack` | 0.77 ms | 2.46 ms | 0.99 ms | 3.07 ms |
| `form-4k` | 2.06 ms | 38.2 ms | 2.22 ms | 38.8 ms |
| `json-14k` | 17.9 ms | 196 ms | 17.6 ms | 203 ms |

**In a local copy of the pod** (Docker Desktop's VM, arm64, each container limited to 2 CPUs; `tune.bufsize 131072`;
the timeouts of both agents and of HAProxy raised to 10 s, so that nothing is cut):

| Request | foulwaf time | Coraza time | foulwaf CPU | Coraza CPU | Memory after, foulwaf / Coraza |
|---|---|---|---|---|---|
| `get-benign` | 0.15 ms | 0.49 ms | 0.21 ms | 0.60 ms | 35 / 67 MiB |
| `get-attack` | 0.17 ms | 0.78 ms | 0.23 ms | 0.87 ms | 37 / 70 MiB |
| `form-4k` | 1.15 ms | 20.9 ms | 1.25 ms | 21.2 ms | 40 / 71 MiB |
| `json-14k` | 9.75 ms | 127 ms | 9.89 ms | 132 ms | 45 / 80 MiB |
| `json-100k` | 16.9 ms | 234 ms | 17.1 ms | 243 ms | 44 / 99 MiB |

Throughput of one agent alone on its 2 CPUs, 32 connections for 20 s:

| Request | foulwaf | Coraza |
|---|---|---|
| `get-attack` | 8067 req/s, p99 28 ms | 2158 req/s, p99 54 ms |
| `form-4k` | 2051 req/s, p99 26 ms | 79 req/s, p99 779 ms |
| `json-14k` | 194 req/s, p99 205 ms | 15 req/s, p99 2995 ms |

- **foulwaf takes 3 to 4 times less time than Coraza on a `GET`, and 11 to 18 times less on a body.** The
  throughput of an agent on the same CPUs follows: 3.7 times on a `GET`, 13 to 26 times on a body.
- **foulwaf uses about half Coraza's memory**, and its memory grows less with the body.
- **A request takes 2 to 4 times longer on a staging node than in the local VM.**
- **The cost of a body grows with its arguments, not its bytes.** Locally, foulwaf spends about 17 µs per JSON
  argument: 9.75 ms for 600, 16.9 ms for 1000. That matches the 21 ms per 2000 urlencoded arguments of
  [Sizing the sidecar](#sizing-the-sidecar). `SecArgumentsLimit` caps a body at 1000 arguments, an estimated 35 ms
  on a staging node, under the agent's default `evaluation_timeout` of 50 ms.
- **Coraza misses the 100 ms `timeout processing` on bodies.** It takes 196 ms on average on a JSON body of 13 KB, so
  HAProxy logs most such requests with no reference verdict.

## Reading detect mode from the metrics

The metrics follow coraza-spoa's (D84), whose `mode` is the SPOE message's `detect-only` flag
(`coraza-spoa 381ab07:internal/metrics.go:71-114`), so:

- **`mode`:** a request that fails before its transaction is counted gets `mode="enforce"`, even when the
  application runs under `DetectionOnly`.
- **`suspicious`:** it means a positive score that is still under the threshold, as in coraza-spoa.
- **Would-be denials:** a request that the rules deny and `DetectionOnly` lets pass is `outcome="would_deny"` (D264).
  Their share of the requests, by application:

  ```promql
  sum by (application) (rate(foulwaf_transactions_total{outcome="would_deny"}[1h]))
    / sum by (application) (rate(foulwaf_transactions_total[1h]))
  ```

  An application with none yet has no result.
