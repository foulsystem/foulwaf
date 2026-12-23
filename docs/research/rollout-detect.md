# Research: the detect-mode rollout

Status: measurements for D139. The verdicts and latency of the trial will be added here.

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
| the same body, 16 at a time | 2 | 210 req/s, about 60% of requests expired in the queue | peak 86–88 MiB, then about 74 MiB |

- **Memory grows with workers, not with requests.** After the same load, it settles near 250 MiB with 10 workers and
  near 74 MiB with 2. Repeated rounds left it at the same plateau, so this is the allocator keeping memory, not a
  leak.
- **The default `workers` is the available parallelism.** In a pod with no CPU limit, that is the node's CPU count.
  The sidecar should therefore set `workers` itself.
- **A request with many arguments is costly.** It takes about 21 ms of one CPU. Under detect mode's
  `timeout processing 100ms`, a burst of such requests expires in the queue and passes unchecked. This is
  D139's fail-open, and it is counted in `transactions_total{outcome="expired"}`.

**What the sidecar should get:**

- **`workers: 2`.**
- **Memory:** 64 Mi request, 256 Mi limit. That leaves headroom over the 88 MiB peak seen with two workers.
- **CPU:** 50m request and no limit. That covers 17.5 req/s of ordinary requests with room to spare.

## Reading detect mode from the metrics

The metrics follow coraza-spoa's (D84), whose `mode` is the SPOE message's `detect-only` flag
(`coraza-spoa 381ab07:internal/metrics.go:71-114`), so:

- **`mode`:** a request that fails before its transaction is counted gets `mode="enforce"`, even when the
  application runs under `DetectionOnly`.
- **`suspicious`:** it means a positive score that is still under the threshold, as in coraza-spoa. A request that
  would have been denied counts as `outcome="allow"`, `suspicious="false"`.
- **Would-deny requests:** count them through CRS's blocking rule instead, with
  `rule_matches_total{rule_id="949110"}`.
