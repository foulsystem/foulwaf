# Experiments

The throwaway programs behind the measurements in `docs/research/`. They are not part of the product, are not built by CI and are kept so the numbers can be reproduced. Each Cargo project has an empty `[workspace]` so it builds on its own.

| Path | Measures | Cited by |
|---|---|---|
| `crs_inventory.py` | SecLang features used by `rules/*.conf`; extracts the `@rx` patterns to `crs_rx.txt` | `crs-inventory.md` |
| `rxcheck/` | compiling every pattern with `regex::bytes`, and one match pass over a 3.8 KB payload | `regex.md` |
| `gorx/` | the same pass on Go `regexp` with Coraza's `(?sm)` prefix | `regex.md` |
| `linj/` | C libinjection against `barbacane-libinjection`: differential test and per-call speed | `libinjection.md` |
| `n42-haproxy32/` | n42-gateway v0.17.0's generated config (Coraza enabled, external mode) under `haproxy -c` and a smoke test on HAProxy 3.0, 3.2 and 3.5; results kept in `out/` | `haproxy-2.8-n42.md`, `crowdsec.md`, `docs/decisions/conformance.md` (D23) |
| `linker/` | mold against lld: one binary, one test binary and the full test build, on the host's musl target | `linker.md` |
| `truncbody/` | Coraza's body processors on truncated bodies, at its own limit and fed as complete like coraza-spoa | `haproxy-spoe.md` |

## Regex

```sh
python3 crs_inventory.py ~/src/github.com/coreruleset/coreruleset   # writes crs_rx.txt
(cd rxcheck && cargo run --release)        # byte mode; U=1 for Unicode mode
(cd gorx && go run main.go)
```

## libinjection

```sh
cd linj
mkdir c   # libinjection v4.0.3: src/libinjection*.{c,h}
cp ~/src/github.com/libinjection/libinjection/src/libinjection*.[ch] c/
python3 corpus.py ~/src/github.com/coreruleset/coreruleset ~/src/github.com/libinjection/libinjection
MUT=2000000 cargo run --release            # differential test
BENCH=1 cargo run --release                # per-call speed
```

For the patched numbers, vendor the crate and apply `lookup_word_type.patch` (one case-insensitive binary search instead of an uppercase `String` per keyword lookup) to its root, then point the dependency at the vendored copy.

## Truncated bodies

```sh
cd truncbody   # needs the Coraza clone at ~/src/github.com/corazawaf/coraza (see go.mod)
go run .
```

## n42-gateway on HAProxy 3.2

```sh
n42-haproxy32/run.sh   # needs docker, kind, kubectl, go, openssl and the n42-gateway clone; IMAGES="haproxy:3.2" to narrow
```
