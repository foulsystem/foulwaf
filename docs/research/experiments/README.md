# Experiments

The throwaway programs behind the measurements in `docs/research/`. They are not part of the product, are not built by CI and are kept so the numbers can be reproduced. Each Cargo project has an empty `[workspace]` so it builds on its own.

| Path | Measures | Cited by |
|---|---|---|
| `crs_inventory.py` | SecLang features used by `rules/*.conf`; extracts the `@rx` patterns to `crs_rx.txt` | `crs-inventory.md` |
| `rxcheck/` | compiling every pattern with `regex::bytes`, and one match pass over a 3.8 KB payload | `regex.md` |
| `gorx/` | the same pass on Go `regexp` with Coraza's `(?sm)` prefix | `regex.md` |
| `linj/` | C libinjection against `barbacane-libinjection`: differential test and per-call speed | `libinjection.md` |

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
