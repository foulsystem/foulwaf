# The only entry point, for humans and CI (D27). Ported from speculaire `justfile` at 397c06bd (D24), cut to the
# recipes foulwaf has a use for.

set shell := ["bash", "-euo", "pipefail", "-c"]

# The `rust-version` of Cargo.toml, which `just msrv` checks with (D39).
msrv := `grep -m1 '^rust-version' Cargo.toml | cut -d'"' -f2`

# The pinned stable of rust-toolchain.toml.
channel := `grep -m1 '^channel' rust-toolchain.toml | cut -d'"' -f2`

# The `rust` images of `just musl` and `just gungraun` (D112), pinned by digest (`.github/AGENTS.md`). Renovate moves
# them in the pull request that moves the channel (`renovate.json5`): with another Rust in the image, rustup would
# download the channel's in the container, so both recipes refuse it.
alpine_image := "1.100.1-alpine@sha256:2f8c15e04967a212aa08ed42123f793030e0db65b3d5da840b54cc48ef4bd51b"

trixie_image := "1.100.1-slim-trixie@sha256:bdf548b9314415469f081d13981d641e7720fb716ca288af2006993cdf8fd819"

# The one pinned nightly (D72): cargo-fuzz and cargo-careful, which need `-Z` flags. Stable is pinned in
# rust-toolchain.toml. Speculaire's pin at 397c06bd.
nightly := "nightly-2026-11-17"

# RAPx builds on rustc internals: its own nightly, which moves with `rapx_rev`, by hand (D72). Speculaire's pins at
# 397c06bd: a commit of RAPx's main with its fix for async closures (safer-rust/RAPx#319).
rapx_nightly := "nightly-2026-10-26"
rapx_rev := "8d9d0a2f0389f48891b9e8bd3321a70a932e2e90"

# cargo-auditable, which `just musl` builds with (D138), bumped by hand: the shared Renovate preset reads no justfile.
cargo_auditable := "0.7.8"
# cargo-about, which `just musl` writes the licence texts with (D246), bumped by hand for the same reason.
cargo_about := "0.9.3"

# List recipes.
default:
    @just --list

# Everything the `check` job of `ci.yml` runs. Advisories stay out: a new advisory must not fail an unrelated pull
# request, so `advisories.yml` runs them on a schedule.
check: fmt-check licence-headers clippy shear test (conformance '--report' 'target/conformance-report.json') oracle fuzz-smoke (deny 'licenses' 'bans' 'sources') vet

# Format the code.
fmt:
    cargo fmt --all
    cargo fmt --manifest-path fuzz/Cargo.toml

# Fail on unformatted code.
fmt-check:
    cargo fmt --all --check
    cargo fmt --manifest-path fuzz/Cargo.toml --check

# Fail on a source file without the notice of the MPL-2.0 at its top (D262); third_party/ is not ours.
licence-headers:
    #!/usr/bin/env bash
    set -euo pipefail
    status=0
    while IFS= read -r -d '' file; do
        if [[ "$(head -n 4 "$file")" != *'If a copy of the MPL was not distributed with this'* ]]; then
            echo "$file: no licence notice: copy the one of another file"
            status=1
        fi
    done < <(git ls-files -z -- '*.rs' '*.go' '*.c' '*.h' '*.py' '*.sh' '*.nu' '*.jq' .cargo/mold-cc ':!third_party')
    exit "$status"

# Lint the workspace, with and without its features (D244), and the fuzz crate; every warning fails (D39).
clippy:
    cargo clippy --workspace --no-default-features --all-targets --locked -- -D warnings
    cargo clippy --workspace --all-features --all-targets --locked -- -D warnings
    cargo clippy --manifest-path fuzz/Cargo.toml --all-targets --locked -- -D warnings

# `just clippy`'s diagnostics for coding agents, one line each, `file:line:col lint message`; prints nothing when there
# is none (D241). Fails on any, and when cargo does, whose errors go to stderr. `--cap-lints warn`: a denied lint would
# stop the build of the crates that depend on the one it hits, and hide their diagnostics. Needs jq.
lint:
    #!/usr/bin/env bash
    set -euo pipefail
    json="$(mktemp)"
    trap 'rm -f "$json"' EXIT
    status=0
    for scope in --no-default-features --all-features --manifest-path=fuzz/Cargo.toml; do
        cargo clippy "$scope" --all-targets --locked --quiet --keep-going --message-format=json \
            -- --cap-lints warn >> "$json" || status=$?
    done
    # A path is relative to its workspace's root, or absolute for a crate outside it. A diagnostic without a place, such
    # as a linker's, gets its target's root file; rustc's closing counts are not diagnostics.
    found="$(jq -rs --arg root "$(pwd)/" '
        [.[] | select(.reason == "compiler-message")
            | (if .manifest_path | startswith($root + "fuzz/") then "fuzz/" else "" end) as $base
            | .target.src_path as $src
            | .message
            | select(.level != "failure-note" and (.message | test("^aborting due to |warnings? emitted$") | not))
            | (first(.spans[] | select(.is_primary)) // {file_name: $src, line_start: 1, column_start: 1}) as $at
            | [($at.file_name | if startswith("/") then ltrimstr($root) else $base + . end | gsub("[^/]+/\\.\\./"; "")),
                $at.line_start, $at.column_start, .code.code // .level, (.message | gsub("\\s+"; " "))]]
        | unique[] | "\(.[0]):\(.[1]):\(.[2]) \(.[3]) \(.[4])"' "$json")"
    if [[ -n "$found" ]]; then
        echo "$found"
        [[ $status -ne 0 ]] || status=1
    fi
    exit "$status"

# Fail on a dependency the workspace or the fuzz crate declares and does not use. Ported from speculaire `justfile` at
# 397c06bd (D24, D75).
shear:
    cargo shear --locked --deny-warnings
    cargo shear --locked --deny-warnings fuzz

# Run the tests of the workspace with every feature, then those of the agent and the runtime without (D244), under
# cargo-nextest (D75, settings in .config/nextest.toml). The workspace has no doctest, which nextest does not run.
test:
    cargo nextest run --workspace --all-features --locked
    cargo nextest run -p foulwaf-runtime -p foulwaf-spoa --no-default-features --locked

# Ported from speculaire `justfile` at 397c06bd (D24). The `coverage` job of `ci.yml` (rust-ci.yml, D94) runs `just cov
# --cobertura --output-path <file>`. Under 90 % of lines, the ruleset's minimum, it fails (D74).
# Line coverage of the workspace's tests: a summary, and the report the arguments ask for.
cov *report:
    #!/usr/bin/env bash
    set -euo pipefail
    # The pinned stable's own cargo and rustc first: llvm-tools belongs to that toolchain, and a cargo found earlier in
    # PATH (Homebrew's) runs a rustc without it.
    rustc="$(rustup which rustc)"
    export PATH="$(dirname "$rustc"):$PATH"
    cargo llvm-cov nextest --no-report --workspace --all-features --locked
    cargo llvm-cov report --summary-only --fail-under-lines 90
    if [[ -n "{{ report }}" ]]; then
        cargo llvm-cov report {{ report }}
    fi

# The property tests, each `mod properties` of a crate, with `cases` cases instead of the 256 of `check` (D73): the
# nightly run of fuzz.yml.
properties cases="65536":
    PROPTEST_CASES={{ cases }} cargo nextest run --profile properties --workspace --lib --locked properties::

# Run the CRS regression tests through the engine in process, and fail on a count below or above conformance/baseline.json
# (D21, D34, D52). `just conformance --report target/conformance-report.json` writes the JSON report;
# `--update-baseline` raises the baseline after a rise, and never lowers it. Release, because D21 budgets about 1 s once the engine does work.
conformance *args:
    cargo run --release --locked --quiet -p foulwaf-conformance -- {{ args }}

# Record a CPU profile of `just conformance`'s workload, CRS compiled and its regression tests evaluated (D195): the
# `profiling` profile, with frame pointers, under samply (macOS, Linux) or else perf (Linux), into target/profile.
# Arguments go to the conformance run. Open it with `samply load target/profile/conformance.json.gz` or
# `perf report -i target/profile/conformance.perf.data`.
[positional-arguments]
profile *args:
    #!/usr/bin/env bash
    set -euo pipefail
    RUSTFLAGS="-C force-frame-pointers=yes" cargo build --profile profiling --locked -p foulwaf-conformance
    bin=target/profiling/foulwaf-conformance
    mkdir -p target/profile
    if command -v samply > /dev/null; then
        samply record --save-only -o target/profile/conformance.json.gz -- "$bin" "$@"
    elif command -v perf > /dev/null; then
        perf record --call-graph fp -o target/profile/conformance.perf.data -- "$bin" "$@"
    else
        echo "profile: needs samply (cargo install --locked samply) or perf" >&2
        exit 1
    fi

# Replay the fuzz seeds on stable (D22): the files of `fuzz/seeds/`, every CRS configuration file for `seclang`, and
# the test databases of `crates/geoip` for the GeoIP targets.
fuzz-smoke:
    cargo test --manifest-path fuzz/Cargo.toml --lib --locked

# `cargo deny check`: advisories, bans, licenses, sources (deny.toml).
deny *checks:
    cargo deny check {{ checks }}

# Check the dependencies against the audits of `supply-chain/`: offline first, then, for a new release of a trusted
# publisher (D95), with the imports and crates.io's data fetched (D209).
vet:
    cargo vet --locked || cargo vet

# Record every unaudited dependency as an exemption, then drop the ones no longer needed.
vet-exempt:
    cargo vet regenerate exemptions
    cargo vet prune

# `cargo check` on the MSRV (D39).
msrv:
    rustup toolchain install {{ msrv }} --profile minimal
    cargo +{{ msrv }} check --workspace --all-features --all-targets --locked

# Validate the reference HAProxy config of `apps/spoa/haproxy/` with `haproxy -c` (D108), warnings included, in the
# pinned `haproxy:3.2` image: the pin is `HAPROXY_VERSION` of `.github/workflows/haproxy.yml`, which Renovate bumps and
# the CI job sets; locally the recipe reads it from there. Needs docker; a multi-arch digest pulls the host's variant.
haproxy-check:
    #!/usr/bin/env bash
    set -euo pipefail
    version="${HAPROXY_VERSION:-$(grep -m1 'HAPROXY_VERSION:' .github/workflows/haproxy.yml | cut -d'"' -f2)}"
    docker run --rm -v "$(pwd)/apps/spoa/haproxy:/usr/local/etc/haproxy:ro" "haproxy:${version}" \
        haproxy -dW -c -f /usr/local/etc/haproxy/haproxy.cfg

# Build and verify the release binary of a target, without the tests: release.yml's recipe (D138).
musl-build target: (musl target "build")

# Build, test and verify the static-PIE musl release binary of a target, in a `rust:<channel>-alpine` container on a
# runner (or a machine) of that architecture, as musl.md of rs-coding asks (D49), linked by mold through
# `.cargo/mold-cc` (D48). The workspace is mounted read-only at `/src`, which `.cargo/config.toml` remaps. The volumes
# foulwaf-registry and foulwaf-musl-<arch> keep the registry and the build. The recipe fails unless the binary is
# static-pie, has no INTERP and no NEEDED entry, uses mimalloc (D47), carries no path of the build machine, and runs.
# `cargo auditable` embeds the dependency list the release's SBOMs are read from (D138); the volume keeps the tool,
# under /target/tools. `mode` `build` skips the tests and the lint of foulwaf-spoa, for `just e2e` and
# `just musl-build`. The `profiling` profile
# builds it with its line tables, which go to foulwaf-spoa.debug, the debug info the release publishes beside the
# stripped binary, both with the same GNU build ID (D195). Beside them go the licence texts that the release and the
# image ship (D246).
# Build the binary into target/musl/<target>/foulwaf-spoa: just musl aarch64-unknown-linux-musl
musl target mode="test":
    #!/usr/bin/env bash
    set -euo pipefail
    if [[ "{{ target }}" != "{{ arch() }}-unknown-linux-musl" ]]; then
        echo "musl: a container runs the host architecture: use {{ arch() }}-unknown-linux-musl" >&2
        exit 1
    fi
    if [[ "{{ mode }}" != test && "{{ mode }}" != build ]]; then
        echo "musl: mode is test or build, not {{ mode }}" >&2
        exit 1
    fi
    mkdir -p "target/musl/{{ target }}"
    docker run --rm -v "$(pwd):/src:ro" -w /src -v "$(pwd)/target/musl/{{ target }}:/out" \
        -v foulwaf-registry:/usr/local/cargo/registry -v "foulwaf-musl-{{ arch() }}:/target" \
        -e CARGO_TARGET_DIR=/target -e CARGO_BUILD_TARGET="{{ target }}" -e RUSTUP_TOOLCHAIN="{{ channel }}" \
        -e SOURCE_DATE_EPOCH=0 -e MODE="{{ mode }}" -e CARGO_AUDITABLE="{{ cargo_auditable }}" \
        -e CARGO_ABOUT="{{ cargo_about }}" \
        "rust:{{ alpine_image }}" \
        sh -euc '
            [ "$RUST_VERSION" = "$RUSTUP_TOOLCHAIN" ] || { echo "musl: alpine_image has Rust $RUST_VERSION, not $RUSTUP_TOOLCHAIN" >&2; exit 1; }
            apk add --quiet --no-cache mold file binutils git
            # The runner uid owns the workspace and git runs as root here: without this, every
            # `git` call in the container (the CRS pin test) fails with "detected dubious ownership". From `/`: in a
            # worktree, whose `.git` points outside the mount, git run in `/src` fails before it reads the option.
            git -C / config --global --add safe.directory "*"
            if [ "$MODE" = test ]; then
                cargo test --workspace --locked
                # The musl-only code of the agent (D202) is not built on the host, where `just clippy` runs.
                rustup --quiet component add clippy
                cargo clippy -p foulwaf-spoa --all-targets --locked -- -D warnings
            fi
            cargo install --locked --quiet --root /target/tools "cargo-auditable@$CARGO_AUDITABLE"
            PATH="/target/tools/bin:$PATH" cargo auditable build --profile profiling --locked -p foulwaf-spoa
            bin=/out/foulwaf-spoa
            built="/target/$CARGO_BUILD_TARGET/profiling/foulwaf-spoa"
            objcopy --only-keep-debug --compress-debug-sections=zlib "$built" "$bin.debug"
            objcopy --strip-all "$built" "$bin"
            fail() { echo "musl: $1" >&2; exit 1; }
            build_id() { readelf -n "$1" | sed -n "s/.*Build ID: //p"; }
            [ -n "$(build_id "$bin")" ] || fail "no GNU build ID in the binary"
            [ "$(build_id "$bin")" = "$(build_id "$bin.debug")" ] || fail "the debug info has another build ID"
            readelf -S "$bin.debug" | grep -q "\.debug_line" || fail "no line table in the debug info"
            # Not `.debug_`: rustc puts a `.debug_gdb_scripts` of 34 bytes in the loaded image.
            if readelf -S "$bin" | grep -qE "\.debug_(info|line)"; then fail "debug info is in the binary"; fi
            file "$bin" | tee /dev/stderr | grep -q "static-pie linked" || fail "not static-pie"
            if readelf -d "$bin" | grep -q NEEDED; then fail "the binary has a NEEDED entry"; fi
            if readelf -l "$bin" | grep -q INTERP; then fail "the binary has an INTERP header"; fi
            readelf -S "$bin" | grep -q "\.dep-v0" || fail "no cargo-auditable list in the binary"
            strings "$bin" | grep -q mimalloc || fail "no mimalloc in the binary"
            # A path starts a string or follows a non-path byte: the embedded CRS data holds `usr/home/user/lighttpd`.
            if strings "$bin" | grep -qE "(^|[^[:alnum:]_./-])(/usr/local/cargo|/home/|/Users/)"; then
                fail "a build path is in the binary"
            fi
            "$bin" --version
            # The licence texts (D246): the crates, then what is no crate, then the standard library.
            cargo install --locked --quiet --features cli --root /target/tools "cargo-about@$CARGO_ABOUT"
            { sed -n "s/^allow = /accepted = /p" deny.toml; cat apps/spoa/about.toml; } > /tmp/about.toml
            # cargo-about reads the metadata of every platform: the build downloads the crates of its own alone.
            cargo fetch --locked --quiet
            texts=/out/THIRD-PARTY-LICENSES.txt
            /target/tools/bin/cargo-about generate --offline --locked --fail --target "$CARGO_BUILD_TARGET" \
                --config /tmp/about.toml --manifest-path apps/spoa/Cargo.toml --output-file "$texts" \
                apps/spoa/about.hbs 2> /tmp/about.log || { cat /tmp/about.log >&2; fail "cargo-about failed"; }
            # A `clarify` that no longer matches its file is only a warning.
            [ ! -s /tmp/about.log ] || { cat /tmp/about.log >&2; fail "cargo-about warned"; }
            self_contained="$(rustc --print sysroot)/lib/rustlib/$CARGO_BUILD_TARGET/lib/self-contained"
            strings "$self_contained/libc.a" | grep -qx "1\.2\.5" || fail "Rust links another musl than third_party/musl, 1.2.5"
            for text in musl/COPYRIGHT coraza/LICENSE go/LICENSE gjson/LICENSE; do
                [ -s "third_party/$text" ] || fail "third_party/$text is missing or empty"
                printf "\n%080d\n%s\n\n" 0 "$text" | tr 0 =
                cat "third_party/$text"
            done >> "$texts"
            # The template of a licence whose text cargo-about did not find. The appendix of Apache-2.0 has its own.
            if grep -nE "<(year|owner|copyright holders?)>|\[yyyy\]" "$texts" |
                grep -vE "^[0-9]+: *Copyright \[yyyy\] \[name of copyright owner\]$"; then
                fail "a licence text has an unfilled placeholder"
            fi
            cp "$(rustc --print sysroot)/share/doc/rust/COPYRIGHT-library.html" LICENSE NOTICE /out/
            for file in THIRD-PARTY-LICENSES.txt COPYRIGHT-library.html LICENSE NOTICE; do
                [ -s "/out/$file" ] || fail "$file is missing or empty"
            done
        '

# The HTTP check (D109): go-ftw sends CRS's request-side regression tests through HAProxy 3.2 to the agent and reads
# the verdicts from its audit log, in the composition of `e2e/compose.yaml`, after the musl build of the host's
# architecture. The images are the pins of `haproxy.yml` (HAProxy) and `e2e.yml` (go-ftw). The logs land in
# target/e2e. Arguments go to `ftw run`: just e2e --include '^(911100|920100|930100|932100|942100)-'
[positional-arguments]
e2e *args: (musl arch() + "-unknown-linux-musl" "build")
    #!/usr/bin/env bash
    set -euo pipefail
    # Exports $1, from the environment or from the workflow `$2` that pins it; fails if neither has it.
    pin() {
        local value="${!1:-}"
        if [[ -z "$value" ]]; then value="$(grep -m1 "$1:" "$2" | cut -d'"' -f2 || true)"; fi
        if [[ -z "$value" ]]; then echo "e2e: $1 is not set and not pinned in $2" >&2; exit 1; fi
        export "$1=$value"
    }
    pin HAPROXY_VERSION .github/workflows/haproxy.yml
    pin GO_FTW_VERSION .github/workflows/e2e.yml
    export E2E_USER="$(id -u):$(id -g)"
    out=target/e2e
    rm -rf "$out"
    mkdir -p "$out/logs"
    # go-ftw opens the log before the first line is written.
    : > "$out/logs/audit.log"; : > "$out/logs/enforce.log"; : > "$out/logs/optout.log"
    compose=(docker compose -f e2e/compose.yaml)
    trap '"${compose[@]}" logs --no-color agent haproxy agent-enforce haproxy-enforce agent-optout haproxy-optout agent-geo haproxy-geo > "$out/compose.log" 2>&1 || true
        "${compose[@]}" down --volumes --remove-orphans > /dev/null 2>&1 || true' EXIT
    "${compose[@]}" up --build --detach agent haproxy agent-enforce haproxy-enforce agent-optout haproxy-optout agent-geo haproxy-geo
    "${compose[@]}" run --rm ftw check --config /ftw.yml --dir /regression/tests
    start=$SECONDS
    status=0
    # The marker retries cover a slow first evaluation. No --overrides: CRS's own expectations apply (D109).
    "${compose[@]}" run --rm ftw run --config /ftw.yml --dir /regression/tests \
        --wait-for-host http://haproxy:8080/ \
        --wait-for-expect-status-code 200 --wait-for-timeout 60s --max-marker-retries 50 --read-timeout 10s \
        --show-failures-only "$@" 2>&1 | tee "$out/ftw.log" || status=$?
    echo "e2e: go-ftw ran for $((SECONDS - start)) s, exit $status"
    # The body guard (D224), through the same reference HAProxy config.
    url() { echo "http://127.0.0.1:$("${compose[@]}" port "$1" "${2:-8080}" | cut -d: -f2)"; }
    e2e/cut-body.sh "$(url haproxy)" "$(url haproxy-enforce)" "$(url haproxy-optout)" "$out/logs" | tee "$out/cut-body.log" || status=$?
    # The country the application reads (D249), for a client of the test database and one of no database; the headers
    # both send under its name, spelled with `-` and with `_`, do not reach it.
    for client in 89.160.20.112=SE 192.0.2.1=; do
        got="$(curl -s --max-time 15 -H "x-test-client: ${client%=*}" -H 'x-client-country: ZZ' -H 'X_Client_Country: ZZ' "$(url haproxy-geo 8081)")" || true
        if [[ "$got" == "country=${client#*=} forged= hits=0" ]]; then echo "ok    geo: $client"; else
            echo "FAIL  geo: $client: got '$got'"; status=1
        fi
    done
    exit "$status"

# What the CrowdSec source holds against what a real LAPI has active, at every release `crowdsec.yml` pins, or at those
# whose tag starts with an argument (D257): just crowdsec-diff v1.7
crowdsec-diff version="v":
    #!/usr/bin/env bash
    set -euo pipefail
    images="$(grep -oE '"{{ version }}[^"]*@sha256:[0-9a-f]{64}"' .github/workflows/crowdsec.yml | tr -d '"')"
    for image in $images; do e2e/crowdsec.sh diff "$image"; done

# The hub tests of the CrowdSec parser and scenario of `crowdsec/`, at the same releases (D258): just crowdsec-hub v1.8
crowdsec-hub version="v":
    #!/usr/bin/env bash
    set -euo pipefail
    images="$(grep -oE '"{{ version }}[^"]*@sha256:[0-9a-f]{64}"' .github/workflows/crowdsec.yml | tr -d '"')"
    e2e/crowdsec-hub.sh $images

# The bans of a real LAPI through HAProxy and the agent's musl build (D257), then the bans that CrowdSec makes from the
# agent's audit log (D258), at the newest of the same releases.
crowdsec-e2e version="v": (musl arch() + "-unknown-linux-musl" "build")
    #!/usr/bin/env bash
    set -euo pipefail
    images="$(grep -oE '"{{ version }}[^"]*@sha256:[0-9a-f]{64}"' .github/workflows/crowdsec.yml | tr -d '"')"
    e2e/crowdsec.sh http "$(tail -n1 <<< "$images")"
    e2e/crowdsec.sh loop "$(tail -n1 <<< "$images")"

# Build, vet and test the Go oracle (D22). Without Go it says so and succeeds locally, so `just check` still runs; with
# the `CI` environment variable set, a missing Go fails: CI never skips the oracle.
oracle:
    #!/usr/bin/env bash
    set -euo pipefail
    if ! command -v go > /dev/null; then
        echo "oracle: Go is not installed: the Go oracle and the parity tests are skipped (https://go.dev/dl/)" >&2
        [[ -z "${CI:-}" ]] || { echo "oracle: CI is set, so a missing Go fails" >&2; exit 1; }
        exit 0
    fi
    cd oracle
    go build ./...
    go vet ./...
    unformatted="$(gofmt -l .)"
    [[ -z "$unformatted" ]] || { echo "oracle: gofmt differs on: $unformatted" >&2; exit 1; }
    go test ./...

# The libinjection differential at full size (D11, D22): 2,000,000 mutations and the attack lines of `data/` of a
# libinjection v4.0.3 checkout, about 2.3 million inputs, 40 s. `just check` runs a sample of 100,000 mutations.
libinjection-full data:
    FOULWAF_LIBINJECTION_MUTATIONS=2000000 FOULWAF_LIBINJECTION_DATA={{ data }} cargo test --locked -p foulwaf-engine --test libinjection -- --nocapture

# The score-parity matrix at full size (D42, D67): every payload x every mutation x every placement, about 214,000
# requests, 10 minutes. `just check` runs one combination in 40.
score-full:
    FOULWAF_SCORE_SAMPLE=1 cargo test --locked -p foulwaf-engine --test score -- --nocapture

# Install the pinned toolchain of rust-toolchain.toml.
toolchains:
    rustup toolchain install

# Install the pinned nightly with the standard library sources, for `just fuzz` and `just careful` (D72).
nightly-toolchain:
    rustup toolchain install {{ nightly }} --profile minimal --component rust-src

# Fuzz one target with libFuzzer (D22, D72), in `fork` processes when given: just fuzz seclang 60
# The pinned nightly's cargo and rustc go first in PATH: cargo-fuzz needs `-Z` flags, and rustup's proxies would pick
# the stable of rust-toolchain.toml. The host's target is named: cargo-fuzz defaults to the one it was built for.
# libFuzzer writes to fuzz/corpus/<target>; fuzz/seeds/<target>, and for `seclang` the CRS rules, only seed it. The
# seeds of the GeoIP targets are the test databases of crates/geoip.
# Ported from speculaire `justfile` at 397c06bd (D24).
fuzz target seconds="300" fork="0": nightly-toolchain
    #!/usr/bin/env bash
    set -euo pipefail
    rustc="$(rustup which --toolchain {{ nightly }} rustc)"
    export PATH="$(dirname "$rustc"):$PATH"
    host="$(rustc -vV | sed -n 's/^host: //p')"
    cd fuzz
    mkdir -p "corpus/{{ target }}"
    case "{{ target }}" in
    geoip_*) seeds=(../crates/geoip/tests/fixtures/bad-data ../crates/geoip/tests/fixtures/test-data) ;;
    seclang) seeds=(seeds/seclang ../third_party/coreruleset/rules) ;;
    *) seeds=("seeds/{{ target }}") ;;
    esac
    cargo fuzz run --target "$host" {{ target }} "corpus/{{ target }}" "${seeds[@]}" \
        -- -max_total_time={{ seconds }} -fork={{ fork }}

# Shrink a target's corpus to the inputs that add coverage (libFuzzer's `-merge=1`).
fuzz-cmin target: nightly-toolchain
    #!/usr/bin/env bash
    set -euo pipefail
    rustc="$(rustup which --toolchain {{ nightly }} rustc)"
    export PATH="$(dirname "$rustc"):$PATH"
    host="$(rustc -vV | sed -n 's/^host: //p')"
    cd fuzz
    cargo fuzz cmin --target "$host" {{ target }} "corpus/{{ target }}"

# The workspace's tests on a standard library built with its debug assertions and UB checks, under AddressSanitizer
# (cargo-careful, pinned nightly, D72). On glibc Linux only: macOS cannot link the sanitized builds. Own target dir.
# `args` select the tests, as `careful.yml`'s shards do (`just careful -p foulwaf-engine --lib`).
# Ported from speculaire `justfile` at 397c06bd (D24).
[positional-arguments]
careful *args="--workspace": nightly-toolchain
    #!/usr/bin/env bash
    set -euo pipefail
    # The pinned nightly's own cargo and rustc first: cargo-careful builds the standard library with them. The host's
    # target is named: cargo-careful defaults to the one it was built for.
    rustc="$(rustup which --toolchain {{ nightly }} rustc)"
    export PATH="$(dirname "$rustc"):$PATH" CARGO_TARGET_DIR=target/careful
    host="$(rustc -vV | sed -n 's/^host: //p')"
    # No leak check: a leak is no memory error, and the threads still alive at exit would report.
    export ASAN_OPTIONS="${ASAN_OPTIONS:-detect_leaks=0}"
    cargo careful test --target "$host" -Zcareful-sanitizer=address --locked "$@"

# The runtime's pool and audit writer under Shuttle's randomised schedules (D72), in their own target directory:
# `--cfg shuttle` rebuilds every crate.
shuttle:
    RUSTFLAGS='--cfg shuttle' CARGO_TARGET_DIR=target/shuttle cargo test -p foulwaf-runtime --lib --locked schedules

# Kani's proofs (D72) of the engine's byte-level decoders. Needs `cargo install --locked kani-verifier@0.68.0` then
# `cargo kani setup`, whose bundle is Linux's only: the `kani` job of `deep.yml` runs it.
kani:
    cargo kani -p foulwaf-engine

# The conformance run and the runtime's CRS test under Valgrind's memcheck, failing on a definite leak or a memory
# error, then the conformance run under DHAT, whose profile lands in target/valgrind/dhat (D72). Linux only, needs
# valgrind. A release build that keeps its line tables, in its own target dir.
valgrind:
    #!/usr/bin/env bash
    set -euo pipefail
    export CARGO_TARGET_DIR=target/valgrind CARGO_PROFILE_RELEASE_DEBUG=line-tables-only CARGO_PROFILE_RELEASE_STRIP=none
    memcheck=(valgrind --leak-check=full --show-leak-kinds=definite --errors-for-leak-kinds=definite --error-exitcode=1)
    cargo build --release --locked -p foulwaf-conformance
    "${memcheck[@]}" target/valgrind/release/foulwaf-conformance
    test="$(cargo test --release --locked -p foulwaf-runtime --test crs --no-run --message-format=json \
        | jq -r 'select(.profile.test == true and .executable != null) | .executable')"
    "${memcheck[@]}" "$test"
    mkdir -p target/valgrind/dhat
    valgrind --tool=dhat --dhat-out-file=target/valgrind/dhat/conformance.json target/valgrind/release/foulwaf-conformance

# The instruction counts (Callgrind) and heap allocations (DHAT) of the benchmarks of conformance/benches/engine.rs and
# crates/runtime/benches/request.rs, under gungraun (D112, D205). Results in target/gungraun/results. Arguments go to gungraun:
# just gungraun --save-baseline=a
[positional-arguments]
gungraun *args:
    {{ just_executable() }} _gungraun . head "$@"

# The benchmarks of the tree at `base` (as `git archive` gives it, with its own pin of CRS, in target/gungraun/base),
# then of the checkout against them, and the table of the difference, in Markdown on stdout (D112). A `base` without
# the benchmarks gives the checkout's numbers alone. CI writes the table to the job's summary.
gungraun-diff base="origin/main":
    #!/usr/bin/env bash
    set -euo pipefail
    tree=target/gungraun/base crs=third_party/coreruleset
    rm -rf target/gungraun/results "$tree"
    mkdir -p "$tree/$crs"
    rev="$(git rev-parse --verify "{{ base }}^{commit}")"
    # `-m`: the files are newer than any build of an earlier base, which cargo would otherwise take as fresh.
    git archive "$rev" | tar -x -m -C "$tree"
    pin="$(git rev-parse "$rev:$crs")"
    git -C "$crs" cat-file -e "$pin^{commit}" 2>/dev/null || git -C "$crs" fetch --quiet --depth 1 origin "$pin"
    git -C "$crs" archive "$pin" | tar -x -m -C "$tree/$crs"
    baseline=
    if [[ -f "$tree/conformance/benches/engine.rs" || -f "$tree/crates/runtime/benches/request.rs" ]]; then
        {{ just_executable() }} _gungraun "$tree" base --save-baseline=base >&2
        baseline=--baseline=base
    fi
    {{ just_executable() }} _gungraun . head ${baseline:+"$baseline"} --save-summary=json >&2
    echo "| Benchmark | Instructions | Δ | Bytes allocated | Δ | Blocks allocated | Δ |"
    echo "| --- | ---: | ---: | ---: | ---: | ---: | ---: |"
    find target/gungraun/results -name summary.json | sort | xargs jq -r -f conformance/benches/diff.jq

# gungraun's run of the benchmarks of the tree at `tree`, in a `rust:<channel>-slim-trixie` container on Linux and
# macOS alike, with Valgrind from its image at `deep.yml`'s pin (D105) and gungraun-runner at the version of
# Cargo.lock. The volumes foulwaf-registry and foulwaf-gungraun-<arch>-<build> keep the registry and the build: a tree
# per `build`, since cargo tells a changed source by its time alone. Docker's seccomp profile refuses the
# `personality` call by which gungraun turns address randomisation off.
[positional-arguments]
_gungraun tree build *args:
    #!/usr/bin/env bash
    set -euo pipefail
    shift 2
    runner="$(grep -A1 '^name = "gungraun-runner"$' Cargo.lock | sed -n 's/^version = "\(.*\)"$/\1/p')"
    valgrind="$(grep -m1 'VALGRIND_VERSION:' .github/workflows/deep.yml | cut -d'"' -f2)"
    docker build --quiet --tag foulwaf-gungraun --build-arg RUST="{{ trixie_image }}" \
        --build-arg VALGRIND="$valgrind" --build-arg RUNNER="$runner" - >/dev/null <<'EOF'
    ARG RUST VALGRIND
    FROM ghcr.io/spnngl/images/valgrind:${VALGRIND} AS valgrind
    FROM rust:${RUST}
    ARG RUNNER
    RUN apt-get update && apt-get install -y --no-install-recommends libc6-dbg && rm -rf /var/lib/apt/lists/*
    COPY --from=valgrind /usr/bin/valgrind /usr/bin/vgdb /usr/bin/
    COPY --from=valgrind /usr/libexec/valgrind /usr/libexec/valgrind
    RUN cargo install --locked "gungraun-runner@${RUNNER}" && rm -rf /usr/local/cargo/registry
    EOF
    # package:bench:file. A tree without a benchmark, as a base from before it was added, runs the others.
    benches="foulwaf-conformance:engine:conformance/benches/engine.rs foulwaf-runtime:request:crates/runtime/benches/request.rs"
    mkdir -p target/gungraun/results
    docker run --rm --security-opt seccomp=unconfined -v "$(cd "{{ tree }}" && pwd):/src:ro" -w /src -v "$(pwd)/target/gungraun/results:/results" \
        -v foulwaf-registry:/usr/local/cargo/registry -v "foulwaf-gungraun-{{ arch() }}-{{ build }}:/target" \
        -e CARGO_TARGET_DIR=/target -e RUSTUP_TOOLCHAIN="{{ channel }}" -e GUNGRAUN_HOME=/results \
        foulwaf-gungraun bash -euc '[[ $RUST_VERSION == "$RUSTUP_TOOLCHAIN" ]] || { echo "gungraun: trixie_image has Rust $RUST_VERSION, not $RUSTUP_TOOLCHAIN" >&2; exit 1; }; for bench in $0; do IFS=: read -r package name file <<<"$bench"; [[ -f $file ]] || continue; cargo bench --locked -p "$package" --bench "$name" -- "${@}"; done' "$benches" "$@"

# Mutation testing (D72) in a worktree of HEAD at target/mutants/tree, so that the checkout stays free to edit; results
# in target/mutants/mutants.out. Arguments go to cargo-mutants: just mutants -f crates/engine/src/transform/mod.rs
# Ported from speculaire `justfile` at 397c06bd (D24).
[positional-arguments]
mutants *args:
    #!/usr/bin/env bash
    set -euo pipefail
    out="$(pwd)/target/mutants"
    build="${CARGO_TARGET_DIR:-$(pwd)/target}/mutants/target"
    tree="$out/tree"
    mkdir -p "$out"
    if ! mkdir "$out/lock" 2>/dev/null; then
        echo "another run holds $out/lock: wait for it, or remove the lock if none runs" >&2
        exit 1
    fi
    trap 'rmdir "$out/lock"' EXIT
    head="$(git rev-parse HEAD)"
    if [[ -e "$tree/.git" ]]; then
        git -C "$tree" checkout --quiet --force --detach "$head"
    else
        git worktree add --quiet --force --detach "$tree" "$head"
    fi
    # A worktree has no submodules: the CRS the build embeds is the checkout's.
    rm -rf "$tree/third_party/coreruleset"
    ln -s "$(pwd)/third_party/coreruleset" "$tree/third_party/coreruleset"
    cd "$tree"
    CARGO_TARGET_DIR="$build" cargo mutants --in-place --timeout 300 --output "$out" "$@"

# Mutation testing in two passes, of the mutants cargo-mutants' arguments choose (`--in-diff`, `--shard`, `-f`): each
# against its own package's tests, then those it missed or timed out on against the tests of every package that can
# reach them (D200). The counts of both passes go to target/mutants/outcomes.json. Exit 2 is missed mutants, 3 timeouts; with `--list`, only lists. Ported
# from speculaire `justfile` at 397c06bd (D24).
[positional-arguments]
mutants-twice *args:
    #!/usr/bin/env bash
    set -euo pipefail
    for arg; do
        if [ "$arg" = --list ]; then exec {{ just_executable() }} mutants "$@"; fi
    done
    out=target/mutants
    first="$out/mutants.out"
    # A diff without mutants leaves no `mutants.out`: none may be left from an earlier run.
    rm -rf "$first" "$out/outcomes.json"
    status=0
    {{ just_executable() }} mutants --test-workspace=false "$@" || status=$?
    case $status in
    0)
        if [ -d "$first" ]; then
            jq '{total_mutants, caught, missed, timeout, unviable}' "$first/outcomes.json" > "$out/outcomes.json"
        fi
        exit 0
        ;;
    2 | 3) ;;
    *) exit "$status" ;;
    esac
    # `--iterate` drops the previously caught mutants before `--shard` splits the rest, so the second pass marks every
    # mutant of the tree but the first pass's missed and timed-out ones as caught, and is given no filter. Names compare
    # without colours, which `CARGO_TERM_COLOR` would otherwise add.
    {{ just_executable() }} mutants --list --colors=never | { grep -vxF -f <(cat "$first/missed.txt" "$first/timeout.txt") || [ $? -eq 1 ]; } \
        > "$first/previously_caught.txt"
    # The packages whose tests run a missed or timed-out mutant's code (D200): its package, the members that link it
    # through normal or build dependencies, at any depth, and the members whose tests take one of those as a
    # dev-dependency (the engine's take the conformance crate and the oracle client).
    mutated=$(jq -c '[.outcomes[] | select(.summary == "MissedMutant" or .summary == "Timeout")
        | .scenario.Mutant.package] | unique' "$first/outcomes.json")
    tested=$(cargo metadata --format-version 1 --no-deps | jq -r --argjson mutated "$mutated" '
        [.packages[] | {name, deps: [.dependencies[] | select(.path) | {name, dev: (.kind == "dev")}]}] as $members
        | def linking($set): ($set + [$members[] | select(any(.deps[]; (.dev | not) and (.name | IN($set[])))) | .name]
            | unique) as $more | if $more == $set then $set else linking($more) end;
        linking($mutated) as $linking
        | $linking + [$members[] | select(any(.deps[]; .dev and (.name | IN($linking[])))) | .name] | unique | join(",")')
    echo "second pass tests: $tested"
    status=0
    {{ just_executable() }} mutants --iterate --test-package "$tested" || status=$?
    case $status in
    0 | 2 | 3) ;;
    *) exit "$status" ;;
    esac
    jq -s '.[0] as $a | .[1] as $b | {total_mutants: $a.total_mutants, caught: ($a.caught + $b.caught),
        missed: $b.missed, timeout: $b.timeout, unviable: ($a.unviable + $b.unviable)}' \
        "$out/mutants.out.old/outcomes.json" "$out/mutants.out/outcomes.json" > "$out/outcomes.json"
    exit "$status"

# Mutation testing of the code changed since the branch left `base` (`--in-diff`), in `mutants-twice`'s two passes.
# Ported from speculaire `justfile` at 397c06bd (D24).
[positional-arguments]
mutants-diff base="origin/main" *args:
    #!/usr/bin/env bash
    set -euo pipefail
    shift
    mkdir -p target/mutants
    git diff "{{ base }}...HEAD" > target/mutants/branch.diff
    {{ just_executable() }} mutants-twice --in-diff "$(pwd)/target/mutants/branch.diff" "$@"

# Install RAPx at `rapx_rev` and what it builds on: `rapx_nightly`'s rustc-dev, rust-src and llvm-tools, and Z3 (on
# macOS from Homebrew, `brew install z3`; on Linux, libz3-dev). Ported from speculaire `justfile` at 397c06bd (D24).
rapx-install:
    #!/usr/bin/env bash
    set -euo pipefail
    if command -v brew >/dev/null; then
        z3="$(brew --prefix z3)"
        export Z3_SYS_Z3_HEADER="$z3/include/z3.h" LIBRARY_PATH="$z3/lib${LIBRARY_PATH:+:$LIBRARY_PATH}"
    fi
    rustup toolchain install {{ rapx_nightly }} --profile minimal --component rustc-dev,rust-src,llvm-tools-preview
    rustc="$(rustup which --toolchain {{ rapx_nightly }} rustc)"
    RUSTC="$rustc" rustup run {{ rapx_nightly }} cargo install --git https://github.com/safer-rust/RAPx --rev {{ rapx_rev }} rapx --locked

# RAPx static analysis (D72), outside the gate: use-after-free, double free and leaks by default; `just rapx opt` for
# optimization hints. Own target dir: RAPx runs `cargo clean --workspace` before each analysis.
rapx *args="check -f -m":
    #!/usr/bin/env bash
    set -euo pipefail
    # The nightly's own cargo first in PATH: RAPx calls `cargo`, which `rustup run` leaves to another cargo ahead in
    # PATH, and the dependencies it builds don't load in RAPx's rustc.
    rustc="$(rustup which --toolchain {{ rapx_nightly }} rustc)"
    export PATH="$(dirname "$rustc"):$PATH"
    CARGO_TARGET_DIR=target/rapx RUSTC="$rustc" rustup run {{ rapx_nightly }} cargo rapx {{ args }}
