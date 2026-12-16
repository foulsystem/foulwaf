# The only entry point, for humans and CI (D27). Ported from speculaire `justfile` at 397c06bd (D24), cut to the
# recipes foulwaf has a use for.

set shell := ["bash", "-euo", "pipefail", "-c"]

# The `rust-version` of Cargo.toml, which `just msrv` checks with (D39).
msrv := `grep -m1 '^rust-version' Cargo.toml | cut -d'"' -f2`

# The pinned stable of rust-toolchain.toml, and the tag of the `rust:<channel>-alpine` image `just musl` runs in.
channel := `grep -m1 '^channel' rust-toolchain.toml | cut -d'"' -f2`

# The digest of `rust:<channel>-alpine` (images are pinned by digest, `.github/AGENTS.md`). Bump it with
# rust-toolchain.toml: `docker buildx imagetools inspect rust:<channel>-alpine`.
alpine_digest := "sha256:2f8c15e04967a212aa08ed42123f793030e0db65b3d5da840b54cc48ef4bd51b"

# List recipes.
default:
    @just --list

# Everything `ci.yml`'s required job runs. Advisories stay out: a new advisory must not fail an unrelated pull
# request, so `advisories.yml` runs them on a schedule.
check: fmt-check clippy test (conformance '--report' 'target/conformance-report.json') oracle fuzz-smoke (deny 'licenses' 'bans' 'sources') vet

# Format the code.
fmt:
    cargo fmt --all
    cargo fmt --manifest-path fuzz/Cargo.toml

# Fail on unformatted code.
fmt-check:
    cargo fmt --all --check
    cargo fmt --manifest-path fuzz/Cargo.toml --check

# Lint the workspace and the fuzz crate; every warning fails (D39).
clippy:
    cargo clippy --workspace --all-targets --locked -- -D warnings
    cargo clippy --manifest-path fuzz/Cargo.toml --all-targets --locked -- -D warnings

# Run the tests of the workspace.
test:
    cargo test --workspace --locked

# Run the CRS regression tests through the engine in process, and fail on a count below or above conformance/baseline.json
# (D21, D34, D52). `just conformance --report target/conformance-report.json` writes the JSON report;
# `--update-baseline` raises the baseline after a rise, and never lowers it. Release, because D21 budgets about 1 s once the engine does work.
conformance *args:
    cargo run --release --locked --quiet -p foulwaf-conformance -- {{ args }}

# Replay the fuzz seeds on stable (D22): the files of `fuzz/seeds/` and, for `seclang`, every CRS configuration file.
fuzz-smoke:
    cargo test --manifest-path fuzz/Cargo.toml --lib --locked

# `cargo deny check`: advisories, bans, licenses, sources (deny.toml).
deny *checks:
    cargo deny check {{ checks }}

# Check the dependencies against the audits of `supply-chain/` (without --locked, cargo-vet fetches the imports).
vet:
    cargo vet

# Record every unaudited dependency as an exemption, then drop the ones no longer needed.
vet-exempt:
    cargo vet regenerate exemptions
    cargo vet prune

# `cargo check` on the MSRV (D39).
msrv:
    rustup toolchain install {{ msrv }} --profile minimal
    cargo +{{ msrv }} check --workspace --all-targets --locked

# Build, test and verify the static-PIE musl release binary of a target, in a `rust:<channel>-alpine` container on a
# runner (or a machine) of that architecture, as musl.md of rs-coding asks (D49); this also exercises the Alpine branch
# of `.cargo/lld-cc` (D48). The workspace is mounted read-only at `/src`, which `.cargo/config.toml` remaps. The
# volumes foulwaf-registry and foulwaf-musl-<arch> keep the registry and the build. The recipe fails unless the binary
# is static-pie, has no INTERP and no NEEDED entry, uses mimalloc (D47), carries no path of the build machine, and runs.
# cargo-auditable joins the build with release.yml (D27 stage 5).
# Build the binary into target/musl/<target>/foulwaf-spoa: just musl aarch64-unknown-linux-musl
musl target:
    #!/usr/bin/env bash
    set -euo pipefail
    if [[ "{{ target }}" != "{{ arch() }}-unknown-linux-musl" ]]; then
        echo "musl: a container runs the host architecture: use {{ arch() }}-unknown-linux-musl" >&2
        exit 1
    fi
    mkdir -p "target/musl/{{ target }}"
    docker run --rm -v "$(pwd):/src:ro" -w /src -v "$(pwd)/target/musl/{{ target }}:/out" \
        -v foulwaf-registry:/usr/local/cargo/registry -v "foulwaf-musl-{{ arch() }}:/target" \
        -e CARGO_TARGET_DIR=/target -e CARGO_BUILD_TARGET="{{ target }}" -e RUSTUP_TOOLCHAIN="{{ channel }}" \
        -e SOURCE_DATE_EPOCH=0 "rust:{{ channel }}-alpine@{{ alpine_digest }}" \
        sh -euc '
            apk add --quiet --no-cache lld file binutils git
            # The runner uid owns the workspace and git runs as root here: without this, every
            # `git` call in the container (the CRS pin test) fails with "detected dubious ownership".
            git config --global --add safe.directory "*"
            cargo test --workspace --locked
            cargo build --release --locked -p foulwaf-spoa
            bin=/out/foulwaf-spoa
            cp "/target/$CARGO_BUILD_TARGET/release/foulwaf-spoa" "$bin"
            fail() { echo "musl: $1" >&2; exit 1; }
            file "$bin" | tee /dev/stderr | grep -q "static-pie linked" || fail "not static-pie"
            if readelf -d "$bin" | grep -q NEEDED; then fail "the binary has a NEEDED entry"; fi
            if readelf -l "$bin" | grep -q INTERP; then fail "the binary has an INTERP header"; fi
            strings "$bin" | grep -q mimalloc || fail "no mimalloc in the binary"
            if strings "$bin" | grep -qE "/usr/local/cargo|/home/|/Users/"; then fail "a build path is in the binary"; fi
            "$bin" --version
        '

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
