#!/bin/sh
# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.

# D48's measurement: mold against lld on the musl target of the host, through `.cargo/mold-cc` with only `-fuse-ld`
# changed. Runs in the `rust:<channel>-alpine` image of `just musl`, on a copy of the workspace (the mount is
# read-only), one target directory per linker. Usage, from the workspace root:
#
#   docker run --rm -v "$(pwd):/src:ro" -v foulwaf-registry:/usr/local/cargo/registry -v foulwaf-linker:/target \
#       -e RUSTUP_TOOLCHAIN="$(just --evaluate channel)" "rust:$(just --evaluate channel)-alpine@<digest of just musl>" \
#       sh /src/docs/research/experiments/linker/bench.sh
set -eu

apk add --quiet --no-cache lld mold hyperfine git
git config --global --add safe.directory "*"

target="$(uname -m)-unknown-linux-musl"
linker_var="CARGO_TARGET_$(echo "$target" | tr 'a-z-' 'A-Z_')_LINKER"
export CARGO_BUILD_TARGET="$target"

mkdir -p /work
tar -C /src --exclude=./target --exclude=./fuzz/target -cf - . | tar -C /work -xf -
cd /work
for linker in lld mold; do
    sed "s/-fuse-ld=[a-z]*/-fuse-ld=$linker/" .cargo/mold-cc >"/work/$linker-cc"
    chmod +x "/work/$linker-cc"
done

packages="-p foulwaf-spoa -p foulwaf-conformance -p foulwaf-engine -p foulwaf-oracle-client -p foulwaf-crowdsec \
-p foulwaf-runtime"

# Each run of hyperfine sets the linker and the target directory from `{linker}`.
env_of='env '"$linker_var"'=/work/{linker}-cc CARGO_TARGET_DIR=/target/{linker}'

for linker in lld mold; do
    env "$linker_var=/work/$linker-cc" CARGO_TARGET_DIR="/target/$linker" cargo test --workspace --no-run --locked \
        --quiet
done

echo "## nproc $(nproc), $(mold --version), $(ld.lld --version)"

# What each measured command rebuilds, so that a run that compiles nothing does not pass for a fast link.
touch apps/spoa/src/main.rs
env "$linker_var=/work/lld-cc" CARGO_TARGET_DIR=/target/lld cargo build --locked -p foulwaf-spoa 2>&1 | grep Compiling
touch crates/engine/tests/api.rs
env "$linker_var=/work/lld-cc" CARGO_TARGET_DIR=/target/lld cargo test --locked --no-run -p foulwaf-engine --test api \
    2>&1 | grep Compiling
# shellcheck disable=SC2086
env CARGO_TARGET_DIR=/target/lld cargo clean $packages
env "$linker_var=/work/lld-cc" CARGO_TARGET_DIR=/target/lld cargo test --workspace --locked --no-run 2>&1 \
    | grep -c -e Compiling -e Executable

# 1. One binary relinked: the leaf crate's source touched, so only it compiles and links.
hyperfine --style basic --warmup 1 --runs 10 --parameter-list linker lld,mold \
    --prepare 'touch apps/spoa/src/main.rs' \
    "$env_of cargo build --locked --quiet -p foulwaf-spoa"

# 2. One test binary relinked: the engine's `api` test, the smallest of its integration tests to compile.
hyperfine --style basic --warmup 1 --runs 10 --parameter-list linker lld,mold \
    --prepare 'touch crates/engine/tests/api.rs' \
    "$env_of cargo test --locked --quiet --no-run -p foulwaf-engine --test api"

# 3. The full test build: the workspace's crates rebuilt, every test binary linked; the dependencies stay built.
# shellcheck disable=SC2086
hyperfine --style basic --runs 3 --parameter-list linker lld,mold \
    --prepare "$env_of cargo clean --quiet $packages" \
    "$env_of cargo test --workspace --locked --quiet --no-run"
