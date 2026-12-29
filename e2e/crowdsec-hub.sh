#!/usr/bin/env bash
# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.

# The hub tests of `crowdsec/` (D258), run by `cscli hubtest` of each CrowdSec image given, over the hub's own items at
# the commit REFERENCES.md pins. `just crowdsec-hub` calls it: e2e/crowdsec-hub.sh <version@digest>...
set -euo pipefail

commit=a9869b70d510fbf3b1421f05c8033cd98ee3efb2
hub=target/crowdsec-hub

if [[ $(git -C "$hub" rev-parse --verify --quiet HEAD 2> /dev/null) != "$commit" ]]; then
    rm -rf "$hub"
    git init --quiet "$hub"
    git -C "$hub" fetch --quiet --depth 1 https://github.com/crowdsecurity/hub "$commit"
    git -C "$hub" -c advice.detachedHead=false checkout --quiet FETCH_HEAD
fi
git -C "$hub" clean --quiet -ffdx
cp -R crowdsec/{.tests,parsers,scenarios,collections} "$hub/"

tests=()
for config in crowdsec/.tests/*/config.yaml; do
    tests+=("$(basename "$(dirname "$config")")")
done
for image in "$@"; do
    echo "== ${image%@*}"
    # The hub is mounted read-only and copied: `hubtest` writes its results in it.
    docker run --rm --volume "$PWD/$hub:/hub:ro" --entrypoint bash "crowdsecurity/crowdsec:$image" -euc '
        mkdir -p /etc/crowdsec
        cp -r /staging/etc/* /etc/
        cp -r /hub /tmp/hub
        cd /tmp/hub
        cscli hubtest run --clean "$@"' -- "${tests[@]}"
done
