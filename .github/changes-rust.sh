#!/usr/bin/env bash
# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.

# `rust=true` if this run needs the jobs that only Rust code can break, `rust=false` if not (D209), for GITHUB_OUTPUT.
# Always true but on a pull request, whose checkout is the merge commit and its parents: the first is the base.
# A path no pattern names counts as Rust.
set -euo pipefail

rust=true
if [ "$GITHUB_EVENT_NAME" = pull_request ]; then
    # A moved file counts at both paths.
    paths=$(git diff --name-only --no-renames HEAD^1 HEAD)
    rust=false
    while IFS= read -r path; do
        case "$path" in
        .github/changes-rust.sh | .github/workflows/careful.yml | .github/workflows/ci.yml) rust=true ;;
        # What `just check` covers, which always runs, or another workflow.
        *.md | .github/* | docs/* | fuzz/* | supply-chain/* | .betterleaksignore | .gitattributes | .gitignore | \
            LICENSE | NOTICE | deny.toml | renovate.json5 | rustfmt.toml | security-insights.yml) ;;
        *) rust=true ;;
        esac
    done <<< "$paths"
fi
echo "rust=$rust"
