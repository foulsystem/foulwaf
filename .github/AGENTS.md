# .github

Conventions from spnngl/speculaire `.github/AGENTS.md` (D27).

- Shared workflows come from `spnngl/.github` at `@main`. Third-party actions are pinned by full SHA with a `# vX.Y.Z` comment, and images by digest.
- A tool version carries a `# renovate:` comment. The shared Renovate regex reads only `KEY: "version"` lines, so `taiki-e/install-action` takes `tool@${{ env.TOOL_VERSION }}` from a job `env`.
- Every workflow opens with a comment saying what it runs and when, sets `permissions: {}` and grants per job, and has a `concurrency` group that cancels only pull request runs. Every job running steps has `timeout-minutes`; every checkout has `persist-credentials: false`.
- `actionlint` and `zizmor` lint these files (`lint.yml`); run both locally before pushing.
- The workflows that need a Cargo workspace land with the first crate (D27).
