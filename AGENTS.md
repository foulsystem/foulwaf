# foulwaf

A small, fast OWASP CRS v4-compatible WAF in Rust, run behind a proxy: HAProxy 3.2+ through an SPOE agent first, other proxies later. [`ARCHITECTURE.md`](ARCHITECTURE.md) holds the scope, the vocabulary, the flows and the layout. [`REFERENCES.md`](REFERENCES.md) lists the research notes and upstream code to read before working in each area.

Before any task, read the decisions' index, `docs/decisions/README.md`, then the topic files the task touches. Record a new or changed decision in the same change as the code, in its topic file and in the index, following the index's rules. Open questions go to `docs/TODECIDE.md`.

`plan/` is local and git-ignored. Read `plan/PLAN.md` when it is present. Anything worth keeping goes to `docs/` or to the files above.

## Rules

- Use the words in ARCHITECTURE.md § Vocabulary with exactly that meaning, in code, docs, logs and commits.
- Stay inside the CRS profile (D2). A feature CRS, its exclusion mechanisms or `coraza.conf-recommended` does not use is not added "for completeness"; it needs a decision first.
- Write code only against an oracle that already exists: the CRS regression suite, the Coraza differential, the C libinjection differential (D21, D22, D28). A change says which tests it makes pass.
- The engine does no I/O, spawns no threads and never panics on request data or rule files; no `unsafe` (D10, D12).
- Nothing proxy-specific goes in `foulwaf-engine` or `foulwaf-runtime`; a wire contract lives only in its `apps/<integration>` (D29).
- On the request path, borrow from the request buffer, reuse buffers and allocate only when a transformation changes a value (D7, D10).
- Cite upstream behaviour as file:line in a clone at a named version (REFERENCES.md).
- Every parser of outside data gets a fuzz target: SecLang, transformations, body processors, SPOP frames (D22).
- Code ported from another project starts with a comment naming the upstream file and tag, and the first port from a project adds its copyright to `NOTICE` (D24).
- Write agent-facing documents small and concise, with one source of truth per fact. Each `AGENTS.md` has a `CLAUDE.md` symlink beside it.
- Commit with the `git-commit` skill, using Conventional Commit subjects (`type(scope)!: description`).
