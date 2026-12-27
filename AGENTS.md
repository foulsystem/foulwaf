# foulwaf

Read [`ARCHITECTURE.md`](ARCHITECTURE.md) for the scope, the vocabulary, the layers and the flows. Before working in an area, read what [`REFERENCES.md`](REFERENCES.md) lists for it.

Before any task, read the decisions' index, `docs/decisions/README.md`, then the topic files the task touches. Record a new or changed decision in the same change as the code, in its topic file and in the index, following the index's rules. Open questions go to `docs/TODECIDE.md`.

`plan/` is local and git-ignored. Read `plan/PLAN.md` when it is present. Before finishing a task, move every decision, open question and measurement it holds to its decision, `docs/TODECIDE.md` or a research note.

## Rules

- Use the words in ARCHITECTURE.md § Vocabulary with exactly that meaning, in code, docs, logs and commits.
- Change a decision only through a new decision that amends or supersedes it, never by editing its body; give each parallel branch its own decision numbers (`docs/decisions/README.md`).
- Add a SecLang feature (directive, operator, action, variable) only when CRS, its exclusion mechanisms or `coraza.conf-recommended` use it, and any feature only through a decision (D2).
- Add an engine dependency only through a decision (D12).
- Write code against an oracle that already exists, in small increments, and name the tests each change makes pass (D28).
- Keep the engine free of I/O, threads, `unsafe` and panics (D10).
- Put proxy-specific code, wire contracts included, only in its `apps/<integration>` (D29).
- Keep the coraza-spoa wire contract unchanged (D15).
- A failure in the runtime or an integration answers that one request with `error` set and never stops the agent (D37, D40).
- Target only x86_64 and aarch64 Linux musl; Linux-only APIs need no fallback (D49).
- On the request path, borrow from the request buffer and allocate only when a transformation changes a value (D7, D10).
- Cite upstream behaviour with its version, path and line, in the forms REFERENCES.md gives.
- Give every parser of outside data a fuzz target (D22).
- Credit ported code as D24 says.
- Follow the Rust conventions of D39.
- Lint with `just lint`, which prints one line per diagnostic; run `just clippy` only for the full text of one (D241).
- State each fact once, in its home; elsewhere, link to it. Each `AGENTS.md` has a `CLAUDE.md` symlink beside it.
- Use Conventional Commit subjects (`type(scope)!: description`), through the `git-commit` skill where the harness has it.
