# foulwaf

Read [`ARCHITECTURE.md`](ARCHITECTURE.md) for the scope, the vocabulary, the layers and the flows. Before working in an area, read what [`REFERENCES.md`](REFERENCES.md) lists for it.

Before any task, read the decisions' index, `docs/decisions/README.md`, then the topic files the task touches. Record a new or changed decision in the same change as the code, in its topic file and in the index, following the index's rules. Open questions go to `docs/TODECIDE.md`.

`plan/` is local and git-ignored. Read `plan/PLAN.md` when it is present. Before finishing a task, move every decision, open question and measurement it holds to its decision, `docs/TODECIDE.md` or a research note.

## Rules

- Use the words in ARCHITECTURE.md § Vocabulary with exactly that meaning, in code, docs, logs and commits.
- Add a feature only when CRS, its exclusion mechanisms or `coraza.conf-recommended` use it, and only through a decision (D2).
- Write code against an oracle that already exists, in small increments, and name the tests each change makes pass (D28).
- Keep the engine free of I/O, threads, `unsafe` and panics (D10).
- Put proxy-specific code, wire contracts included, only in its `apps/<integration>` (D29).
- On the request path, borrow from the request buffer and allocate only when a transformation changes a value (D7, D10).
- Cite upstream behaviour as `project version:path:line` in a clone (REFERENCES.md).
- Give every parser of outside data a fuzz target (D22).
- Credit ported code as D24 says.
- Follow the Rust conventions of D39.
- State each fact once, in its home; elsewhere, link to it. Each `AGENTS.md` has a `CLAUDE.md` symlink beside it.
- Use Conventional Commit subjects (`type(scope)!: description`), through the `git-commit` skill where the harness has it.
