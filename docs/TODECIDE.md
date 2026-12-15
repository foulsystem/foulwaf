# To decide

Open questions, each with a proposed default. Once a question is answered, record the answer as a decision (`docs/decisions/README.md`) and delete the question.

## Linker

- **Question:** which linker Linux builds use: mold, as asked, or lld, as spnngl/speculaire does (D47's other settings follow speculaire).
- **Proposed default:** lld (rustc's own `rust-lld` is already the default on x86_64 Linux since Rust 1.90; speculaire points aarch64 and musl at lld through `.cargo/lld-cc`). Try mold once the workspace has its first crates and switch if it is 10% faster on both a one-binary relink and a full test build.
- **Why:** speculaire tried mold on 2026-12-13 and kept lld (`docs/research/checkers.md:41` there): mold relinked one test binary in 0.7–0.8 s against lld's 1.2–1.5 s, but relinking 68 binaries at once took 33.5 s against 23.8 s. mold links no Mach-O, so macOS builds keep Apple's linker either way. The linker does not change the release binary's speed, so this is about build time only. foulwaf will have far fewer binaries than speculaire, which favours mold.
