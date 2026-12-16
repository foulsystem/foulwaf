# libinjection, vendored for the differential test (D11, D22)

C libinjection v4.0.3, commit `40946c5c6a0800a6d6c77d829635e66a6353a934` of https://github.com/libinjection/libinjection,
BSD-3-Clause (`COPYING`). It is built only into the Go oracle (`oracle/internal/clibinjection`), never into the engine
or an app.

- the nine library files of `src/` (`libinjection*.[ch]`), unchanged;
- `tests/*.txt`, the project's own test vectors (the `--INPUT--` blocks are corpus inputs of
  `crates/engine/tests/libinjection.rs`);
- not vendored: `data/*.txt`, 25 MB of attack lines. The full differential reads them from a checkout
  (`FOULWAF_LIBINJECTION_DATA`, see `docs/research/libinjection.md`).

To move to another tag, copy the same files from that tag, update the tag and commit above, and re-run
`just libinjection-full`.
