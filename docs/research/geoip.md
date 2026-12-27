# Research: GeoIP from MaxMind DB files

Status: decided in D234; the questions it leaves are in [`docs/TODECIDE.md`](../TODECIDE.md). Nothing is built: `crates/geoip` holds only the test databases.

Sources: the MaxMind DB specification and test data of `maxmind/MaxMind-DB` at `45a9156` (2026-12-25; cited as `spec:<line>` for `MaxMind-DB-spec.md`); the `maxminddb` crate at v0.34.1 (`cf5ba9e`, cited as `maxminddb:<path>:<line>`); cs-haproxy-spoa-bouncer at v0.4.1 (`f3a79a1`, cited as `v0.4.1:<path>:<line>`); coraza-spoa at `381ab07`; Coraza v3.9.0; HAProxy v3.2.0; `maxmind/geoipupdate` at `9d0009b` (v8.0.0+230); foulwaf at `168192c3`; the web pages named in [Where the files come from](#where-the-files-come-from), read on 2026-12-27; and the GeoLite2 files of 2026-12-25 (Country 3,417,708 bytes, ASN 9,097,526, City 50,345,157), downloaded for the measurements only. Every measurement is from 2026-12-27 on one machine (Apple M5, 10 cores, 24 GB, macOS 27.3.1; Docker 29.10.2, whose Linux VM runs kernel 7.0.14 on aarch64 with 10 CPUs and 8,124,452 kB), with throwaway programs that are not in the tree. Numbers marked *(inferred)* were not measured. [Read and not run](#read-and-not-run) lists what was only read.

The question: what does it take for the agent to look the client address up in the operator's `.mmdb` files, and put the country, the city and the AS in the audit record, in variables for HAProxy and in route conditions?

Short answer: a lookup in the three GeoLite2 files costs about half a microsecond and the files 61 MB of resident memory. The `maxminddb` crate reads them, refuses or bounds every hostile file of the oracle, and adds 1.9 % to the binary on aarch64 and 2.1 % on x86_64, with two crates. An own reader for exactly these fields is about 500 lines *(inferred)*. The note recommends the crate behind our own interface; the user has not chosen.

## What others do with a location

| Who | What it does | Source |
|---|---|---|
| crowdsec-spoa | Opens a City and an ASN database (`geoip2-golang/v2` v2.4.0). For every request, after the address's own decision, looks the City record up, sets one variable, `txn.crowdsec.isocode`, and applies a country-scoped decision when the address has none. `GetASN` is defined and the SPOA never calls it. | `v0.4.1:go.mod:14`; `internal/geo/root.go:98-123`, `:143`, `:163`, `:185-199`; `pkg/spoa/root.go:1200-1240` |
| coraza-spoa | Nothing: no code reads a location. Its systemd unit carries a commented `ReadOnlyPaths=/usr/share/GeoIP`. | `381ab07`: `git grep -i 'geo\|mmdb\|maxmind'` matches `README.md:134` and `contrib/coraza-spoa.service:285-286` only |
| Coraza | `@geoLookup` is a stub that always matches and fills nothing; the `GEO` collection waits for it. D2 keeps both out of the CRS profile: CRS uses neither. | `v3.9.0:internal/operators/geo_lookup.go:15`, `:31-33`; `internal/variables/variables.go:512` |
| HAProxy | Reads no `.mmdb` file: no source file of v3.2.0 names MaxMind or GeoIP. It maps an address to a value from a text file of ranges (`src,map_ip(<file>)`), which someone must build from the database and reload. The enterprise edition's modules were not looked at. | `v3.2.0:doc/configuration.txt:20542-20544`, `:23467`; `git grep -il 'maxmind\|mmdb\|geoip' v3.2.0` matches that file only |

crowdsec-spoa's country code is `country.iso_code`, else `registered_country.iso_code`, else `represented_country.iso_code` (`v0.4.1:internal/geo/root.go:185-199`), and its HAProxy config copies the variable to a header: `http-request set-header X-Crowdsec-IsoCode %[var(txn.crowdsec.isocode)] if { var(txn.crowdsec.isocode) -m found }` (`v0.4.1:config/haproxy.cfg:46`).

Why the agent does it: the audit record and the routes are the agent's, and a location that HAProxy computed would have to cross the wire contract as new arguments, which D15 keeps unchanged. HAProxy's map needs a converter and its own refresh for each database, and gives one value per map. Wiremind runs crowdsec-spoa today and reads its `isocode`; D41 replaces that bouncer, so its location goes with it unless the agent provides one.

## The format

One file holds three parts (`spec:36-64`, `:138-159`, `:302-312`): a binary search tree, a data section, and the metadata at the end.

- **Metadata.** It starts after the last occurrence of the 14 bytes `\xab\xcd\xefMaxMind.com` (`spec:42-47`), which is within the last 128 KiB of the file (`spec:49-50`). It is one map of the data format: `node_count` (`spec:68`), `record_size` (`:73`), `ip_version`, 4 or 6 (`:78`), `database_type` (`:83`), `languages` (`:92`), the format's version (`:100`, `:105`), `build_epoch` (`:110`) and `description` (`:115`). A key given twice makes the file invalid (`spec:58-61`).
- **Tree.** `node_count` nodes of two records each; a record is 24, 28 or 32 bits, big-endian, and a 28-bit pair shares its middle byte (`spec:161-189`). The tree takes `record_size * 2 / 8 * node_count` bytes (`spec:129-136`). A lookup starts at node 0 and reads one record per bit of the address, the left one for 0: a value under `node_count` is the next node, `node_count` itself means no data, and a larger one is a data record at `value - node_count - 16` in the data section (`spec:191-256`). Sixteen zero bytes separate the tree from the data (`spec:293-300`), so the values `node_count + 1` to `node_count + 15` are invalid (`spec:226-227`).
- **IPv4 in an IPv6 tree.** An IPv4 address is looked up as the low 32 bits under 96 zero bits (`spec:260-266`): a reader walks those 96 left records once at load and starts every IPv4 lookup from the node it reached. MaxMind's files alias `::ffff:0:0/96` and `2002::/16` to the IPv4 subtree (`spec:271-278`); Teredo cannot be aliased (`spec:283-291`). An IPv6 address has no record in an IPv4 tree.
- **Data.** Each value starts with a control byte: three bits of type, five of size (`spec:429-454`). The types are pointer, UTF-8 string, double, bytes, unsigned integers of 16, 32, 64 and 128 bits, signed 32, map, array, boolean and float (`spec:314-427`); a size of 29, 30 or 31 reads one, two or three more bytes, up to 16,843,036 (`spec:456-502`). A map's size counts pairs and its keys are strings (`spec:507-521`). A pointer is 11, 19, 27 or 32 bits of offset into the data section (`spec:523-549`) and must not point to another pointer (`spec:317-318`). Records share values through pointers: this is what makes City 50 MB and not several times that.

The tree is most of a file: 96 % of GeoLite2 Country (548,991 nodes of 6 bytes), 71 % of ASN (1,070,270 of 6) and 57 % of City (4,117,240 of 7), computed from the metadata the measurements below read.

### What a reader must bound

The file is the operator's, not the client's: a request chooses the address, so which record is read, and nothing of its contents. The risk is a file that is cut, corrupt, of another format, or served by a mirror someone else controls. D22 asks for a fuzz target all the same, and the spec has a section on it (§ Reader Resource Limits, `spec:551-680`). A reader must:

1. **Find the metadata in the last 128 KiB only** and refuse a file without the marker, with a repeated key, a missing key, a `record_size` other than 24, 28 and 32 or an `ip_version` other than 4 and 6.
2. **Check the tree against the file:** the tree's size, computed without overflow, plus the 16 bytes, must end at or before the metadata. `GeoIP2-City-Test-Invalid-Node-Count.mmdb` fails here.
3. **Walk at most one record per address bit.** A lookup then ends after 32 or 128 steps even in a tree with a cycle (`MaxMind-DB-test-broken-search-tree-24.mmdb`); the IPv4 start node is found the same way.
4. **Check every offset and length against the section** before reading: a record's offset, a pointer's target, a string's end, the fixed size of a double (8), a float (4) and an integer (at most its width). The file `GeoIP2-City-Test-Broken-Double-Format.mmdb` holds a double of size 5.
5. **Refuse a pointer to a pointer** (`spec:317-318`), which is also what a cycle of pointers needs.
6. **Bound the work of one record.** The spec names three ways (`spec:569-576`): memoise, decode into a destination that is finite and not recursive and skip what it does not name without following pointers, or count against a budget. And three limits for a reader that decodes any value: a depth of 512 (`spec:589-599`), 65,536 values (`spec:601-634`), and an expanded payload of a few megabytes (`spec:636-661`). A reader for fixed fields takes the second way: the depth is that of its own structure, a value it does not want is skipped by its length, and a pointer it does not want costs its own bytes. It still counts the entries it steps over, since a map may declare 16 million pairs.
7. **Fail, never return part of a record** (`spec:677-680`), and never panic.
8. **Bound what leaves it:** strings are checked as UTF-8, a latitude that is not a finite number is refused, the subdivisions kept are a fixed few (GeoLite2 City has at most two per record, measured over its 5,664,759 networks), and the texts are short by nature (the longest in the three files: AS organisation 93 bytes, city 66, time zone 30, postal code 10) and cut as D219 cuts a record's texts.

## The reader: the `maxminddb` crate or our own

### What the crate costs

Measured as [`docs/research/crowdsec.md` § What the HTTP client costs](crowdsec.md#what-the-http-client-costs-2026-12-27) measured `ureq`: on `168192c3` (foulwaf 0.4.0), `foulwaf-spoa` got a module that opens the files an environment variable names, looks an address up, decodes the crate's `geoip2::City` and `geoip2::Asn`, prints them and keeps the readers; `main` calls it behind a cargo feature, so nothing of it is stripped as dead code. Each binary was built as the release is (`justfile:160-215`), natively for aarch64 and under emulation for x86_64 on an arm64 host, and each printed the record of 81.2.69.142 from the three GeoLite2 files.

| Variant | aarch64 musl, bytes | over (a) | x86_64 musl, bytes | over (a) | `Cargo.lock` | Crates built | Unvetted |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| (a) `168192c3` | 7,543,672 | | 8,350,784 | | 263 | 163 | 0 |
| (b) `maxminddb` 0.34.1, default features | 7,690,592 | +146,920 (1.9 %) | 8,523,872 | +173,088 (2.1 %) | +2 | +2 | 2 |
| (c) (b) with its `mmap` feature | 7,693,096 | +149,424 (2.0 %) | 8,526,320 | +175,536 (2.1 %) | +3 | not counted | 3 |

- **Bytes** are the stripped binary's.
- **`Cargo.lock`** counts packages. (b) adds `maxminddb` and `ipnetwork` 0.21.1; the crate's other dependencies (`serde`, `memchr`, `thiserror`) are in the lock already. (c) adds `memmap2` 0.9.12.
- **Crates built** is what `cargo tree` lists for `foulwaf-spoa` and the aarch64 target, build dependencies included (165 and 167 for x86_64).
- **Unvetted** is what `cargo vet --locked` reports missing `safe-to-deploy`: each is an exemption to record (`just vet-exempt`, D95) or an audit to write.
- **Licences:** `maxminddb` is ISC (`maxminddb:Cargo.toml:10`), `ipnetwork` MIT or Apache-2.0. `cargo deny --all-features --locked check licenses bans sources` passes on (b) with `deny.toml` as it is, which already allows ISC.
- **D33:** the target is a binary at most half of coraza-spoa's, and D232 puts the agent at about 47 % of it. (b) leaves it at about 47.9 % on aarch64 and 48.0 % on x86_64; with `ureq` as well (D232, +4.0 %), at about 49.8 % and 49.9 %. All of it rests on D232's estimate: coraza-spoa's binary is not measured yet.

The commands, in `rust:1.100.1-alpine` (one container per architecture with `--platform`, the tree at `/src`, `mold file binutils git` added, `cargo-auditable` 0.7.8 installed):

```sh
export CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=/target RUSTUP_TOOLCHAIN=1.100.1 SOURCE_DATE_EPOCH=0
export CARGO_BUILD_TARGET="$(uname -m)-unknown-linux-musl"
cargo auditable build --profile profiling --locked -p foulwaf-spoa --features geo-probe
objcopy --strip-all "/target/$CARGO_BUILD_TARGET/profiling/foulwaf-spoa" foulwaf-spoa
stat -c %s foulwaf-spoa
grep -c '^name = ' Cargo.lock
cargo tree --locked -p foulwaf-spoa --features geo-probe --target "$CARGO_BUILD_TARGET" \
    -e normal,build --prefix none --format '{p}' | sed 's/ (.*//' | sort -u | wc -l
```

### What is in the crate

Read at v0.34.1 (`cf5ba9e`, 2026-12-22), cloned under `~/src/github.com/oschwald/maxminddb-rust`.

- **Size:** 10,364 lines in `src/`, tests included: the decoder 4,721, the reader 2,798, the typed GeoIP2 structures 871. `ipnetwork` is 2,281 lines.
- **`unsafe`:** the workspace denies it in our code; a dependency may hold some. With the default features the crate has three blocks, all in `src/decoder.rs`: two unchecked reads of the buffer after a bounds test (`maxminddb:src/decoder.rs:409`, `:431`) and one `from_utf8_unchecked` on bytes it has just found to be ASCII (`:794`). The `unsafe-str-decode` feature, which foulwaf would leave off, skips UTF-8 validation of every string. The `mmap` feature adds an `unsafe fn open_mmap` (`maxminddb:src/reader.rs:134`), which the caller must wrap in its own `unsafe` block, and `memmap2`. `ipnetwork` has none.
- **Limits:** the spec's three, as constants: depth 512, 65,536 values, 2 MiB of string and bytes payload (`maxminddb:src/decoder.rs:54`, `:60`, `:68`), and a depth of 128 for a value it skips (`:89`).
- **API:** `Reader::from_source(buf)` over any `AsRef<[u8]>` (`maxminddb:src/reader.rs:182`), `open_readfile` (`:155`), `lookup(address)` (`:292`), whose result decodes into any `serde` type, `metadata()` (`:241`) and `verify()` (`:778`), which checks the metadata, walks the whole tree and decodes every record it points to.
- **Fuzzing:** two targets, one for a value of the data section and one for a whole database, the latter also as edits of three test databases (`fuzz/fuzz_targets/decode.rs`, `reader.rs`). A workflow runs them on every push and pull request and for five minutes each on Mondays (`.github/workflows/fuzz.yml`). No OSS-Fuzz project was looked for.
- **Releases:** 13 tags in 2026, from v0.27.2 (2026-02-14) to v0.34.1 (2026-12-22): eight minor versions in thirteen months, each free to change the API under a 0.x version. One maintainer, Gregory J. Oschwald, who also maintains MaxMind's own readers. The crate needs Rust 1.77 (`maxminddb:Cargo.toml:13`), under the workspace's 1.100.

### What the crate does with the oracle

A throwaway program opened each of the 52 `.mmdb` files of `test-data/` and the 51 of `bad-data/` with the crate, ran `verify`, looked addresses up, decoded what it found and iterated every network. It ended with no panic, and no file took more than 5 ms.

| File | What the crate answers |
|---|---|
| `GeoIP2-City-Test-Invalid-Node-Count.mmdb` | refused at open: "the MaxMind DB file's search tree extends beyond the metadata section" |
| `GeoIP2-City-Test-Broken-Double-Format.mmdb` | opens; the record fails: "invalid database at offset 11129: double of size 5" |
| `MaxMind-DB-test-broken-pointers-24.mmdb` | opens; `verify` fails: "data pointer resolves to an invalid location"; 2 of 6 networks fail to decode |
| `MaxMind-DB-test-broken-search-tree-24.mmdb` | opens; `verify` fails: "search tree appears to have a cycle or invalid structure" |
| `MaxMind-DB-test-metadata-payload-limit.mmdb` | refused at open: "exceeded maximum size of data structure string and bytes values" |
| `MaxMind-DB-test-pointer-decoder-dos.mmdb` and `-ipv6` | the record is refused in 2.7 ms: "exceeded maximum number of data structure values" |
| `MaxMind-DB-test-payload-amplification-dos-string.mmdb` | refused in 0.6 ms: "exceeded maximum size of data structure string and bytes values" |
| `MaxMind-DB-test-decoder-value-limit.mmdb`, `-pointer-heavy` | decoded whole (131,071 bytes as JSON) in 1.7 ms and 3.1 ms; `-over` is refused |
| `MaxMind-DB-test-deep-nesting.mmdb`, `-deep-array-nesting` | refused: "exceeded maximum data structure depth" |
| `MaxMind-DB-test-oversized-array.mmdb`, `-oversized-map` | refused by the value limit |
| `bad-data/libmaxminddb/libmaxminddb-offset-integer-overflow.mmdb` | refused at open: "unexpected end of buffer" |
| `bad-data/maxminddb-golang/cyclic-data-structure.mmdb` | refused at open: "u16 of size 1" |

The times of the hostile records are with a destination that takes any value (`serde_json::Value`), natively on macOS. Decoded into a structure with named fields, the same records fail at once with a type error ("expected map, got type 11"), since each is an array: this is the spec's second way. `MaxMind-DB-no-ipv4-search-tree.mmdb` and `MaxMind-DB-string-value-entries.mmdb` hold strings where a record is expected and fail the same way ("expected map, got type 2").

### An own reader

Estimated for exactly the fields of [The fields](#the-fields-the-config-and-the-names), without tests *(inferred, nothing was written)*: the metadata, about 90 lines; the tree walk for the three record sizes and the IPv4 start node, 80; the data decoder (control byte, sizes, pointers, the scalar types, skipping), 150; the readers of a location record and of an AS record, 120; errors and the interface, 60. About 500 lines, no dependency, no `unsafe`, and 10 to 20 KB of binary *(inferred)*, which leaves D33's ratio at about 47.1 %.

It must bound everything [What a reader must bound](#what-a-reader-must-bound) lists, and it has no verifier unless one is written. Its oracle would be the test databases against their source JSON, the hostile files, and a differential fuzz target against the crate, which `fuzz/` can depend on because it is outside the workspace and the binary.

### Recommendation

The crate, pinned to an exact version, with its default features, behind `foulwaf-geoip`'s own interface (a `Database` with `open` and two typed lookups), so that the runtime never names `maxminddb` and an own reader can replace it without touching a caller.

- It costs 1.9 % and 2.1 % of the binary and two exemptions, against about 500 lines of parser to write, fuzz and keep.
- The hostile files are the hard part of this format, and the crate already refuses or bounds each of them; its author maintains MaxMind's readers and fuzzes it weekly.
- It decodes into our own structures: with one that holds only D234's fields, a City hit takes 473 ns against 712 ns with the crate's `geoip2::City` ([The time of a lookup](#the-time-of-a-lookup)), so foulwaf would not use the crate's typed structures.
- Against it: three `unsafe` blocks in a parser of an outside file, an API that moved eight times in thirteen months, and a binary budget that reaches 49.8 % with `ureq`, 0.2 point under D33's target, on an estimate.

The numbers do not force either choice, and the user has not made it: it is a question of `docs/TODECIDE.md`, with the crate as the default.

## Memory and time

### Resident memory

The agent of [What the crate costs](#what-the-crate-costs), variant (b), in the Docker VM (aarch64), with one application of `coraza.conf-recommended`, `crs-setup.conf.example` and the CRS, started with the files named and read from `/proc/<pid>/status` three seconds later, idle. Three runs; the values are the first run's and the runs agree within 0.3 MB, except "(b), no file", which read 30.0 to 32.9 MB.

| Agent | `VmRSS`, kB | `RssAnon`, kB | `RssFile`, kB | `VmHWM`, kB |
| --- | ---: | ---: | ---: | ---: |
| (a), no reader | 30,680 | 24,976 | 5,704 | 33,608 |
| (b), no file | 30,048 | 24,916 | 5,132 | 33,504 |
| (b), Country | 33,328 | 27,296 | 6,032 | 36,196 |
| (b), ASN | 38,812 | 32,780 | 6,032 | 41,548 |
| (b), City | 80,052 | 74,020 | 6,032 | 82,932 |
| (b), Country and ASN | 42,156 | 36,124 | 6,032 | 44,876 |
| (b), City and ASN | 88,224 | 82,192 | 6,032 | 91,116 |
| (b), Country, ASN and City | 91,452 | 85,420 | 6,032 | 94,416 |
| (c), the three files mapped, after one lookup in each | 41,824 | 24,852 | 16,972 | 44,956 |

A file read whole costs its size and nothing more: 61.4 MB for the three, on an agent of 30 MB. A deployment that configures a City and an ASN database, which is what D234's fields need, runs at 88 MB, three times the agent alone. D33's memory target is measured with one application and no database, so it does not move; a pod's memory request does. During a reload the old and the new copy of a file are both in memory until the swap: 50 MB more for City, for as long as the load takes.

### The time of a load

A separate program, in the same VM, on each file: the median of several runs.

| File | `database_type` | Built | Nodes | Record | `stat` | Read | Read and SHA-256 | Open with the crate | `verify` |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Country | `GeoLite2-Country` | 2026-12-22 | 548,991 | 24 | 412 ns | 1.2 ms | 2.0 ms | 1.1 ms | 7 ms |
| ASN | `GeoLite2-ASN` | 2026-12-24 | 1,070,270 | 24 | 407 ns | 3.1 ms | 5.1 ms | 2.4 ms | 20 ms |
| City | `GeoLite2-City` | 2026-12-22 | 4,117,240 | 28 | 403 ns | 20.7 ms | 33.3 ms | 17.9 ms | 179 ms |

The three are IPv6 trees. "Open" reads the file and decodes the metadata; `verify` is the crate's full check.

### The time of a lookup

The same program, each file read whole: the median of 7 runs of a million calls, in nanoseconds per call. "Tree" is the walk alone; "crate" decodes the crate's `geoip2::City` or `geoip2::Asn`; "own" decodes a structure that holds only D234's fields, borrowed from the file. The four fixed addresses are looked up again and again, so their caches are warm; the random ones are a million different addresses.

| File | Address | Tree | Crate | Own |
| --- | --- | ---: | ---: | ---: |
| Country | IPv4 hit, 81.2.69.142 | 13 | 348 | 198 |
| Country | IPv4 miss, 10.1.2.3 | 5 | 5 | 5 |
| Country | IPv6 hit, 2001:4860:4860::8888 | 48 | 390 | 242 |
| Country | IPv6 miss, fd00::1 | 5 | 5 | 5 |
| Country | random IPv4 (858,800 hits in 1,000,000) | 27 | 330 | 222 |
| Country | random IPv6 in 2000::/3 (1,008 hits) | 14 | 16 | 16 |
| ASN | IPv4 hit | 13 | 40 | 31 |
| ASN | IPv4 miss | 5 | 5 | 5 |
| ASN | IPv6 hit | 60 | 87 | 88 |
| ASN | IPv6 miss | 5 | 5 | 5 |
| ASN | random IPv4 (734,595 hits) | 33 | 64 | 63 |
| ASN | random IPv6 (410 hits) | 14 | 16 | 16 |
| City | IPv4 hit | 26 | 712 | 473 |
| City | IPv4 miss | 5 | 5 | 5 |
| City | IPv6 hit | 61 | 440 | 300 |
| City | IPv6 miss | 5 | 5 | 5 |
| City | random IPv4 (858,800 hits) | 52 | 633 | 456 |
| City | random IPv6 (1,008 hits) | 14 | 16 | 16 |

A request with a City and an ASN database pays about 0.5 µs for a hit in both (473 + 31 ns for the fixed IPv4 address, 456 + 63 ns for a random one), and about 10 ns when neither has the address. Decoding is nine tenths of a hit: the names in eight languages that a record carries are skipped, not read, and the walk is 26 to 61 ns. Mapped files gave the same times within the noise (City, random IPv4: 43, 608 and 413 ns).

### mmap

Mapping the file needs `unsafe`: a mapped file that another process truncates or rewrites in place is undefined behaviour for a safe slice, and a read past the new end kills the agent with `SIGBUS`. The crate says so (`maxminddb:src/reader.rs:120-121`) and makes `open_mmap` an `unsafe fn`. foulwaf would need one `unsafe` block, in `crates/geoip`, with the workspace's `unsafe_code = "deny"` lifted for that item through a decision, and the rule that a file is only ever replaced by a rename, which `geoipupdate` follows (`geoipupdate 9d0009b:internal/geoipupdate/database/local_file_writer.go:216-224`) and which nothing can check.

What it buys, measured: the agent with the three files mapped is at 41.8 MB after one lookup in each, against 91.5 MB read whole, and a reload does not hold two copies. The saving is not all real: the mapped pages become resident as lookups touch them (a process that mapped City went from 6.5 MB to 43.4 MB after two million random lookups), they are file pages the kernel may drop and read again from the disk on the request path, and a container's memory accounting counts them while they are resident.

It is not worth it now: 50 MB is the price of City, a deployment that wants countries only pays 3.4 MB, and the `unsafe` would be the agent's first. It is a question of `docs/TODECIDE.md`.

## Reload

**crowdsec-spoa** checks every minute: a ticker (`v0.4.1:internal/geo/root.go:207`) calls `os.Stat` on each file and reloads both readers, under a write lock, when a file's modification time is after the one it recorded (`:242-270`).

**D31's check** re-reads every input of the load from disk and hashes it (`crates/runtime/src/loader.rs:340-359`), on SIGHUP and, when `reload.check_interval` is set, on the `foulwaf-reload` thread at that interval (`crates/runtime/src/runtime.rs:516-526`); the interval is unset by default (`crates/runtime/src/config.rs:463-464`). A database that entered the hash as a list's `file` source does (D81) would be read whole into a fresh buffer and hashed at each check: 33.3 ms and 50 MB of transient memory for City, 5.1 ms for ASN, 2.0 ms for Country ([The time of a load](#the-time-of-a-load)). And a changed database would change the content hash: every application would be compiled again, and the `sha256` of every audit record, which names the rules, would move each time MaxMind publishes.

| How a change is noticed | Cost of one check, City | What it misses |
|---|---|---|
| Content hash, as a `file` source (D31, D81) | 33.3 ms, 50 MB transient; a change rebuilds every program and moves the audit `sha256` | nothing |
| Size, modification time and inode, by `stat` | 0.4 µs | a file rewritten in place to the same size within the clock's resolution |
| Only on SIGHUP | none | every change nobody signals; a sidecar cannot signal the agent's container without a shared process namespace |

The proposal, in D234: the databases stay out of the content hash. On SIGHUP and every `geo.check_interval` (default one minute, crowdsec-spoa's period), the runtime calls `stat` on each configured file and loads again the one whose size, modification time or inode differs from those of the last successful load. `geoipupdate` writes a temporary file, syncs it and renames it over the old one (`geoipupdate 9d0009b:internal/geoipupdate/database/local_file_writer.go:20`, `:216-224`), so the inode changes and the path never holds half a file. A load reads the file whole, checks it, and swaps it in (`arc-swap`, as D31 and D81 do); a failed load keeps the database in use, is logged and counted, and is tried again at the next check. Whether the default is a minute, D31's interval or SIGHUP alone is a question of `docs/TODECIDE.md`.

## Where the files come from

foulwaf reads a path and ships no database. What the operator may put there:

| Database | Licence | Account | Schema | Notes |
|---|---|---|---|---|
| MaxMind GeoLite2 Country, City, ASN | GeoLite End User License Agreement; the copyrightable parts under CC BY-SA 4.0 | free account and licence key; 30 downloads a day | the one D234's fields are named from | see the clauses below |
| DB-IP Lite: country, city, ASN | CC BY 4.0, with attribution and, for a web application, a link back | none: a dated URL | GeoLite2's key names (`country.iso_code`, `continent.code`; `autonomous_system_number`, `autonomous_system_organization`), read from the country and ASN files of December 2026; no `registered_country`; City Lite has no postal code, accuracy radius or time zone | updated monthly |
| IPinfo Lite | CC BY-SA 4.0, with a link to IPinfo | free account and token | its own, flat: `country_code`, `continent_code`, `asn` as the string `AS13335`, `as_name`, read from its sample file | every field of D234 would be absent |

**GeoLite2's terms**, from <https://www.maxmind.com/en/geolite/eula> ("Updated on: February 12, 2026"; read 2026-12-27):

- **Attribution** (§ 3): "to the extent the Services contain any copyrightable elements those copyrightable elements are governed by the Creative Commons License. You must provide attribution of your use to MaxMind (an example of attribution: "This product includes GeoLite Data created by MaxMind, available from https://www.maxmind.com."" The licence is the Creative Commons Attribution-ShareAlike 4.0 International License (§ 1). The same section grants "a non-exclusive, non-transferable limited license to access and use the Services for your own internal business purposes".
- **Redistribution** (§ 6): "Except as explicitly permitted by the Creative Commons License, you will not disclose the Services to any third party without notifying MaxMind of the anticipated disclosure and obtaining MaxMind's prior written consent to the disclosure. To the extent you disclose the Services to a third party as permitted by this Agreement, you will impose upon the third party the same or substantially similar contractual duties imposed on you".
- **How long an old file may be kept** (§ 6): "you agree to promptly use the updated version of the GeoLite Databases. You shall cease use of and destroy (i) any old versions of the Services within thirty (30) days following the release of the updated GeoLite Databases". MaxMind's page says the same in its words: "you must delete GeoLite databases within 30 days of a new release" (<https://dev.maxmind.com/geoip/geolite2-free-geolocation-data/>).

So an operator needs an account, must refresh the files at least monthly, and must credit MaxMind where the data shows. foulwaf must not ship the files in its image or its repository, and does not: the oracle uses MaxMind's test databases, which are Apache-2.0 or MIT ([The oracle](#the-oracle-d28)). What "attribution" asks of an operator whose audit log and HAProxy headers carry a country code is for the operator to read with MaxMind's terms; this note does not answer it.

**`P3TERX/GeoLite.mmdb`** republishes the three GeoLite2 files daily as release assets of a GitHub repository. The repository has no licence file (GitHub's API reports `license: null`) and its tree is a `README.md` and a workflow. It carries neither the attribution nor the duties § 6 asks a discloser to pass on, and nothing says MaxMind consented. It was used here once, into a temporary directory, to measure; it is not a source to document or to build a deployment on, and its files are nobody's to vouch for.

**In Kubernetes**, without building any of it:

- **A sidecar with `geoipupdate`** and an `emptyDir` shared with the agent: MaxMind's image takes `GEOIPUPDATE_ACCOUNT_ID`, `GEOIPUPDATE_LICENSE_KEY`, `GEOIPUPDATE_EDITION_IDS` and `GEOIPUPDATE_FREQUENCY`, the hours between two runs (`geoipupdate 9d0009b:doc/docker.md:17-48`), and replaces a file by a rename. The agent starts before the first download unless the same image runs once as an init container; every pod downloads on its own, against the 30 downloads a day.
- **An init container alone:** one download per pod start. A pod that lives more than 30 days breaks the EULA's clause.
- **An image volume:** a job builds an image that holds the files, and the pod mounts it read-only. A new database is a new image and a new pod, so the agent needs no reload. Image volumes are a recent Kubernetes feature (KEP-4639: beta in v1.33, stable in v1.36 by what a search returned; not read at the source and not tried), and an image that holds GeoLite2 files must stay private (§ 6).
- **A `ConfigMap`** cannot hold a database: its limit is 1 MiB.

## The fields, the config and the names

A proposal, recorded in D234; none of it is built.

**The fields.** A GeoLite2 City record carries these keys (counted in `GeoLite2-City-Test.json`, 242 records; a Country record carries the first four groups):

| Key of the record | Kept as | Why, or why not |
|---|---|---|
| `continent.code` | `continent` | two letters |
| `country.iso_code` | `country` | ISO 3166-1 alpha-2; where MaxMind places the address |
| `registered_country.iso_code` | `registered_country` | where the block is registered; it differs from `country` in 41.2 % of GeoLite2 Country's networks |
| `subdivisions[].iso_code` | `subdivisions` | ISO 3166-2 without the country, largest first; at most two in GeoLite2 City |
| `city.names.en` | `city` | the English name |
| `postal.code` | `postal_code` | |
| `location.latitude`, `location.longitude` | `latitude`, `longitude` | degrees |
| `location.accuracy_radius` | `accuracy_radius` | kilometres |
| `location.time_zone` | `time_zone` | IANA name |
| `autonomous_system_number` (ASN database) | `asn` | |
| `autonomous_system_organization` (ASN database) | `as_org` | absent from 202 of the 720 test records |
| `*.geoname_id` | left out | an identifier of another database |
| `*.names.<language>` other than `city.names.en` | left out | the code names a continent, a country and a subdivision |
| `country.is_in_european_union` | left out | follows from the country |
| `represented_country.*` | left out | 66 of GeoLite2 Country's 1,081,546 networks (military bases) |
| `location.metro_code` | left out | 3 of the 242 test records; United States only |
| `traits.*` and the other keys of paid databases | left out | not in GeoLite2 |

`country` has no fallback. crowdsec-spoa falls back to `registered_country`, then `represented_country`; in GeoLite2 Country that changes the answer for 1,543 networks, which have a registered country and no country, and it would make a route's `country` condition match on where a block was registered. Both codes are in the record, so a reader of the log can apply the fallback. Whether the `country` condition should is a question of `docs/TODECIDE.md`.

**The config.** A top-level key beside `routes:` and `lists:` (D30, D77, D81):

```yaml
geo:
  location: /var/lib/GeoIP/GeoLite2-City.mmdb   # a City or a Country database
  asn: /var/lib/GeoIP/GeoLite2-ASN.mmdb
  check_interval: 1m
```

Each path is optional, and the key names what the file is for, not its `database_type`: DB-IP's compatible files have other type strings (`DBIP-Country-Lite`, `DBIP-ASN-Lite (compat=GeoLite2-ASN)`). A load reads each file as D111 reads any file, checks it whole, and checks that its first record holds a key of its role, so that an ASN database under `location` is a load error and not a silent absence. The reader is behind a cargo feature of `foulwaf-runtime`, `geoip`, as D41's is behind `crowdsec`; a config with `geo:` on a build without it fails at load (D81's rule).

**The audit record** (D151) gains one optional object, `request.client.geo`, with the names of the table: strings, except `subdivisions` (an array of strings), `latitude` and `longitude` (numbers), `accuracy_radius` and `asn` (integers). A field the databases do not give is left out, and so is the object when it would be empty, as D151 leaves out a field with nothing to say. `v` stays 1: D151 keeps it for a new optional field. The schema `crates/runtime/schema/audit-record-v1.json` gains the object.

```json
"client": {"address": "81.2.69.142", "port": 51324, "geo": {"continent": "EU", "country": "GB", "registered_country": "GB", "subdivisions": ["ENG", "CHW"], "city": "Chester", "postal_code": "CH3", "latitude": 53.1636, "longitude": -2.8164, "accuracy_radius": 100, "time_zone": "Europe/London", "asn": 20712, "as_org": "Andrews & Arnold Ltd"}}
```

The values are what the probe printed for that address from the files of 2026-12-25.

**The variables.** The agent's ACK sets variables of scope `txn` under the prefix `coraza` (D15, D101), so HAProxy reads `txn.coraza.<name>`. The new ones, each set only when the databases give the value:

| Variable | SPOE type | Value |
|---|---|---|
| `geo_continent`, `geo_country`, `geo_registered_country` | string | the code |
| `geo_subdivisions` | string | the codes joined by `,` |
| `geo_city`, `geo_postal_code`, `geo_time_zone`, `geo_as_org` | string | |
| `geo_latitude`, `geo_longitude` | string | decimal degrees: SPOE's typed data has no float (`v3.2.0:doc/SPOE.txt:640-655`) |
| `geo_accuracy_radius`, `geo_asn` | integer | |

An added variable breaks no HAProxy config. HAProxy registers the variables its configuration names and an agent "will never set new variables at runtime" (`v3.2.0:doc/SPOE.txt:411-413`): `set-var` of a name the config does not use goes through `vars_set_by_name_ifexist` and is dropped, unless the operator set `option force-set-var` (`v3.2.0:src/flt_spoe.c:705-708`, `doc/SPOE.txt:284-291`). D41 already adds a variable beside coraza-spoa's this way. The twelve variables of the example above take about 300 bytes of the ACK *(inferred from the encoding of `doc/SPOE.txt` § 3)*; when a frame has no room they are left out after `rule_ids`, which `apps/spoa/src/ack.rs:245-253` already cuts to what fits. The reference `haproxy.cfg` would show one use, as crowdsec-spoa's does.

**The route conditions** (D77): `country`, a list of ISO 3166-1 alpha-2 codes compared without regard to case, and `asn`, a list of AS numbers. Each holds when the looked-up value is one of the items, and does not hold for an address with no record. D77 has no negation, and none is needed: "everything outside France" is a route that sends `country: [FR]` to its application, placed before a route that denies. A code that is not two letters, and a condition whose database `geo:` does not name, fail the load.

```yaml
routes:
  - name: banned
    match: {client_list: [crowdsec]}
    action: deny
  - name: hosting
    match: {asn: [64496, 64511]}
    application: strict
  - name: home
    match: {country: [FR, BE]}
    application: main
```

**The metrics**, in the form of D32, prefixed `foulwaf_`:

- `geo_database_build_timestamp_seconds{database,type}`: the `build_epoch` of the loaded file; `database` is `location` or `asn`, `type` the file's `database_type`. An alert on its age is how an operator holds the EULA's 30 days.
- `geo_database_bytes{database}`: the size of the loaded file.
- `geo_reload_total{database,result}`: each load after the first, `success` or `error`.
- `geo_lookups_total{database,result}`: `found`, `not_found` or `error`, one per request and database. A deployment whose HAProxy does not restore the client address shows here as `not_found` for every request.

**`--check`** (D83) loads the databases as a start would, with the same checks, and starts no thread: a missing file, a file of another format or a database under the wrong key fails it.

## Where the lookup runs

Read in the runtime at `168192c3`; routes and lists are not built, so the first half of this is D77's design and the rest is new.

**Today.** `Runtime::submit` picks the application and queues the request (`crates/runtime/src/runtime.rs:365-396`). A worker of the pool evaluates it, builds the audit record and pushes it to the audit queue, and only then sends the reply (`crates/runtime/src/pool.rs:253`, `:264-272`, `:211`). The audit queue is a bounded channel of finished lines: a full queue drops the line and counts it (`crates/runtime/src/audit/mod.rs:27-33`). One thread, `foulwaf-audit`, writes them (`:63`), and on a stop it ends once every sender is gone and the channel is drained (`:38-39`); the runtime drops the poller, then the pool, then the writer (`crates/runtime/src/runtime.rs:246-250`).

**With routes** (D77), `Runtime::submit` runs them on the integration's thread before the request is queued, and a route's `deny` or `allow` is answered there.

**What D234's order needs:**

1. **The lookup is made in `Runtime::submit`,** on the integration's thread, at the first `country` or `asn` condition the routes reach, or else when the routes are done. It costs about 0.5 µs. Its result is owned (two-letter codes in place, at most four short strings allocated) and travels with the job to the worker, which builds the record, and back in the summary to the integration, which encodes the variables.
2. **A deny from a list is the exception.** When the route that matches has `action: deny` and a `client_list` condition, `submit` answers at once: it completes the reply and hands the audit queue an unfinished record (the request without its body, the route, the time, and the location if a condition placed before had already looked it up). It makes no lookup of its own. The reply carries no location variable, in every case, so that one rule describes it.
3. **The audit writer's thread finishes that record:** it looks the address up if nobody did, serialises the line and writes it. The queue then carries two kinds of items, a finished line or an unfinished record.
4. **When the queue is full,** the unfinished record is dropped and counted as a full queue drops a line today. A flood of banned addresses loses audit lines, never memory or a reply.
5. **When the agent stops,** the order stays (`crates/runtime/src/runtime.rs:246-250`): the runtime drops its own sender with the pool's, the writer drains the channel, and it holds its own reference to the databases, so every record already handed over is finished and written.
6. **A lookup that fails** on a corrupt record gives a request with no location, counted in `geo_lookups_total{result="error"}`; it never sets `error` on a reply. The writer's lookup must not panic, since a panic there ends the audit log: the reader returns errors, and its fuzz target says so (D22).

Why the writer and not another thread: the pool's queue is where requests wait, and a flood of denied requests must not take its places; a thread of its own would need a second queue with its own bound and its own shutdown order; the caller's thread is what the decision moves the work off. The price is that D71's sentence, "built by the evaluation thread so that the writer only does I/O", stops being true for these records: the writer does about half a microsecond of lookup and a serialisation for each.

**The consequence.** A request denied by a list has its location in the audit record and not in the variables. Every other request has it in both: a request a `country` or `asn` route denies, a request an `allow` route passes, and a request the pool refuses or fails, whose lookup was made before it was queued.

**What the deferral saves** is the lookup and the record's serialisation on the integration's thread for a denied address. The lookup is the smaller part: 0.5 µs.

## The oracle (D28)

`maxmind/MaxMind-DB` holds 52 `.mmdb` files in `test-data/`, 51 in `bad-data/` and the JSON they are generated from in `source-data/`, under Apache-2.0 or MIT, copyright MaxMind, Inc. The repository vendors a subset, unchanged, in [`crates/geoip/tests/fixtures/`](../../crates/geoip/tests/fixtures/README.md), where the tests of `foulwaf-geoip` will read it: 1,020,914 bytes.

| Directory | Kept | Bytes | What it is for |
|---|---:|---:|---|
| `test-data/` | 28 `.mmdb` | 283,632 | the three GeoLite2 test databases; the tree in each record size and IP version; every data type; and the files a reader must refuse or bound |
| `bad-data/` | 51 `.mmdb` | 26,372 | files that crashed or hung other readers: seeds of the fuzz target and a test that none panics |
| `source-data/` | 3 `.json` | 682,384 | the expected record of every network of the three GeoLite2 test databases |

The README there names each file, what it proves, the upstream commit and how to update. The licences are beside it, `NOTICE` credits MaxMind (D24), and `.gitattributes` keeps every byte.

The source JSON is the oracle for the fields: for each of its networks (244 in Country, 242 in City, 720 in ASN) a lookup of an address in it must give the values the JSON holds. The real GeoLite2 files are not in the repository and no test needs them.

## Increments

After routes (D77) and the `file` source of lists (D81) exist, and before the CrowdSec client (D41). Each step names the tests it makes pass (D28).

1. **The reader.** `foulwaf-geoip`: `Database::open(bytes)`, the metadata, and one lookup that returns the offset of a record. Tests: the tree files of `test-data/` (three record sizes, IPv4, IPv6 and mixed) give the networks their names state; the files of [What a reader must bound](#what-a-reader-must-bound) are refused with a typed error; no file of `bad-data/` panics.
2. **The typed records.** `Location` and `AutonomousSystem`. Tests: every network of the three source JSON files gives its fields; a record with a missing key gives that field absent; an IPv4-mapped IPv6 address gives the IPv4 record (as D81 stores it); an IPv6 address in `MaxMind-DB-test-ipv4-24.mmdb` gives no record.
3. **The fuzz target** (D22): a file and an address; seeds from `bad-data/` and `test-data/`; in `just fuzz-smoke`. With an own reader, a second target compares it with the crate.
4. **The config and the load.** `geo:` in the config, the `geoip` feature, the role check, the metrics of a load, `--check`. Tests: a missing file, a text file, an ASN database under `location` and a config with `geo:` on a build without the feature each fail the load with their error; `--check` exits 1 on each.
5. **The audit record.** The lookup in `Runtime::submit`, the result carried to the worker, `request.client.geo` and the schema. Tests: the record of a request from 81.2.69.142 against the City and ASN test databases holds the fields of the source JSON; an address with no record has no `geo` object; the schema test accepts both.
6. **The variables.** The summary carries the location and `apps/spoa` encodes it. Tests: the ACK of that request holds the variables with their types; a frame too small drops them and keeps D101's; the existing ACK tests do not move; `e2e/` reads `txn.coraza.geo_country` in a header.
7. **The route conditions.** `country` and `asn`. Tests: a route matches and does not match on each; a code of three letters and a condition without its database fail the load; an address with no record matches neither.
8. **The list deny.** The unfinished record and the writer's part. Tests: a request a list denies is answered with no location variable and its record has the location; with a full audit queue it is dropped and counted; a stop writes the records already handed over (the runtime's shuttle tests cover the order).
9. **The reload.** The `stat` check, the swap, the metrics. Tests: a file replaced by a rename is loaded at the next check and lookups move to it; a corrupt replacement keeps the old database and counts an error; a file that did not change is not read.

## Read and not run

- The HAProxy behaviour for a variable its config does not name is read in `doc/SPOE.txt` and `src/flt_spoe.c` at v3.2.0, not tried with a running HAProxy.
- crowdsec-spoa, coraza-spoa, Coraza and `geoipupdate` are read, not run.
- The crate's `unsafe` blocks, limits and fuzz targets are read; its fuzz targets were not run here.
- DB-IP's country and ASN files and IPinfo's sample were opened and their first records read; DB-IP's City Lite is known from its documentation only, and IPinfo's full file was not downloaded (it needs an account).
- The Kubernetes options are a design: none was deployed, and the state of image volumes comes from a search.
- x86_64 was measured for the binary size only, under emulation; memory and times are aarch64, in a Linux VM on a laptop, not on a server.
- The own reader's 500 lines and 10 to 20 KB are estimates.
