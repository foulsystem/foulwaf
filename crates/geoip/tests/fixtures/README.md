# MaxMind DB test databases

The oracle the GeoIP reader's tests are written against (D28, D234): databases in the MaxMind DB format whose contents are known, and files a reader must refuse or survive. `docs/research/geoip.md` reads them. No crate reads them yet: `crates/geoip` holds only these files until the reader is built (D234).

Copied unchanged from [`maxmind/MaxMind-DB`](https://github.com/maxmind/MaxMind-DB) at `45a91564fdae1158c50be0570e85338c52a7a9e2` (2026-12-25), Copyright (c) 2013 - 2026 by MaxMind, Inc., licensed under the Apache License, Version 2.0 (`LICENSE-APACHE`) or the MIT License (`LICENSE-MIT`), both copied beside this file. `.gitattributes` keeps every byte (`-text`). `test-data/README.md` and `bad-data/README.md` are upstream's own descriptions; they also name files that are not kept here.

| Directory | Kept | Of upstream's | Bytes |
| --- | --- | --- | --- |
| `test-data/` | 27 `.mmdb` | 52 | 261,154 |
| `bad-data/` | 51 `.mmdb` | 51 | 26,372 |
| `source-data/` | 2 `.json` | 18 | 365,654 |

With the two licences and upstream's two descriptions, 681,706 bytes.

## Updating

Copy the same paths again from a newer commit of `maxmind/MaxMind-DB`, change the commit above and in `NOTICE` and `REFERENCES.md`, and read upstream's two descriptions for what changed. A file upstream adds to `bad-data/` is added here; one it adds to `test-data/` is added when a row below would need it.

## `source-data/`: what the databases hold

Upstream writes each test database from a JSON file (`cmd/write-test-data`): a list of objects, each with one key, the network, whose value is the record. They are the expected values of the tests, independent of any reader. The source of the City test database is not kept: D234 reads no City field, and at 316,730 bytes it was the largest file.

| File | Networks | Database it is the source of |
| --- | --- | --- |
| `GeoLite2-Country-Test.json` | 244 (14 IPv4, 230 IPv6) | `test-data/GeoLite2-Country-Test.mmdb` |
| `GeoLite2-ASN-Test.json` | 720 (490 IPv4, 230 IPv6) | `test-data/GeoLite2-ASN-Test.mmdb` |

## `test-data/`: databases a reader must read

| File | What it proves |
| --- | --- |
| `GeoLite2-Country-Test.mmdb` | every field D234 reads from a Country record (`continent.code`, `country.iso_code`, `registered_country.iso_code`), for every network of its source; two of its networks have a continent and no country, and 81.2.69.142 has a `country` (GB) that is not its `registered_country` (US); under `geo.asn` the file is a load error |
| `GeoLite2-ASN-Test.mmdb` | `autonomous_system_number` and `autonomous_system_organization`, for every network of its source; under `geo.country` the file is a load error |
| `MaxMind-DB-test-ipv4-24.mmdb`, `-28`, `-32` | the three record sizes, in a tree of IPv4 addresses (`ip_version` 4); an IPv6 address finds no record |
| `MaxMind-DB-test-ipv6-24.mmdb`, `-28`, `-32` | the three record sizes, in a tree of IPv6 addresses |
| `MaxMind-DB-test-mixed-24.mmdb`, `-28`, `-32` | an IPv4 address looked up in an IPv6 tree, from the node 96 zero bits down; the same record for `::a.b.c.d`, `::ffff:a.b.c.d` and `2002:aabb:ccdd::` where upstream aliases them |
| `MaxMind-DB-no-ipv4-search-tree.mmdb` | an IPv6 tree with no IPv4 part: an IPv4 address ends on a record before 96 bits are read, and the record is a string, not a map |
| `MaxMind-DB-string-value-entries.mmdb` | records that are strings where a map is expected: the file opens, and a lookup of a country or an AS is an error |
| `MaxMind-DB-test-decoder.mmdb` | every data type and every size encoding (lengths of 29, 285 and 65,821 and more; the integer widths, zero-length integers, doubles, floats, booleans, bytes, nested maps and arrays): the reader decodes strings, unsigned integers, maps and pointers, and steps over each of the others by its length |
| `MaxMind-DB-test-nested.mmdb` | maps and arrays nested several levels deep |
| `MaxMind-DB-test-pointer-decoder.mmdb` | the four pointer sizes, in keys and in values |
| `MaxMind-DB-test-metadata-pointers.mmdb` | pointers inside the metadata, which count from the start of the metadata |

## `test-data/`: databases a reader must refuse or bound

| File | What it proves |
| --- | --- |
| `GeoLite2-City-Test.mmdb` | a valid City database, `database_type` `GeoLite2-City`: a load error under `geo.country` and under `geo.asn`, which names the key, the path and the type (D234); no lookup is expected of it |
| `GeoIP2-City-Test-Invalid-Node-Count.mmdb` | a `node_count` whose tree would not fit in the file: refused at load |
| `MaxMind-DB-test-broken-pointers-24.mmdb` | a pointer past the end of the data section: that lookup fails, without a read out of bounds |
| `MaxMind-DB-test-broken-search-tree-24.mmdb` | a record of the tree that points outside it: that lookup fails |
| `MaxMind-DB-test-pointer-decoder-dos.mmdb` | 451 bytes whose record is a fan-out of pointers 40 levels deep, 2^40 values for a reader that follows them all: the lookup ends in bounded time |
| `MaxMind-DB-test-pointer-decoder-dos-ipv6.mmdb` | the same in an IPv6 tree, where every address reaches it |
| `MaxMind-DB-test-decoder-value-limit-pointer-heavy.mmdb` | 65,535 values reached through a fan-out 15 levels deep: valid, and read in bounded time |
| `MaxMind-DB-test-payload-amplification-dos-string.mmdb` | 8,192 pointers to one string of 65,535 bytes, about 512 MiB for a reader that copies each: the lookup copies none |
| `MaxMind-DB-test-metadata-payload-limit.mmdb` | a metadata section that describes 2,228,190 bytes of strings: refused at load, or loaded without copying them |
| `MaxMind-DB-test-decode-path-shared-budget.mmdb` | the cost of walking to a field counts with the field's own: a reader that skips by length pays neither |

Left out, with their reason: upstream's four files at a reader's exact limit (`MaxMind-DB-test-decoder-value-limit.mmdb`, `-over`, `-payload-limit`, `-payload-limit-over`: 2.7 MB together) pin the limits of a reader that counts values and bytes, which is one way of bounding a lookup and not the only one (`docs/research/geoip.md` § What a reader must bound); the `bytes` variants of the amplification files (`-dos.mmdb`, `-dos-worst-case.mmdb`) repeat the string one; `GeoIP2-City-Test-Broken-Double-Format.mmdb` holds a double of 5 bytes, a fault for a reader that decodes doubles, and D234's reader steps over a double by its length; the GeoIP2 databases of MaxMind's paid products hold fields D234 does not read.

## `bad-data/`: files that crashed a reader

Every file upstream keeps, 26 KB: each one made a reader crash, hang or read out of bounds once. They are the first seeds of the reader's fuzz target (D22), and the tests hold one rule for all of them: the load answers an error or a database, a lookup in it answers a record, no record or an error, and neither panics, loops or reads outside the file.

What `maxminddb` 0.34.1 does with each is in `docs/research/geoip.md` § What the crate does with the oracle; it is one reader's answer, not the expected one, but where upstream's description says a file must be refused or must open, the table says so.

| Files of `bad-data/libmaxminddb/` (prefix `libmaxminddb-`) | What they hold |
| --- | --- |
| `metadata-marker-only`, `metadata-truncated-size`, `no-search-tree`, `no-data-separator`, `short-data-separator` | a file cut short: no metadata map, no tree, or less than the 16 zero bytes between the tree and the data. Upstream: must not open |
| `major-version-3` | `binary_format_major_version` 3. Upstream: must not open |
| `repeated-metadata-key`, `repeated-node-count`, `repeated-pointer-key`, `repeated-description-key`, `non-string-description-key` | a metadata map with a key twice, directly or through a pointer, or with a key that is not a string. Upstream: must not open |
| `uint64-max-epoch` | a `build_epoch` of 2^64 - 1: valid for the format, and no date |
| `offset-integer-overflow` | sizes whose sum passes 2^32 |
| `data-section-empty`, `data-section-1-byte`, `data-section-2-bytes`, `data-ends-at-metadata-marker`, `data-contains-metadata-marker`, `pointers-to-scalars` | valid files at an edge: an empty or tiny data section, the metadata marker's bytes inside the data, pointers to scalar values. Upstream: must open |
| `data-section-truncated-size`, `data-extends-into-metadata-marker`, `pointer-into-metadata`, `boolean-size-2` | a value whose size or pointer passes the end of the data section. Upstream: opens, and the read of that value fails |
| `record-points-at-metadata-marker` | a record of the tree pointing past the data section. Upstream: the lookup of 128.0.0.1 fails |
| `separator-record-min-left`, `separator-record-max-left`, `separator-record-min-right` | records pointing into the 16 bytes between the tree and the data |
| `search-tree-deeper-than-address`, `corrupt-search-tree` | a tree of 34 nodes on one path, deeper than an IPv4 address has bits; a tree whose nodes point at each other |
| `extended-type-0`, `extended-type-9`, `container-type`, `end-marker-type` | a type that does not exist, or one the format retired |
| `non-string-map-key`, `non-string-bytes-map-key`, `non-string-pointer-map-key`, `non-string-nested-map-key` | a map key that is not a string, directly, through a pointer, or in a nested map |
| `oversized-array`, `oversized-map` | an array or a map that declares more items than the file has bytes |
| `deep-nesting`, `deep-array-nesting` | maps or arrays nested about 500 levels deep |
| `empty-array-last-in-metadata`, `empty-map-last-in-metadata` | a metadata section ending on an empty container |

| Other files | What they hold |
| --- | --- |
| `maxminddb-golang/cyclic-data-structure.mmdb`, `invalid-map-key-length.mmdb` | 2,731 bytes each: a data structure that points to itself, a map key longer than the file |
| `maxminddb-golang/invalid-bytes-length.mmdb`, `invalid-string-length.mmdb`, `unexpected-bytes.mmdb` | a length past the end of the file; a `bytes` value where an array is expected |
| `maxminddb-golang/invalid-data-record-offset.mmdb` | a record of the tree pointing outside the data section |
| `maxminddb-golang/metadata-is-an-uint128.mmdb` | a metadata section that is not a map |
| `maxminddb-python/bad-unicode-in-map-key.mmdb` | a map key that is not UTF-8 |
