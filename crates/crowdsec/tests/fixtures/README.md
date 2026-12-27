# LAPI answers, as recorded

What six CrowdSec LAPI releases answered to one fixed sequence of `cscli` commands and pulls: the oracle the `foulwaf-crowdsec` tests are written against (D28, D230). `docs/research/crowdsec.md` reads them: what differs between the releases, and what the client does about it.

Recorded on 2026-12-27 from the Docker Hub images `crowdsecurity/crowdsec:<tag>`, each pulled by the digest `record.sh` holds for it (`image`), on SQLite, without an agent and without the Central API:

| Directory | `cscli version` | Commit |
| --- | --- | --- |
| `v1.7.0` | `v1.7.0-c3036e21` | the oldest release supported |
| `v1.7.8` | `v1.7.8-63227459` | the newest v1.7 |
| `v1.8.0` | `v1.8.0-cc76dbbc` | the oldest v1.8 |
| `v1.8.1` | `v1.8.1-909b5157` | |
| `v1.8.2` | `v1.8.2-3d369d64` | what Wiremind's deployment pins |
| `v1.8.3` | `v1.8.3-8a7a1774` | the newest release on that day |

## Recording again

```sh
crates/crowdsec/tests/fixtures/record.sh v1.7.0 v1.7.8 v1.8.0 v1.8.1 v1.8.2 v1.8.3
```

It needs Docker and `jq`, takes about a minute per tag once the image is pulled, replaces the tag's directory, and removes the containers and the network it creates (`foulwaf-cs-*`). A new release is one more argument and one more line in the script's `image`, which holds the digest each tag is pulled by (the digest of the image's index, the same on every architecture) and refuses a tag it does not list. The API keys in the script (`fixture-key-*`) are values of the recording, not secrets.

## What is in a file

A file holds what the LAPI sent, byte for byte: nothing is normalised, sorted or pretty-printed, and `.gitattributes` keeps the line endings (`-text`).

- `<step>.headers`: the status line and the headers, with their CRLF.
- `<step>.json`: the body, as curl decoded it (the chunk framing removed). An empty file is an empty body.
- `<step>.raw`: the body as it was on the wire (`curl --raw`), with its chunk sizes.
- `<step>.txt`: not an HTTP answer: the output of a command, a transcript of several pulls, or measurements.

## What differs between two recordings

A test compares the fields that do not move: the status, the header names, `Content-Type`, the framing, the keys of the document and their order, and of each decision `id`, `origin`, `scenario`, `scope`, `type` and `value`.

| Field | Between two recordings |
| --- | --- |
| a decision's `id` | the same: the sequence is fixed and the database starts empty |
| a decision's `uuid` | random |
| a decision's `duration` | within a second or two: it is the time left, rounded to the second |
| the `Date` header | the time of the recording |
| `Content-Length`, the chunk sizes of `.raw` | follow the length of the durations |
| `30-usage-metrics.request.json` | its two timestamps |
| the addresses in `4*.txt` | what Docker gave the two clients |
| `created_at`, `updated_at`, `last_pull` in `4*.txt` | the time of the recording |
| `5*.txt` | every time and memory figure; the body's size within a few bytes |

The memory figures of `5*.txt` are single `docker stats` readings of the LAPI's container, page cache included: the figure before the import goes from 21 MiB to 161 MiB between two releases for that reason, and the same release gives another figure on the next recording. They show the order of magnitude and no more.

## The steps

Every request sends `User-Agent: foulwaf-fixtures/0.0.0`. Unless said otherwise the pull is `GET /v1/decisions/stream` by the bouncer `main` from the client `c1`. The bouncer `nodedup` makes the same pulls with `dedup=false`.

| Step | Request, and what happened before it | Shows |
| --- | --- | --- |
| `00-version.txt` | `cscli version` | the release and its commit |
| `01-startup-empty` | `?startup=true`, nothing in the database | the empty document and the framing |
| `01-startup-empty-nodedup` | the same with `&dedup=false` | |
| `02-delta-empty` | a delta | |
| `03-delta-add` | after `decisions add --ip 192.0.2.1` | a ban in `new` |
| `04-delta-delete` | after `decisions delete --ip 192.0.2.1` | the same decision in `deleted`, `duration` `0s` |
| `05a-delta-delete-again` | at once | the deletion again |
| `05b-delta-delete-lookback` | three seconds later | the deletion a third time, with a negative `duration` |
| `06-delta-nothing` | at once | nothing in either list |
| `07-mapped-add.txt` | `decisions add --ip ::ffff:192.0.2.3` | `cscli` accepts an IPv4-mapped address |
| `07-delta-kinds` | after a `captcha`, a `Country`, an `AS`, an IPv4 range, an IPv6 address, an IPv6 range and the mapped address | `captcha` is sent, `Country` and `AS` are not, the mapped address is stored as written |
| `08-startup-all-scopes` | bouncer `scoped`, `?startup=true&scopes=ip,range,country,as` | the scopes as the LAPI writes them: `Ip`, `Range`, `Country`, `AS` |
| `09-delta-two-origins` | after `192.0.2.10` for 1 h by `cscli` and for 24 h by `cscli decisions import` | one decision, the longer, origin `cscli-import` |
| `09-delta-two-origins-nodedup` | | both decisions |
| `10-delta-short-long` | after `192.0.2.20` for 1 h, then for 8 h | one decision, the longer |
| `10-delta-short-long-nodedup` | | both |
| `11-delta-delete-longest` | after the 8 h decision is deleted by its id | **nothing**: neither the deletion nor the 1 h decision that still holds |
| `11-delta-delete-longest-nodedup` | | the deletion of the 8 h decision |
| `12-delta-expiring-add` | after `decisions add --ip 192.0.2.30 --duration 5s` | |
| `13-delta-expired` | seven seconds later | the expired decision in `deleted`, on the first pull after its end |
| `14-delta-after-expired` | three seconds later | nothing |
| `15-startup-decisions` | `?startup=true` | every active decision, the longest of each value, and every expired one still in the database |
| `16-startup-decisions-raw` | the same, `curl --raw` | the chunks: the `new` list, the `deleted` list, the closing bracket |
| `17-startup-gzip` | the same with `Accept-Encoding: gzip` | no compression |
| `18-head` | `HEAD` | 200, `text/plain`, no body |
| `19-delta-after-startup` | a delta | nothing: a startup moves the cursor |
| `20-decisions-ip` | `GET /v1/decisions?ip=192.0.2.20` | a bare list: the address's decision and the range that holds it |
| `21-decisions-none` | `GET /v1/decisions?ip=203.0.113.99` | `null` |
| `22-decisions-bad-ip` | `GET /v1/decisions?ip=not-an-address` | 500 |
| `23-wrong-key` | a key the LAPI does not know | 403 `access forbidden` |
| `24-no-key` | no `X-Api-Key` | 403 `access forbidden` |
| `25-stream-bad-filter` | `?startup=true&contains=maybe`, a filter the database layer refuses | 500 on v1.7.0; from v1.7.8 on, **200 and an empty, well-formed document** |
| `26-post-stream` | `POST /v1/decisions/stream` | 405, no body |
| `30-usage-metrics` | `POST /v1/usage-metrics` with `30-usage-metrics.request.json`, the payload of cs-haproxy-spoa-bouncer v0.4.1 | 201, no body |
| `31-usage-metrics-empty` | `{}` | 400 |
| `32-usage-metrics-invalid` | a component without `version` and `utc_startup_timestamp` | 422 |
| `33-usage-metrics-two` | two components | 400 |
| `34-usage-metrics-not-json` | `not json` | 400 |
| `35-usage-metrics-wrong-key` | a key the LAPI does not know | 403 |
| `40-shared-one-address.txt` | bouncer `shared`: two clients, A and B, with one key from one address | B gets neither the addition nor the deletion A got; a startup by B hides an addition from A |
| `41-shared-two-addresses.txt` | bouncer `apart`: the same from two addresses | each gets everything; the LAPI created `apart@<address>` for the second |
| `50-startup-big` | bouncer `big`, `?startup=true` after an import of 50,000 addresses (`10.0.0.0` to `10.0.195.79`, 24 h) | the headers, the size (8.9 MB), the time and the LAPI's memory; the body is not kept, here and below |
| `51-startup-big-nodedup` | the same with `&dedup=false` | the same size within 1 KB: with one decision a value, `dedup` changes nothing |
| `52-startup-big-overlap` | `?startup=true` after a second import on the same 50,000 addresses, for 48 h | one decision a value, the 48 h one: 9.3 MB |
| `52-startup-big-overlap-nodedup` | the same with `&dedup=false` | both decisions of every value: 100,000 decisions, 18.2 MB, twice the size |

The three `5*` steps after the first also count the decisions of the answer (`startup decisions`), from a pull of their own. The count is 7 or 8 over the imported ones: the decisions the earlier steps left. `docs/research/crowdsec.md` § Size and time has the figures of the six releases.

## Licence

The files are our own recordings of what a server answered. Nothing here is copied or ported from CrowdSec's repository (MIT), so D24 asks for no credit in `NOTICE`.
