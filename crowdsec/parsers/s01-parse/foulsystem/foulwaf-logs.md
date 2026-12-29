## foulwaf audit log parser

Parses the audit log of [foulwaf](https://github.com/foulsystem/foulwaf), one JSON record per line, version 1 ([schema](https://github.com/foulsystem/foulwaf/blob/main/crates/runtime/schema/audit-record-v1.json)). The record is decoded once into `evt.Unmarshaled.foulwaf`, where scenarios and alert contexts can read all its fields.

| Meta | Source |
|---|---|
| `log_type` | `foulwaf` |
| `service` | `http` |
| `source_ip` | `request.client.address` |
| `http_verb`, `target_uri` | `request.method`, `request.uri` with its query |
| `http_status` | `verdict.status`, only when the request was denied |
| `rule_ids` | the ids of the rules that matched, joined by commas |
| `application` | `application` |
| `target_fqdn` | the `Host` header, only at the audit level `verbose` |

The time of the event is `ts`.

The URL is not in `http_path`, on which scenarios of the hub ban at the first request, even one that was only detected. So the context `crowdsecurity/http_base` shows no URL in an alert; its events have it.

Lines that are not such a record are skipped, and so is a record with `access`, which a list, a country or an AS number decided.

The acquisition is that of the collection `foulsystem/foulwaf`:

```yaml
filenames:
  - /var/log/foulwaf/audit.log
labels:
  type: foulwaf
```
