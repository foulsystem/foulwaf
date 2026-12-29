## foulwaf

Support for the audit log of [foulwaf](https://github.com/foulsystem/foulwaf), a web application firewall that runs the OWASP Core Rule Set behind HAProxy.

| Item | Does |
|---|---|
| `foulsystem/foulwaf-logs` | Parses the audit log |
| `foulsystem/foulwaf-repeated-denials` | Bans an address whose requests the rules deny repeatedly |

## Acquisition template

When foulwaf writes its audit log to a file (`audit_log: /var/log/foulwaf/audit.log`):

```yaml
filenames:
  - /var/log/foulwaf/audit.log
labels:
  type: foulwaf
```

From the standard output of a container, `foulwaf` being the container's name:

```yaml
source: docker
container_name:
  - foulwaf
labels:
  type: foulwaf
```

On Kubernetes, in the values of CrowdSec's Helm chart, `waf` being the namespace:

```yaml
container_runtime: containerd
agent:
  acquisition:
    - namespace: waf
      podName: foulwaf-*
      program: foulwaf
```

Through syslog, the program name of the messages must start with `foulwaf`, and the label is `type: syslog`.

foulwaf's other logs may share the stream: the parser skips them, and CrowdSec counts them as unparsed.

## What leads to a ban

Six requests denied by a rule in a short time; the scenario says how short. These do not count:

- a request that foulwaf let pass, whatever rule it matched, and one it would have denied under `DetectionOnly`;
- an error, a timeout, and a body denied for its size alone;
- a request that an `allow` or `deny` entry decided, by a list, a country or an AS number, or would have denied but for `log_only`. The parser drops these lines, so that a client already banned does not renew its ban.

An attack whose body was cut counts when the score of the Core Rule Set denied it. Put the rule that denies a cut body (10001 in foulwaf's example config) after the `Include` of the rule set: before it, that rule denies first, and a client that adds a large body to its attacks is not counted.

To apply the bans in foulwaf itself, give a `deny` list a [`crowdsec` source](https://github.com/foulsystem/foulwaf/blob/main/apps/spoa/foulwaf.example.yaml).

## Before you enable it

- **Behind another proxy, restore the client's address in HAProxy** (`http-request set-src`). foulwaf logs the address HAProxy gives it: without this, the attacks of all clients are those of the proxy, and the proxy is banned.
- **Restore it from a trusted proxy only.** A client that can choose its address can have another one banned.
- **On Kubernetes, a line over 16 KB is not read from the container's log file**, which the acquisition above reads: containerd splits it and CrowdSec does not join the parts. An attack that matches many rules, or has a long URL, can write one: it is denied but does not count. CrowdSec v1.8.0 and later can read the log through the Kubernetes API, where the line is whole:

  ```yaml
  source: kubernetes
  namespace: waf
  selector: app=foulwaf
  labels:
    type: foulwaf
  ```

- **With `source: docker` on CrowdSec v1.7, keep `audit` under `verbose`.** A line over 64 KB, which `verbose` can write, stops the reading for about ten seconds, and the attacks of that time do not count. v1.8.3 skips that line alone.
