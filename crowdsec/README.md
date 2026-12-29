# foulwaf in CrowdSec

CrowdSec reads foulwaf's audit log and bans the clients whose requests its rules keep denying. The files here have the tree of the [CrowdSec hub](https://github.com/crowdsecurity/hub). What they do, the acquisition to configure and its limits are in [`collections/foulsystem/foulwaf.md`](collections/foulsystem/foulwaf.md); this page only installs them, on CrowdSec v1.7.0 or later.

The hub does not have them yet. Until it does, install the parser and the scenario as local files. The collection is of no use as a local file: `cscli` does not install what a local collection names.

## On a host

As root, with the tag of your foulwaf release in place of `main` once it has `crowdsec/`:

```sh
base=https://raw.githubusercontent.com/foulsystem/foulwaf/main/crowdsec
curl -fsSL -o /etc/crowdsec/parsers/s01-parse/foulwaf-logs.yaml "$base/parsers/s01-parse/foulsystem/foulwaf-logs.yaml"
curl -fsSL -o /etc/crowdsec/scenarios/foulwaf-repeated-denials.yaml "$base/scenarios/foulsystem/foulwaf-repeated-denials.yaml"
cscli parsers install crowdsecurity/syslog-logs crowdsecurity/dateparse-enrich
```

Write the acquisition in `/etc/crowdsec/acquis.d/foulwaf.yaml`, then:

```sh
crowdsec -t && systemctl reload crowdsec
```

## In Docker

Download the same two files, and mount them and the acquisition in the CrowdSec container:

```yaml
volumes:
  - ./foulwaf-logs.yaml:/etc/crowdsec/parsers/s01-parse/foulwaf-logs.yaml:ro
  - ./foulwaf-repeated-denials.yaml:/etc/crowdsec/scenarios/foulwaf-repeated-denials.yaml:ro
  - ./acquis.yaml:/etc/crowdsec/acquis.d/foulwaf.yaml:ro
  # For `source: docker` alone. It gives the container control of Docker.
  - /var/run/docker.sock:/var/run/docker.sock:ro
```

## With the Helm chart

Download the same two files, put the acquisition in your values, and give the files to the chart:

```sh
helm upgrade --install crowdsec crowdsec/crowdsec --namespace crowdsec --values values.yaml \
  --set-file 'config.parsers.s01-parse.foulwaf-logs\.yaml=foulwaf-logs.yaml' \
  --set-file 'config.scenarios.foulwaf-repeated-denials\.yaml=foulwaf-repeated-denials.yaml'
```

## Check it

```sh
cscli metrics show acquisition   # the lines parsed, and those poured to a bucket
cscli alerts list --scenario foulsystem/foulwaf-repeated-denials
```

## Once the hub has them

Remove the two local files first, as `cscli` leaves a local item as it is, then:

```sh
cscli collections install foulsystem/foulwaf
```
