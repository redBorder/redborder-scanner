# redborder-scanner

`rb-scanner` is the network vulnerability scanning engine of redBorder. It
replaces the nmap based `rb-scanner-request` poller of the old scanner module.

It is a single static Go binary with no daemon: the redBorder web interface
starts every scan and the engine reports the results back to it over HTTPS.

```
 webui (manager) ── scheduler / "Launch" ──┐
     ▲                                     │ job (JSON on stdin)
     │ started/progress/hosts/finish       ├─ manager:  rb-scanner start           (local)
     │ (Bearer run token)                  └─ proxy:    redborder-hub ─► redborder-satellite
     │                                                  custom command "scanner_start"
     └──────────────────────────── rb-scanner run (detached) ─────┘
```

* **Discovery**: ICMPv4/ICMPv6 echo (raw socket, or unprivileged ping socket;
  short-circuits TCP probes for ICMP Net/Host Unreachable targets) and TCP ping
  (stateless raw SYN ping when `CAP_NET_RAW` is available, with automatic
  parallel connect fallback and always using connect in `safe_mode`, using a
  lean `discovery_tcp_large` port list on subnets > 1,024 hosts and automatic
  local `nf_conntrack` rate clamping); MAC address from ARP/NDP neighbour
  tables, rate-limited reverse DNS fallback.
* **Logging**: `/var/log/rb-scanner/run-<id>.log` logs startup config and
  per-chunk discovery summaries by default (`info`). Toggle per-host debug logs
  for WebUI-launched runs with `rb-scanner debug on|off|status` (or override
  per run with `-log-level debug` / `RB_SCANNER_LOG_LEVEL=debug`).
* **Ports**: stateless raw TCP SYN scan with host interleaving when
  `CAP_NET_RAW` is available (falling back automatically to adaptive TCP connect
  scan, and always using connect scan in `safe_mode`), with per-host rate pacing
  (curated ~212 common ports incl. OT, 1-1024, all, or a custom list) and UDP
  probes (DNS, NTP, SNMP, SSDP, mDNS, memcached, BACnet).
* **Services**: banners and protocol handshakes (SSH, TLS and STARTTLS on
  SMTP/IMAP/POP3/FTP/PostgreSQL, HTTP(S), SMB/NTLM, FTP, SMTP/POP/IMAP,
  MySQL, PostgreSQL, Redis, memcached, MongoDB, VNC, RDP, Docker,
  Elasticsearch, etcd, Kubelet, SNMP, mDNS, Modbus...), product and version as
  CPE 2.3.
* **OS guess**: NTLM Windows build, SNMP sysDescr, banners, open port profile
  and TTL, with a confidence.
* **Checks**: weaknesses that are not a CVE of a product version (`rb-scanner checks`
  lists them): TLS 1.0/1.1, SWEET32, RC4, weak keys, SHA-1/MD5 signatures,
  expired/expiring/not-yet-valid/self-signed certificates, SSH weak algorithms
  and Terrapin (CVE-2023-48795), SMBv1 and signing, telnet/r-services/cleartext
  FTP, Redis/Elasticsearch/Docker/memcached/MongoDB/VNC/Kubelet/etcd without
  authentication, default SNMP communities, open resolvers, exposed OT
  protocols...

The engine does **not** know about CVEs: it reports CPEs and the webui matches
them against the NVD (and CISA KEV, FIRST EPSS) kept in PostgreSQL, so updating
the vulnerability feeds re-evaluates the hosts without scanning again.

## Commands

```
rb-scanner start                          # read a job (JSON) on stdin, run it detached, print {"ok":true,...}
rb-scanner run -job FILE [-rules-dir DIR] # run a job in the foreground (used by start)
rb-scanner cancel -run-id N               # stop a running job (SIGTERM, then SIGKILL)
rb-scanner status                         # running jobs
rb-scanner checks [-rules-dir DIR]        # catalog of checks (JSON, including rules.d overrides)
rb-scanner validate-rules [-rules-dir DIR]# validate rules.d YAML files on disk
rb-scanner version
```

Jobs are stored in `/var/lib/rb-scanner/runs/<id>/` (0600, removed when the
run ends) and logged in `/var/log/rb-scanner/run-<id>.log` (pruned after 30
days). Rules are **not embedded** in the binary: all port lists, checks,
banner/CPE rules, OS mappings, crypto policies, and declarative probes are
loaded at runtime from `/etc/rb-scanner/rules.d/*.yaml` (and `*.yml`) in
lexical order. The RPM installs the base `00-*.yaml` files from `rules/` as
`%config(noreplace)` so Chef cookbooks can adapt them directly or extend them
by dropping additional `10-*.yaml` / `99-*.yaml` files without recompiling.
See [docs/rules.md](docs/rules.md) for the full YAML schema, merge behavior,
and examples for adding custom checks and probes.

Environment variables `RB_SCANNER_STATE_DIR`, `RB_SCANNER_LOG_DIR`, and
`RB_SCANNER_RULES_DIR` override the default directories. Because the systemd
template unit fixes those paths, overriding any of `RB_SCANNER_STATE_DIR`,
`RB_SCANNER_LOG_DIR`, or `RB_SCANNER_RULES_DIR` disables systemd unit mode and
runs jobs as detached child processes instead.

## Job (version 1)

```json
{
  "version": 1,
  "run_id": 42,
  "token": "random string, at least 32 characters",
  "callback_url": "https://webui.service.redborder.cluster/api/v1/scanner/runs/42",
  "insecure_tls": true,
  "targets": ["192.168.1.0/24", "10.0.0.1-50", "server.local"],
  "exclusions": ["192.168.1.1"],
  "policy": {
    "ping_icmp": true, "ping_tcp": true, "assume_up": false,
    "port_scope": "common", "ports": "", "udp": true,
    "service_detection": true, "active_checks": false, "snmp_communities": [],
    "safe_mode": false, "max_hosts": 32, "max_checks_per_host": 64, "rate": 1000,
    "connect_timeout_ms": 1500, "read_timeout_ms": 3000,
    "host_timeout_s": 0, "max_duration_s": 0, "topology": false
  }
}
```

* `insecure_tls`: do not verify the certificate of `callback_url`. Ignored once
  the cookbook rb-common has checked that certificate on this sensor.
* `port_scope`: `none` (discovery only), `common`, `well_known` (1-1024 +
  common), `all` or `custom` (`ports`, e.g. `22,80,8000-8100`).
* `host_timeout_s`: per-host assessment timeout in seconds (optional, default
  0 for unlimited, max 3600).
* `max_duration_s`: overall scan timeout in seconds (optional, default 0 for
  unlimited, max 86400).
* `active_checks` enables the intrusive checks (anonymous FTP login, default
  SNMP communities). `safe_mode` disables them, lowers rate and parallelism and
  only reads banners on OT ports.
* `topology` adds a last phase that maps how the live hosts are reached
  (layer 3) and sends it in the `topology` event: see below.
* Targets: addresses, CIDR (/16 or smaller for IPv4, /112 for IPv6), ranges and
  names, up to 65536 addresses.

## Callbacks

`POST {callback_url}/{event}` with `Authorization: Bearer <token>` and a JSON
body; the webui answers `{"cancel": true|false}` and the engine stops when it
is asked to. Network errors, 5xx and 429 are retried with backoff.

| event      | body                                                                  |
|------------|-----------------------------------------------------------------------|
| `started`  | `engine_version`, `scanner_hostname`, `hosts_total`                   |
| `progress` | `phase`, `progress` (0-100), `hosts_total`, `hosts_done`, `hosts_up`  |
| `hosts`    | `hosts`: up to 25 hosts with `services` (port, protocol, name, product, version, `cpe`, banner, tls, extra) and `findings` (check_id, title, severity 0-4, cvss, port, protocol, family, description, solution, evidence, references, cves) |
| `topology` | only with `policy.topology`, after the last `hosts` batch: `scanner` (`hostname`, `interfaces` with `name`, `mac`, `addrs` in CIDR, `routes` with `dst`, `gateway`, `gateway_mac`, `interface`, `metric`), `trace_method` (`icmp`, `unavailable`, `none`) and `subnets` (`prefix`, `source`, `interface`, `next_hop`, `gateway`, `hosts`, `trace` with `target`, `reached` and `hops`: `ttl`, `ip`, `rtt_ms`, `from_route`, `unreachable`) |
| `finish`   | `status` (`completed`, `failed`, `canceled`), `error`, `hosts_total`, `hosts_up`, `duration_seconds` |

Severities: 0 info, 1 low, 2 medium, 3 high, 4 critical (CVSS bands).

## Topology

With `policy.topology` the engine describes how the live hosts are reached,
so the webui can draw a layer 3 map:

* The scanner interfaces and routing table (`/proc/net/route`,
  `/proc/net/ipv6_route`), with the MAC of the gateways from the neighbour
  table.
* The live hosts grouped in subnets: the real prefix of a scanner interface
  when they are on it (`connected`, no router in between), otherwise a /24
  (IPv4) or /64 (IPv6) around them (`guessed`).
* One ICMP echo traceroute per remote subnet (to a host that answered ICMP
  during discovery when there is one), at most 1,024 subnets. The traces
  run TTL by TTL at up to 100 probes per second (routers rate limit their
  "time exceeded" answers), with 3 attempts per hop, and stop at the target,
  at a router answering unreachable or after 5 silent hops. The first hop is
  taken from the route (`from_route`) instead of being probed. `gateway` is
  the last router before the subnet.

The traces need raw ICMP sockets (`CAP_NET_RAW`, granted by the systemd
unit): without them `trace_method` is `unavailable` and the subnets only
carry the `next_hop` of their route. An older webui that does not know the
event answers an error that is logged and does not fail the run.

## Running it on a proxy

The satellite needs the custom commands of `cookbook-rb-hub-satellite`
(`scanner_start` with the job as `stdin_param`, `scanner_cancel`,
`scanner_status`).

## Build

```
make              # bin/rb-scanner
make test test-race vet lint
make rpm          # mock build of redborder-scanner
```
