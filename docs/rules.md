# Writing and Extending `rb-scanner` Rules (YAML Guide)

`rb-scanner` loads all scanning rules at runtime from disk — nothing is embedded in the binary. This lets you adapt defaults or add new checks, probes, CPE rules, OS mappings, and ports directly from a Chef cookbook without recompiling `rb-scanner`.

---

## 1. Where Rules Live & How They Load

- **Source repository**: `rules/00-ports.yaml`, `rules/00-checks.yaml`, `rules/00-banners.yaml`, `rules/00-os.yaml`, `rules/00-crypto.yaml`, `rules/00-probes.yaml`.
- **Installed RPM path**: `/etc/rb-scanner/rules.d/` — the RPM installs `00-*.yaml` as `%config(noreplace)` (`0644 root:root`), so RPM upgrades preserve Chef edits.
- **Override path**: `RB_SCANNER_RULES_DIR` or `-rules-dir DIR` on `validate-rules`, `checks`, and `run`.
- **Loading order**: all `*.yaml` and `*.yml` files in the directory are loaded in **sorted lexical order** (`00-*.yaml` → `10-*.yaml` → `99-custom.yaml`). Non-YAML files (e.g. `.rpmnew`, `.rpmsave`, `README.txt`) and subdirectories are ignored.

### Chef Cookbook Pattern
- **Extend / override cleanly (recommended)**: drop `10-*.yaml` or `99-chef.yaml` into `/etc/rb-scanner/rules.d/`.
- **Adapt base files directly**: template or edit `00-*.yaml` in place (`%config(noreplace)` keeps your changes across package upgrades).

### Merge & Override Rules

| Section | Merge behavior across sorted files |
|---|---|
| `checks` | Merged by `id`. Partial overrides allowed (e.g. change only `severity` or `cvss`). Set `disabled: true` to remove a check. |
| `probes` | Merged by `id` (replaces existing entry in place, appends new IDs). Set `disabled: true` to disable a probe. |
| `ports` | `common`, `discovery_tcp`, `udp`, `tls_ports`, `http_ports` **replace** the list; `add_common`, `add_discovery_tcp`, `add_udp`, `add_tls_ports`, `add_http_ports` **append** and deduplicate. `well_known_names` and `ot_ports` merge by port number. |
| `banner_rules`, `snmp_products`, `os.*` | Later files are **prepended** ahead of earlier files (preserving intra-file order) so custom rules match first. |
| `os_hints` | Appended and deduplicated. |
| `crypto` | SSH string lists append and deduplicate; non-empty `terrapin_*` and non-zero TLS thresholds override previous values. |

---

## 2. Adding a Declarative Check (YAML Only — No Go Code)

Most HTTP, HTTPS, TCP, and UDP checks require **no Go code**. In a single file (e.g. `/etc/rb-scanner/rules.d/99-custom.yaml`), define:
1. A **`checks:`** entry (metadata returned to `redborder-webui` via `rb-scanner checks` and findings).
2. A **`probes:`** entry referencing `finding.check_id`.
3. Optionally **`ports:`** (`add_common`, `add_udp`, `add_tls_ports`, `add_http_ports`) so the port is scanned by default.

### Example A — HTTP / HTTPS check (unauthenticated Prometheus)

```yaml
ports:
  add_common: [9090]

checks:
  - id: RBS-9100
    title: Prometheus metrics exposed without authentication
    family: Unauthenticated services
    severity: medium           # 0..4 or info|low|medium|high|critical
    cvss: 5.3
    intrusive: false           # if true, skipped when safe_mode=true or active_checks=false
    description: Prometheus /metrics is reachable without credentials.
    solution: Restrict access or place Prometheus behind an authenticating proxy.

probes:
  - id: prometheus-unauth
    protocol: http_any         # http | https | http_any | tcp | udp
    ports: [9090]              # omit or [] to run on any HTTP(S) port
    method: GET                # default GET
    path: /metrics             # "/" reuses the already-fetched root response
    match:
      status: [200]
      body_contains: ["prometheus_build_info"]
      body_regex: 'version="([^"]+)"'   # capture group 1 -> {{version}} & service.version
    service:
      name: prometheus
      product: Prometheus
      cpe:
        part: a
        vendor: prometheus
        product: prometheus
    finding:
      check_id: RBS-9100
      evidence: "GET /metrics exposed Prometheus {{version}} without authentication."
```

### Example B — TCP banner/protocol check

```yaml
ports:
  add_common: [9999]
  add_discovery_tcp_large: [502, 102] # optional: extend large-subnet (>1024 hosts) TCP discovery list

checks:
  - id: RBS-9101
    title: Custom debug daemon exposed
    family: Unauthenticated services
    severity: high
    cvss: 7.5
    description: The debug service answered a status command without authentication.
    solution: Disable the debug listener or bind it to localhost.

probes:
  - id: custom-debug-tcp
    protocol: tcp
    ports: [9999]
    send: "STATUS\r\n"         # or send_hex: "aa550001" (mutually exclusive)
    match:
      body_prefix: "OK "       # or prefix_hex: "bb66"
      body_regex: 'OK v([0-9.]+)'
    service:
      name: custom-debug
      product: CustomDebug
    finding:
      check_id: RBS-9101
      evidence: "STATUS answered version {{version}} without authentication."
```

### Example C — UDP check

```yaml
ports:
  add_udp: [5683]

checks:
  - id: RBS-9102
    title: CoAP endpoint responding over UDP
    family: Network services
    severity: info
    description: A CoAP service answered a discovery request over UDP.
    solution: Restrict UDP/5683 to trusted subnets.

probes:
  - id: coap-udp
    protocol: udp
    ports: [5683]
    safe_skip: true            # skipped when policy.safe_mode=true
    send_hex: "40011234bb2e77656c6c2d6b6e6f776e04636f7265"
    match:
      prefix_hex: "60"
    service:
      name: coap
      product: CoAP
    finding:
      check_id: RBS-9102
      evidence: "CoAP /.well-known/core answered over UDP."
```

### Example D — Adding CPE banner rules, OT ports, crypto lists, or disabling built-ins

```yaml
# Disable a noisy check or tune its severity
checks:
  - id: RBS-1501
    disabled: true
  - id: RBS-1003
    severity: medium
    cvss: 4.3

# Disable a built-in probe
probes:
  - id: ssdp-udp-exposed
    disabled: true

# Add a banner rule so redborder-webui matches its CPE against NVD/KEV/EPSS
banner_rules:
  - regex: 'Envoy/([0-9][\w.]*)'
    product: Envoy
    part: a
    vendor: envoyproxy
    cpe_product: envoy
    service: http

# Mark an additional OT port, TLS-first port, or HTTP-first port
ports:
  add_common: [5020]
  add_tls_ports: [9444]
  add_http_ports: [8085]
  ot_ports:
    5020:
      name: Custom Modbus Proxy
      allow_tls: false
      verify_non_ot: false

# Tighten TLS/SSH crypto rules
crypto:
  ssh:
    weak_kex: ["diffie-hellman-group14-sha256"]
  tls:
    min_rsa_bits: 3072
    expiring_days: 45
```

---

## 3. Safe Mode & Active Checks Behavior

The probe runner (`internal/fingerprint/templates.go`) enforces safety **before transmitting any packet on the wire**:
- If a probe has `safe_skip: true`, it is skipped whenever `policy.safe_mode == true`.
- If a probe's `finding.check_id` references a check with `intrusive: true`, the probe is skipped whenever `policy.safe_mode == true` OR `policy.active_checks == false`.

---

## 4. Validating Rules Before Scanning

Always validate your YAML files (for example in a Chef cookbook `notifies` check or CI):

```bash
# Validate installed rules (default /etc/rb-scanner/rules.d)
rb-scanner validate-rules

# Validate a custom directory (or repo rules/ during development)
rb-scanner validate-rules -rules-dir ./rules

# Inspect the merged check catalog JSON sent to redborder-webui
rb-scanner checks -rules-dir ./rules
```

Validation uses strict YAML decoding (`KnownFields(true)`) and fails fast on:
- Unknown/typoed YAML field names
- Invalid port numbers (outside `1..65535`)
- Invalid regular expressions or hex strings
- Probes referencing a `check_id` not present in the merged `checks` catalog
- Invalid `protocol` (must be `http`, `https`, `http_any`, `tcp`, or `udp`) or `severity` (must be `0..4` or `info|low|medium|high|critical`)
- Missing or empty rules directories

---

## 5. Adding a Stateful / Binary Protocol Check (Go Code)

Checks that require multi-step handshakes, binary framing, or cryptographic parsing (such as STARTTLS upgrades, SMB/NTLM, ASN.1/BER, BSON, SSH KEXINIT, or new x509 certificate checks) are implemented in Go under `internal/fingerprint/`:

1. **Register the check metadata in YAML** (`rules/00-checks.yaml` or a custom `*.yaml` file) with a stable `RBS-XXXX` ID.
2. **Add the Go constant** (optional convenience) in `internal/checks/catalog.go`.
3. **Implement the protocol handler** in `internal/fingerprint/` (`services.go`, `starttls.go`, `tls.go`, `ssh.go`, `smb.go`, or `udp.go`) and emit the finding with:
   ```go
   a.finding("RBS-XXXX", "human-readable evidence")
   ```
   `a.finding(...)` automatically looks up the check definition in the loaded `*rules.Pack`, enforces `intrusive` / `safe_mode` / `active_checks`, and silently skips the finding if an operator disabled that check in YAML.
4. **Add a local-listener unit test** in `internal/fingerprint/features_test.go` and verify with:
   ```bash
   make lint
   make test-race
   ```
