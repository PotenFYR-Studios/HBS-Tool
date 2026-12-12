# Asset management module — design & delivery plan

Status: **decisions locked** (client, 2026-12). Written after the 2026-12 client
request for a read-only asset-management view in HBS, with remote remediation and
screen sharing expected later.

This document is deliberately explicit about what is cheap, what is expensive,
and what is not achievable. The product is sold on "read-only, no surprises";
the asset module must not weaken that.

---

## 1. Goal and non-goals

**Goal (now).** A per-host asset record that answers "what is on this machine and
how is it behaving": hardware, firmware, OS build and patch level, disks and free
space, resource usage, network adapters and routes, listening ports and live
connections, services and their state, installed software with versions, local
accounts and groups, AD/domain membership, applied GPO and RSoP results,
firewall/AV/EDR/XDR/DLP presence and health, scheduled tasks, features and roles,
and the security posture of each of those.

**Non-goals (now).**

- No modification of the host *in this release*. The client decided one agent
  will eventually read **and** act, so the agent is built with a capability
  envelope from day one (§7): read capabilities are always on, write
  capabilities exist in the binary but are inert unless (a) the install enabled
  them and (b) the dashboard issues a scoped, time-boxed action authorization.
  Until that is switched on, behaviour and the documented guarantee are
  unchanged: reads, one sealed file out, no network unless `--push`.
- No screen capture, no remote shell, no service control, no software install.
  Those are a different product surface (see §7) and need their own consent,
  agent and authorization model.
- No continuous agent/daemon. The current model is a scheduled one-shot scan.
  A background collector changes the threat model, the installer, the update
  path and the "no network" guarantee — that is a separate decision.

---

## 2. Why this is a real project, not a page

The existing report already carries checks and a `metadata` block. A check says
"this control passes/fails"; an asset record says "these are the facts". They
have different shapes, volumes and lifetimes:

| | Checks (today) | Asset inventory |
|---|---|---|
| Volume | 368 rows, ~50–300 KB | 2 000–8 000 rows, 2–8 MB JSON |
| Semantics | evaluated control + evidence | raw facts + provenance |
| Change rate | per policy change | per install/patch/boot |
| Retention | keep raw for audit | needs snapshots + diffs |

So the asset module is a **new report block, new storage, new query and new UI**,
plus a large collection surface on two platforms. The work is roughly:

- Rust collection: **~1 500–2 500 lines** across Linux/Windows, with per-field
  fallbacks and provenance (which source produced the value).
- Schema/envelope: additive `assets` object with its own version, bounded sizes,
  and a "capability" list so the dashboard can tell "not collected" from "absent".
- Dashboard: 3–5 tables, a query layer, a detail page, cross-host search.
- Tests: fixture-driven parser tests per platform, size/redaction tests, API and
  E2E coverage.

That is 3–5 focused weeks, not an afternoon. What follows is the plan I would
execute, in slices that are each independently shippable.

---

## 3. Two binaries, on purpose

The client's decision (2026-12) settled the shape: **asset management is not the
scanner's job.**

| | `hbs-extractor` (scanner) | `hbs-agent` (asset agent) |
|---|---|---|
| Lifetime | one shot, exits | installed service, starts at boot |
| Guarantee | read-only, single sealed file, no network unless `--push` | read-only collection, continuous, talks only to the dashboard |
| Output | sealed `.hbs` report (checks) | JSON snapshots (assets) + heartbeat |
| Cadence | scheduled per engagement | every `--interval` seconds, forever |

Keeping them separate is what lets both be honest: the scanner's "writes one
file, never touches the network" promise is unverifiable the moment it also runs
a 24/7 loop, and an agent that must stay resident should not be re-engineered
into a one-shot CLI. The collectors are shared code (`agent/src/collect/`), so
neither binary duplicates the field matrix.

### The agent (`agent/`)

- `hbs-agent --interval 300` collects and writes `current.json` / `previous.json`
  (rotation) plus `status.json` under the data directory, then sleeps.
- `--once` collects a single snapshot and exits (CI, smoke tests, troubleshooting).
- `--install` / `--uninstall` write a real service: a systemd unit with
  `Restart=always`, `ProtectSystem=strict`, `ReadWritePaths=<data dir>` and
  `NoNewPrivileges=true` on Linux; `sc create ... start= auto` on Windows.
- `--endpoint` + `--token-file` push the snapshot with a bearer token. Refusing
  to push without a token is enforced at argument parsing.
- Host access is an explicit `Env` trait: named file reads (≤1 MiB) and a fixed
  program list (`systemctl`, `ss`, `dpkg-query`, `rpm`, `apk`, `pacman`,
  `zypper`, `powershell`). There is no directory walk and no shell, so
  "read-only" is enforceable by review.
- Provenance first: every domain reports a capability (`ok`, `partial`,
  `unavailable`, `denied`), lists carry `truncated` flags, and counts are always
  present even when the data is not.

## 3b. Data flow

```
 collect (Rust, read-only)                    transport (optional push)
 ┌──────────────────────────┐                 ┌────────────────────────┐
 │ assets collector         │  report JSON    │ envelope (AEAD)        │
 │  ├ windows: CIM/WMI,     │ ──────────────► │  └ Noise/mTLS channel  │
 │  │  registry, root\rsop, │  + assets block │      (see §6)          │
 │  │  SecurityCenter2,     │                 └───────────┬────────────┘
 │  │  Get-Net*, hotfix     │                             │
 │  └ linux: /sys, /proc,   │                             ▼
 │     dpkg/rpm, systemd,   │                 ┌────────────────────────┐
 │     ss, nft/ufw, auditd  │                 │ dashboard ingest       │
 └──────────────────────────┘                 │  asset_snapshots       │
                                              │  asset_items (typed)   │
                                              │  asset_deltas          │
                                              └───────────┬────────────┘
                                                          │
                                              ┌───────────▼────────────┐
                                              │ Assets UI: search,     │
                                              │ host record, diffs     │
                                              └────────────────────────┘
```

Design rules:

1. **Additive only.** `assets` is a new top-level key. An old dashboard ignores
   it; a new dashboard says "not collected" for old reports. No schema bump of
   the existing report version is required.
2. **Provenance per field.** Every value carries `source` (e.g. `Win32_Processor`,
   `/proc/cpuinfo`, `registry:Uninstall`). When a field is missing the dashboard
   shows why (unavailable / access denied / not applicable), never a blank.
3. **Capability manifest.** The collector emits `assets.capabilities` listing the
   domains it attempted, so "no antivirus found" is distinguishable from "could
   not query SecurityCenter2".
4. **Bounded.** Hard caps per collection (software ≤ 5 000 entries, connections
   ≤ 2 000, event gaps trimmed) with an explicit `truncated: true` marker.
5. **No secrets.** Values pass the existing `redact` pipeline. No password
   hashes, no product keys, no tokens, no certificate private material.

---

## 4. Field inventory (what "everything" means)

Grouped by domain, with the Windows source and the Linux source. Anything marked
⚠ needs elevated rights or is unreliable and must degrade with a reason.

### Hardware & firmware
CPU (model, vendor, cores/threads, base clock, microcode), memory modules
(capacity, speed, manufacturer, part number), disks (model, serial, media type,
health/SMART where readable), GPU, motherboard/BIOS (vendor, version, date,
Secure Boot state, TPM present/version), chassis type, serial numbers.
*Windows:* `Win32_Processor`, `Win32_PhysicalMemory`, `Win32_DiskDrive`,
`Win32_BIOS`, `Win32_BaseBoard`, `Win32_Tpm`, `Get-CimInstance`. ⚠ SMART needs
vendor tooling or `Get-PhysicalDisk` + Storage reliability counters.
*Linux:* `/sys/class/dmi/id/*`, `/proc/cpuinfo`, `/sys/block/*/device`,
`lsblk -J`, `smartctl` if present. ⚠

### OS, patch, lifecycle
Build/UBR, edition, install date, last boot, uptime, kernel + loaded modules,
support status (end-of-life), pending reboot flags, hotfix list with installed
dates, update policy (WSUS/WU target group), feature updates.
*Windows:* `Win32_OperatingSystem`, `Win32_QuickFixEngineering`, registry
`Uninstall` + `WindowsUpdate`, `Get-WindowsUpdateLog` no (heavy) — use
`Microsoft.Update.Session` search results only if allowed.
*Linux:* `/etc/os-release`, `uname -r`, `/proc/uptime`, `dpkg-query -W` /
`rpm -qa`, `needsrestart`, `unattended-upgrades` config.

### Software
Installed programs (name, version, publisher, install date, install location,
architecture, scope user/machine), store apps (name, version, publisher),
runtime frameworks, browser extensions (per-profile, if allowed), drivers
(name, version, provider, date, signed, vulnerable-driver match against the
Microsoft blocklist), services binaries ownership.
*Windows:* registry `Uninstall` (both hives + WOW6432Node), `Get-AppxPackage`,
`Get-CimInstance Win32_PnPSignedDriver`, `Get-WindowsDriver`.
*Linux:* package managers + `/usr/share/applications`, snap/flatpak lists.

### Services, drivers, scheduled work
Name, display name, state, start mode, logon account, binary path (unquoted
path flag), dependencies, delayed start, service SID type, per-service
recovery; kernel drivers with signature state; scheduled tasks with author,
action, trigger, last result; cron/at/systemd timers.
*Windows:* `Get-CimInstance Win32_Service`, `Win32_SystemDriver`,
`Get-ScheduledTask | Get-ScheduledTaskInfo`.
*Linux:* `systemctl list-units --all --output=json`, `crontab -l` per user,
`/etc/cron.*`, `/etc/systemd/system`.

### Network: adapters, addressing, routes, DNS
Per adapter: name, description, MAC, MTU, speed, media state, link speed, type
(physical/virtual/VPN/loopback), VLAN, IP addresses (v4/v6, prefix), gateway,
DNS servers and search suffixes, DHCP vs static, DNS registration, WoL state,
offload flags; routing table with metrics; ARP/neighbour table summary.
*Windows:* `Get-NetAdapter`, `Get-NetIPAddress`, `Get-NetRoute`,
`Get-DnsClientServerAddress`, `Get-NetNeighbor`.
*Linux:* `/sys/class/net/*`, `ip -j addr`, `ip -j route`, `resolvectl status`,
`/proc/net/arp`.

### Sockets and traffic
Listening sockets (proto, address, port, PID, process, owner), established
connections with remote endpoint and state, per-adapter byte counters and error
counters, top talkers by process (where the OS exposes it), firewall rule count
and default policy per profile.
*Windows:* `Get-NetTCPConnection`, `Get-NetUDPEndpoint`, `Get-NetAdapterStatistics`,
`Get-NetFirewallProfile`, `Get-NetFirewallRule` (counts + a bounded sample).
*Linux:* `ss -tulpn`, `ss -tanp state established`, `/proc/net/dev`,
`nft list ruleset` / `ufw status verbose` (bounded).

### Accounts, groups, domain
Local users (name, SID/RID, enabled, last logon, password age, lockout, groups,
profile path, logon script), local groups and membership, privileged group
inventory, Kerberos tickets summary (no contents), domain membership (domain,
OU, site, DC list), trust summary, LAPS presence, cached credentials count.
*Windows:* `Get-LocalUser`, `Get-LocalGroupMember`, `Win32_ComputerSystem`,
`dsregcmd /status`, registry `Cache`, LAPS registry keys.
*Linux:* `/etc/passwd`, `/etc/group`, `getent`, `sssd`/`realm list`, `klist`.

### Policy and GPO (Windows-centric)
Applied GPO list with version and last-applied time, RSoP summary (winlogon,
security options, software installation, scripts), local security policy
(password/lockout/audit/privileges/user rights/security options), AppLocker/WDAC
policy identity, BitLocker status per volume, firewall policy source (GPO vs
local).
*Windows:* `Get-GPO -All` needs RSAT; without it use `gpresult /r /scope:computer`
parsing or registry `\SOFTWARE\Microsoft\Windows\CurrentVersion\Group Policy\*`
+ `root\rsop\computer` WMI (works without RSAT, needs rights). ⚠

### Security products and posture
AV/EDR/XDR products (name, state, signatures age, real-time on/off, tamper
protection, exclusions count), Defender/ATP configuration, ASR rules and their
mode, controlled folder access, firewall state per profile, DLP agents and
policy names, disk encryption, certificate store summary (counts + expiring
soon, never private keys), Secure Boot, Credential Guard/LSA protection,
AppLocker/WDAC, EDR sensor health where exposed, OS hardening flags (CET, VBS).
*Windows:* `root\SecurityCenter2` (AV products), `Get-MpComputerStatus`,
`Get-MpPreference`, `Get-BitLockerVolume`, `Get-AuthenticodeSignature` on a
bounded sample, registry policy keys.
*Linux:* `systemctl status` for clamav/auditd/osquery/falcon/sentinelone,
`aa-status`/`selinuxenabled`, `dmsetup table` for LUKS, `fwupdmgr` for firmware.

### Resource usage
CPU load and per-core frequency, memory total/available/committed, swap,
pagefile, disk usage per volume with growth rate (needs history → derive from
snapshots), inode usage, top processes by CPU and memory (bounded), uptime,
boot time, pending updates, thermal state, battery (laptops).
*Windows:* `Get-Counter` (sampled twice), `Win32_PerfFormattedData_*`,
`Get-Process` top N.
*Linux:* `/proc/stat` sampled, `/proc/meminfo`, `/proc/pressure/*`, `df -P`,
`ps` top N.

### Virtualisation / cloud context
Hypervisor and VM generation, cloud provider signals (DMI strings,
`cloud-init`, IMDS presence **without calling it**), container runtime.
*Windows:* `Win32_ComputerSystem.Model/Manufacturer`, registry.
*Linux:* `/sys/class/dmi/id/*`, `/proc/1/cgroup`, `/run/systemd/container`.

---

## 5. Report shape, volume and retention

```json
"assets": {
  "version": 1,
  "capabilities": { "hardware": "ok", "gpo": "denied", "dlp": "unavailable" },
  "counts": { "software": 412, "services": 288, "connections": 41 },
  "truncated": { "connections": false, "software": false },
  "hardware": { "...": "..." },
  "os": { "...": "..." },
  "software": [], "services": [], "drivers": [], "tasks": [],
  "network": { "adapters": [], "routes": [], "listeners": [], "connections": [] },
  "accounts": { "users": [], "groups": [] },
  "policy": { "gpos": [], "rsop": { "...": "..." }, "local": { "...": "..." } },
  "security": { "products": [], "defender": {}, "encryption": {}, "...": "..." },
  "resources": { "cpu": {}, "memory": {}, "volumes": [], "top": [] }
}
```

Budget and controls:

- Target **≤ 4 MB** JSON per host (≈ 500 KB sealed/gzipped); hard stop at 8 MB
  with `truncated` set and a reason per domain.
- `--asset-detail=off|summary|full` (default `summary`): `summary` keeps counts
  and top-N per domain; `full` keeps the arrays. This is what makes a 5 000-host
  fleet affordable.
- Storage: `asset_snapshots` (one row per report, hash of the normalised doc) +
  `asset_items` (typed, indexed rows for search) + deltas computed on ingest.
  Retention follows the existing report retention.
- The existing `evidence_depth` semantics apply per domain: `AuthoritativePrimary`
  (CIM/registry), `AuthoritativeFallback` (gpresult parsing), `DegradedPartial`
  (nothing readable) — never silently empty.

---

## 6. Transport and "OPSEC"

This is the part where I have to disagree with the brief as written.

**"A custom protocol so nothing can block or monitor our traffic" is not
achievable, and claiming it would be dishonest.** Facts:

- Any traffic crossing the client's network is subject to their firewall, proxy,
  TLS inspection, DLP and EDR. A security product that evades the customer's own
  monitoring looks exactly like malware to that monitoring — and to *their* SOC.
  If HBS hides from the client's security stack, the client's own incident
  response will eventually treat HBS as an intruder.
- Rolling our own crypto protocol is the single most reliable way to ship a
  vulnerability. The report payload is already AEAD-sealed (AES-256-GCM /
  ChaCha20-Poly1305, per the existing v2 envelope); the transport should add
  *standard* channel security, not a bespoke handshake.

**Decision (2026-12):** standard layers only, three of them, no bespoke crypto.

**The stack:**

1. **Outer:** TLS 1.3 to the dashboard (normal HTTPS on 443/8443). It is what
   proxies and firewalls already allow, so the traffic is allow-listable rather
   than suspicious, and the client's SOC can see *that* a channel exists.
2. **Middle:** **Noise XX** (X25519, AES-256-GCM or ChaCha20-Poly1305) *inside*
   the TLS channel, with the agent's static key bound to its extractor id at
   issuance. This is the end-to-end layer: a TLS-terminating proxy or an
   inspecting middlebox sees TLS, but cannot read or forge the Noise payload,
   and no PKI/certificate distribution is needed.
3. **Inner:** the existing sealed envelope (already AEAD, per-report key), so a
   compromised channel still yields nothing.

That is the honest version of "multiple layers": each layer is a reviewed
standard, each fails independently, and the payload stays confidential even if
one of them is terminated by the customer's own tooling.

**What no design can promise:** that the client's EDR/proxy/DLP will not *see*
the connection. Choosing TLS keeps HBS allow-listable and unremarkable; a
custom protocol that hides from the customer's monitoring would make HBS look
like malware to their SOC. Confidentiality is achieved by the inner layers, not
by pretending the traffic is invisible.

**Earlier recommendation (kept for the record):**

1. **Channel:** mTLS with pinned client certificates (or Noise XX if we prefer a
   non-X.509 handshake), X25519 key agreement, AES-256-GCM/ChaCha20-Poly1305,
   forward secrecy, replay window. Both are reviewed designs with libraries.
2. **Inner layer:** keep the existing sealed envelope inside the channel, so a
   compromised endpoint can't read other hosts' reports and an intercepted
   channel transcript is useless.
3. **Integrity and anti-replay:** per-report nonce + monotonic counter, server
   rejects replays; report signed by the issuance key (already true).
4. **Privacy in transit:** no plaintext hostnames in the URL path; bounded
   padding for size obfuscation; no metadata in query strings.
5. **Operational honesty:** publish exactly what ports/hosts it contacts, support
   an explicit allow-list entry for the client SOC, and document TLS interception
   behaviour (fail closed vs pinned). "Unblockable" is replaced by "predictable,
   allow-listable, and confidential".

If the client insists on traffic that their own controls cannot see, that is a
policy/consent decision for them to make in writing (and it may breach their
security policy) — not something a protocol choice can deliver. I will not build
"evade the customer's EDR" into a product without that documented sign-off.

The same applies to screen share and remote modification: they are **remote
control** features. They need (a) an explicit, auditable consent flow on the
endpoint, (b) a separate authorization model, (c) a different agent lifetime,
and (d) their own threat model. Sliding them into the read-only scanner would
destroy the guarantee the rest of the product rests on.

---

## 7. Later: modification and screen share (shape only)

When the client is ready, the clean split is:

- **HBS Scanner** (today): read-only, one-shot, single file out. Unchanged.
- **HBS Agent** (new, opt-in install): long-lived, outbound-only channel,
  capability tokens issued per action (`service.restart`, `software.remove`,
  `policy.apply`, `screen.view`), every action approved by a policy in the
  dashboard (who may do what, to which hosts, with what approval), fully audited,
  and revocable per host. Screen share runs inside the same channel with an
  on-screen session indicator the local user can see and stop.

Do not merge the two binaries. "The scanner can also modify things" is how a
compliance tool becomes an unmanageable remote-access trojan.

---

## 8. Delivery plan

| Phase | Content | Acceptance |
|---|---|---|
| **P0** (2–3 d) | Report `assets` skeleton: version, capabilities, counts; collect hardware/OS/volumes/adapters on Linux + Windows behind `--asset-detail`; size/redaction tests. | Smoke scan emits `assets` ≤ 1 MB at `summary`; old dashboard still ingests; `cargo test` green on both targets. |
| **P1** (1 wk) | Software, services, drivers, tasks, patches, accounts/groups, listeners/connections, resources. Provenance + caps + truncation everywhere. | Fixture tests per domain on both platforms; `full` detail under 4 MB on a real Windows host; Wine smoke shows 0 errors. |
| **P2** (1 wk) | Dashboard storage + query: snapshots, typed items, search, host asset page with domain sections and "why missing" reasons; deltas vs previous scan. | `bun test` coverage for ingest/search/delta; E2E for the asset page; 1 000-item search < 150 ms. |
| **P3** (1 wk) | Policy/GPO/RSoP, AV/EDR/XDR/DLP, BitLocker, certificates, drivers signature/vulnerable-driver match, RDSoP diff across hosts. | Parsers unit-tested against captured fixture output; Win10/11 + Server 2019/2022 + Debian/RHEL/Ubuntu matrices. |
| **P4** (1 wk) | Hardening: performance budget, caps tuning, retention, exports (xlsx/pdf), docs, and the transport work in §6 (mTLS/Noise). | Fleet-scale test (1 000 synthetic hosts), transport test suite, documented allow-list. |

Each phase is independently shippable and reversible (additive report key, new
tables, feature flag in the dashboard).

---

## 9. Decisions (resolved 2026-12)

1. **One agent, capability envelope.** The client wants a single agent that
   reads now and acts later. Accepted, with the guardrails in §7: write
   capabilities ship inert, need an install-time opt-in *and* a per-action
   authorization from the dashboard, are fully audited, and are revocable per
   host. The daily behaviour of a default install stays read-only.
2. **Transport: sealed envelope (implemented)** - X25519 + HKDF-SHA256 +
   AES-256-GCM, token carried inside the ciphertext. See §9 for what replaced
   the planned Noise XX and why.
   Traffic stays allow-listable for the client SOC; confidentiality comes from
   the two inner layers.
3. **Data envelope:** default `--asset-detail=full` (the client asked for
   everything), per-domain hard caps with `truncated` markers, target ≤ 6 MB of
   JSON per host (≈ 300–600 KB sealed, since reports are compressed). `summary`
   remains available for very large fleets.
4. **Privacy-sensitive collections: in scope**, with limits: per-user software
   and browser extension *names* are collected (no history, no URLs, no content);
   ARP/neighbour tables and process lists are bounded top-N plus counts; every
   such domain is individually disableable in the sealed config.
5. **Windows matrix:** Windows 10, 11, Server 2016/2019/2022/2025, **Server Core
   included**. The collector never depends on RSAT: GPO/RSoP comes from
   `root\rsop` WMI, accounts from NetAPI, hardware/OS from CIM, and every field
   has a registry/file fallback.

## 9. What this build actually implements

### Transport (was §6, "TLS 1.3 + Noise XX + sealed envelope")

Shipped as a **sealed envelope**, not Noise XX:

| Layer | What it does | Where |
| --- | --- | --- |
| TLS (deployment) | transport confidentiality + server authentication, terminated by the customer's proxy | operator |
| Sealed envelope | X25519 ephemeral ECDH to the dashboard's static key, HKDF-SHA256 (salt = `epk‖recipient`, info = `hbs-agent/1`), AES-256-GCM with a 12-byte random nonce and the protocol label as AAD | `agent/src/seal.rs`, `dashboard/server/seal.ts` |
| Bearer token | API token, now **inside** the ciphertext | `dashboard/server/api-tokens.ts` |

Decisions worth recording:

* **Noise XX was dropped** because it buys mutual authentication and rekeying that
  this hop does not need: the agent is not accepting anything back, the token is
  the authorisation, and the dashboard is deployed behind a proxy the customer
  controls. Hand-rolling an interactive handshake would be *more* code to get
  wrong, not less.
* **AES-256-GCM, not ChaCha20-Poly1305**: Bun's bundled OpenSSL exposes no
  `chacha20-poly1305` cipher through `node:crypto`, and the dashboard is the
  reader. Both are AEAD with the same guarantees; GCM is also hardware-accelerated
  on the server.
* **One route, two shapes**: `POST /api/agent/asset` accepts a plain bearer push
  (`Authorization: Bearer …`) or a sealed body (`{"sealed":1,…}`, token inside).
  That keeps `--endpoint` a single URL and lets a host be migrated without
  reconfiguring the dashboard.
* **Key handling**: `hbs-agent --seal-gen` prints `HBS_SEAL_KEY=<secret>` (dashboard)
  and the matching public key (each agent, via `--seal-key` or `--seal-key <file>`).
  The dashboard reads `HBS_SEAL_KEY` or `HBS_SEAL_KEY_FILE`; with neither set, a
  sealed push is answered `503 SEAL_NOT_CONFIGURED` and the plain path still works.
* **Verified on the wire**, not just in unit tests: a capture server recorded a
  real sealed push and found no `hbs_pat_` token, no `Authorization` header and no
  inventory keys in the body (44 KB of ciphertext for a `summary` snapshot). The
  shared test vector in `seal_vector()` / `seal.test.ts` is decrypted by the Bun
  side from ciphertext produced by Rust, so the two implementations cannot drift.

### Domains (was the P1 row)

| Domain | Linux | Windows |
| --- | --- | --- |
| `tasks` | `systemctl list-timers --all` + `/etc/crontab`, `/etc/cron.d`, cron spools, hourly/daily drop-ins | `Get-ScheduledTask` (name, path, state, author, action) |
| `connections` | `ss -tun state established` | `netstat -ano` ESTABLISHED rows |
| `listeners` | `ss -tulpn` (already) | `netstat -ano` LISTENING + UDP bound sockets |
| `drivers` | `/proc/modules` (size, refcount, deps, state) | `driverquery /v /fo csv` |
| `policies` | `sshd_config` (first value wins, stops at `Match`), `sudoers` NOPASSWD, six sysctls | `not_applicable` (policy is reported as `gpo`) |
| `updates` | `pacman -Qu`; APT/DNF report why they are not queried | `not_applicable` (patches are installed-only, via `Get-HotFix`) |
| `gpo` | `not_applicable` | `gpresult /r /scope computer`: domain, last applied, applied-from, applied + filtered-out objects |
| `ad` | sssd domains/services, Kerberos default realm, winbind | `Win32_ComputerSystem`: domain, part-of-domain, role |
| `dlp` | fapolicyd presence + permissive/integrity config | MDE sensor state + Defender policy keys |

Every domain still reports a capability, a truncation flag and a reason when it
cannot be read. `denied`/`unavailable` is a finding, never an empty list.

### Actions and screen capture (implemented)

The write path exists now, but it is a closed vocabulary, not a shell:

| Layer | Rule |
| --- | --- |
| Vocabulary | `service.start`, `service.stop`, `service.restart`, `file.quarantine`, `screen.frame`. `Action` is an enum; there is no "run this command" variant and no path from the network into `Command::new` outside those shapes. |
| Host policy | `<data-dir>/actions.json` must list the action, and for services the exact unit. No file = nothing allowed, reported as `denied`. |
| Approval | Queued in the dashboard, then approved by a super admin. With more than one super admin the approver must differ from the requester (two-person rule); with exactly one, self-approval is allowed and audited as `approved_self_single_admin`. |
| Transport | The command block is sealed to the agent's own X25519 key (`identity.json`), only on the sealed channel. A plain push never carries an instruction. |
| One shot | Nonce minted at approval (recorded by the agent in `nonces.json`, replay refused) and a 10-minute `notAfter`; a command the agent never reports back on is marked failed after 15 minutes. |
| Audit | `action_audit` in the dashboard (requested / approved / dispatched / succeeded / failed / rejected) **and** `<data-dir>/actions.log` on the host, written before the result leaves. |

Screen sharing is a sequence of `screen.frame` actions, not a stream: each frame is
one approved, audited request. Linux captures through `grim` (Wayland) or
ImageMagick `import` (X11); Windows captures the virtual screen through a fixed
PowerShell/System.Drawing script. The frame travels back base64 in the result (4 MB
cap), is stored once per host and served as `image/png` from
`GET /api/agent/assets/:host/screen`.

Verified end to end with a real agent: request -> approve -> sealed dispatch ->
`grim` shim capture -> local audit (`100 bytes PNG`) -> result reported ->
`#2 screen.frame done` -> the dashboard served a PNG **byte-identical** to the
captured frame. A command whose action the agent's own policy omits reports
`failed` with that reason instead of being silently dropped.

Still absent by design: **GPO preference detail beyond `gpresult`**, and any action
outside the five above (software removal, shell, file deletion - quarantine is
reversible on purpose).
