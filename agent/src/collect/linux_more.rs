//! The post-P0 Linux domains: scheduled work, open connections, kernel modules,
//! policy files, pending updates, directory-service membership and the local
//! DLP-style control.
//!
//! Same contract as `linux`: every domain reports a capability, every list is
//! bounded and every parser is pure so it can be tested against captured output.

use serde_json::{json, Map, Value};

use super::{clip, truncate, Detail, Doc, CAP_NA, CAP_OK, CAP_PARTIAL, CAP_UNAVAILABLE};
use crate::env::Env;

const MAX_SCHEDULED: usize = 1000;
const MAX_CONNECTIONS: usize = 400;
const MAX_MODULES: usize = 600;
const MAX_SUDOERS: usize = 200;
const MAX_UPDATES: usize = 400;
const SAMPLE: usize = 40;

pub fn collect(env: &mut dyn Env, detail: Detail, doc: &mut Doc) {
    tasks(env, detail, doc);
    connections(env, detail, doc);
    drivers(env, detail, doc);
    policies(env, detail, doc);
    updates(env, detail, doc);
    directory_service(env, doc);
    dlp(env, doc);
    // Group Policy is a Windows concept; on Linux the equivalent evidence is the
    // local policy files reported above, so this is `not_applicable`, not a gap.
    doc.cap("gpo", CAP_NA);
}

// ---------------------------------------------------------------------------
// Scheduled work
// ---------------------------------------------------------------------------

/// One `systemctl list-timers` row: the unit it triggers plus the schedule text.
pub fn parse_timers(raw: &str) -> Vec<Value> {
    let mut rows = Vec::new();
    for line in raw.lines() {
        let tokens: Vec<&str> = line.split_whitespace().collect();
        if tokens.len() < 4 || line.trim_start().starts_with("NEXT") {
            continue;
        }
        let activates = tokens[tokens.len() - 1];
        let unit = tokens[tokens.len() - 2];
        if !unit.ends_with(".timer") {
            continue;
        }
        let timing = tokens[..tokens.len() - 2].join(" ");
        rows.push(json!({
            "kind": "systemd-timer",
            "unit": clip(unit),
            "activates": if activates == "-" { Value::Null } else { json!(clip(activates)) },
            "schedule": clip(&timing),
        }));
    }
    rows
}

/// Cron entries from one file. Schedule = the five time fields (or one `@word`),
/// command = the remainder, which is what an operator actually reads.
pub fn parse_cron(raw: &str, source: &str) -> Vec<Value> {
    let mut rows = Vec::new();
    for (index, line) in raw.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut fields = trimmed.split_whitespace();
        let Some(first) = fields.next() else { continue };
        // `NAME=value` sets an environment variable for later lines.
        if first.contains('=') && !first.starts_with('@') {
            continue;
        }
        let (schedule, rest) = if first.starts_with('@') {
            let rest: Vec<&str> = fields.collect();
            (first.to_string(), rest.join(" "))
        } else {
            let mut parts = vec![first];
            for _ in 0..4 {
                match fields.next() {
                    Some(part) => parts.push(part),
                    None => break,
                }
            }
            if parts.len() < 5 {
                continue;
            }
            (parts.join(" "), fields.collect::<Vec<&str>>().join(" "))
        };
        if rest.is_empty() {
            continue;
        }
        rows.push(json!({
            "kind": "cron",
            "source": clip(source),
            "line": index + 1,
            "schedule": clip(&schedule),
            "command": clip(&rest),
        }));
    }
    rows
}

fn tasks(env: &mut dyn Env, detail: Detail, doc: &mut Doc) {
    let timers = env
        .cmd(
            "systemctl",
            &["list-timers", "--all", "--no-pager", "--no-legend"],
        )
        .map(|raw| parse_timers(&raw))
        .unwrap_or_default();

    let mut cron = Vec::new();
    let mut cron_denied = false;
    if let Some(raw) = env.read("/etc/crontab") {
        cron.extend(parse_cron(&raw, "/etc/crontab"));
    }
    for dir in [
        "/etc/cron.d",
        "/etc/cron.hourly",
        "/etc/cron.daily",
        "/etc/cron.weekly",
        "/etc/cron.monthly",
        "/var/spool/cron/crontabs",
        "/var/spool/cron",
    ] {
        let names = env.list(dir);
        if dir.contains("cron.d") || dir.contains("spool") {
            // An existing spool directory that enumerates to nothing is either
            // empty or not readable by this account; either way the count is not
            // trustworthy, so the domain is downgraded to `partial`.
            if names.is_empty() && env.exists(dir) && dir.contains("spool") {
                cron_denied = true;
            }
            for name in names {
                let path = format!("{dir}/{name}");
                if let Some(raw) = env.read(&path) {
                    cron.extend(parse_cron(&raw, &path));
                }
            }
        } else {
            // Hourly/daily/... hold executables, not schedules.
            for name in names {
                cron.push(json!({
                    "kind": "cron-drop-in",
                    "source": clip(&format!("{dir}/{name}")),
                    "line": Value::Null,
                    "schedule": clip(dir),
                    "command": clip(&name),
                }));
            }
        }
    }

    let total = timers.len() + cron.len();
    doc.count("timers", timers.len());
    doc.count("cron_entries", cron.len());
    doc.count("scheduled_tasks", total);

    let mut items: Vec<Value> = timers.into_iter().chain(cron).collect();
    let clipped = truncate(&mut items, detail.items(MAX_SCHEDULED, SAMPLE));
    if clipped {
        doc.truncated("tasks");
    }
    doc.put("tasks", Value::Array(items));
    doc.cap(
        "tasks",
        if total == 0 && cron_denied {
            CAP_UNAVAILABLE
        } else if cron_denied {
            CAP_PARTIAL
        } else {
            CAP_OK
        },
    );
    if cron_denied {
        doc.error("tasks", "cron spool not readable without elevation");
    }
}

// ---------------------------------------------------------------------------
// Connections
// ---------------------------------------------------------------------------

/// Established connections from `ss -tun state established`.
///
/// With a `state` filter `ss` prints no State column (`Netid Recv-Q Send-Q Local
/// Peer`), so the two queue columns are detected numerically and the state is
/// the one the caller filtered on.
pub fn parse_connections(raw: &str) -> Vec<Value> {
    let mut rows = Vec::new();
    for line in raw.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with("Netid") || line.starts_with("Recv-Q") {
            continue;
        }
        // `-p` appends `users:(("sshd",pid=1,fd=3))`, which contains spaces.
        let line = line.split("users:(").next().unwrap_or(line);
        let tokens: Vec<&str> = line.split_whitespace().collect();
        if tokens.len() < 5 {
            continue;
        }
        let has_state = tokens[1].parse::<u64>().is_err();
        let base = if has_state { 2 } else { 1 };
        if tokens.len() < base + 4 {
            continue;
        }
        let local = tokens[base + 2];
        let peer = tokens[base + 3];
        let split = |value: &str| -> (Value, Value) {
            // Port comes after any interface scope (`addr%iface:port`), so split
            // on ':' first and only then drop the `%iface` suffix.
            match value.rsplit_once(':') {
                Some((host, port)) => (
                    json!(clip(host.split('%').next().unwrap_or(host))),
                    port.parse::<u16>().map(|p| json!(p)).unwrap_or(Value::Null),
                ),
                None => (
                    json!(clip(value.split('%').next().unwrap_or(value))),
                    Value::Null,
                ),
            }
        };
        let (local_host, local_port) = split(local);
        let (peer_host, peer_port) = split(peer);
        rows.push(json!({
            "proto": clip(tokens[0]),
            "state": if has_state { clip(tokens[1]) } else { "established".to_string() },
            "local": { "address": local_host, "port": local_port },
            "peer": { "address": peer_host, "port": peer_port },
        }));
    }
    rows
}

fn connections(env: &mut dyn Env, detail: Detail, doc: &mut Doc) {
    let raw = env.cmd("ss", &["-tun", "state", "established"]);
    let Some(raw) = raw else {
        doc.cap("connections", CAP_UNAVAILABLE);
        doc.error("connections", "ss not available");
        return;
    };
    let mut rows = parse_connections(&raw);
    doc.count("connections_established", rows.len());
    doc.count_value(
        "connections_peers",
        json!(rows
            .iter()
            .filter_map(|row| row["peer"]["address"].as_str())
            .collect::<std::collections::BTreeSet<_>>()
            .len()),
    );
    if truncate(&mut rows, detail.items(MAX_CONNECTIONS, SAMPLE)) {
        doc.truncated("connections");
    }
    doc.put("connections", Value::Array(rows));
    doc.cap("connections", CAP_OK);
}

// ---------------------------------------------------------------------------
// Kernel modules ("drivers")
// ---------------------------------------------------------------------------

/// `/proc/modules`: name, size, refcount, dependencies, state, address.
pub fn parse_modules(raw: &str) -> Vec<Value> {
    let mut rows = Vec::new();
    for line in raw.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 6 {
            continue;
        }
        let dependencies: Vec<&str> = if fields[3] == "-" {
            Vec::new()
        } else {
            fields[3].split(',').filter(|d| !d.is_empty()).collect()
        };
        rows.push(json!({
            "name": clip(fields[0]),
            "size_bytes": fields[1].parse::<u64>().ok(),
            "used_by": fields[2].parse::<u32>().ok(),
            "depends_on": dependencies.iter().map(|d| clip(d)).collect::<Vec<_>>(),
            "state": clip(fields[4]),
        }));
    }
    rows
}

fn drivers(env: &mut dyn Env, detail: Detail, doc: &mut Doc) {
    let Some(raw) = env.read("/proc/modules") else {
        doc.cap("drivers", CAP_UNAVAILABLE);
        doc.error("drivers", "/proc/modules unreadable");
        return;
    };
    let mut rows = parse_modules(&raw);
    doc.count("kernel_modules", rows.len());
    doc.count_value(
        "kernel_modules_in_use",
        json!(rows
            .iter()
            .filter(|row| row["used_by"].as_u64().unwrap_or(0) > 0)
            .count()),
    );
    if truncate(&mut rows, detail.items(MAX_MODULES, SAMPLE)) {
        doc.truncated("drivers");
    }
    doc.put(
        "drivers",
        json!({ "kind": "kernel-modules", "modules": rows }),
    );
    doc.cap("drivers", CAP_OK);
}

// ---------------------------------------------------------------------------
// Local policy
// ---------------------------------------------------------------------------

/// Security-relevant `sshd_config` directives, lowercased. First occurrence
/// wins, matching sshd's "first obtained value" rule.
pub fn parse_sshd_config(raw: &str) -> Map<String, Value> {
    let mut map = Map::new();
    for line in raw.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.split_whitespace();
        let Some(key) = parts.next() else { continue };
        let value = parts.collect::<Vec<&str>>().join(" ");
        let key = key.to_ascii_lowercase();
        if key == "match" {
            // Includes after `Match` apply conditionally; stop to avoid
            // reporting a block's value as the global one.
            break;
        }
        if map.len() >= 48 {
            break;
        }
        map.entry(key).or_insert_with(|| json!(clip(&value)));
    }
    map
}

/// Lines granting passwordless sudo, which is the privilege-escalation fact an
/// operator cares about in a policy review.
pub fn parse_sudoers(raw: &str, source: &str) -> Vec<Value> {
    let mut rows = Vec::new();
    for (index, line) in raw.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || !trimmed.contains("NOPASSWD:") {
            continue;
        }
        let who = trimmed
            .split_whitespace()
            .next()
            .map(clip)
            .unwrap_or_default();
        rows.push(json!({
            "source": clip(source),
            "line": index + 1,
            "principal": who,
            "rule": clip(trimmed),
        }));
    }
    rows
}

fn sysctl(env: &mut dyn Env, path: &str) -> Value {
    env.read(path)
        .map(|raw| json!(clip(&raw)))
        .unwrap_or(Value::Null)
}

fn policies(env: &mut dyn Env, detail: Detail, doc: &mut Doc) {
    let sshd = env
        .read("/etc/ssh/sshd_config")
        .map(|raw| parse_sshd_config(&raw));

    let mut sudoers = Vec::new();
    let mut sudoers_unreadable = false;
    match env.read("/etc/sudoers") {
        Some(raw) => sudoers.extend(parse_sudoers(&raw, "/etc/sudoers")),
        None => sudoers_unreadable = true,
    }
    for name in env.list("/etc/sudoers.d") {
        let path = format!("/etc/sudoers.d/{name}");
        match env.read(&path) {
            Some(raw) => sudoers.extend(parse_sudoers(&raw, &path)),
            None => sudoers_unreadable = true,
        }
    }

    doc.count("sudoers_nopasswd", sudoers.len());
    let mut sample = sudoers;
    if truncate(&mut sample, detail.items(MAX_SUDOERS, SAMPLE)) {
        doc.truncated("policies");
    }

    doc.put(
        "policies",
        json!({
            "sshd": sshd,
            "sudoers_nopasswd": sample,
            "sysctl": {
                "randomize_va_space": sysctl(env, "/proc/sys/kernel/randomize_va_space"),
                "dmesg_restrict": sysctl(env, "/proc/sys/kernel/dmesg_restrict"),
                "kptr_restrict": sysctl(env, "/proc/sys/kernel/kptr_restrict"),
                "ip_forward": sysctl(env, "/proc/sys/net/ipv4/ip_forward"),
                "rp_filter": sysctl(env, "/proc/sys/net/ipv4/conf/all/rp_filter"),
                "tcp_syncookies": sysctl(env, "/proc/sys/net/ipv4/tcp_syncookies"),
            },
        }),
    );
    let state = if sshd.is_some() {
        CAP_OK
    } else if sudoers_unreadable {
        CAP_PARTIAL
    } else {
        CAP_UNAVAILABLE
    };
    doc.cap("policies", state);
    if sudoers_unreadable {
        doc.error("policies", "/etc/sudoers not readable without elevation");
    }
}

// ---------------------------------------------------------------------------
// Pending updates (patch management)
// ---------------------------------------------------------------------------

/// `pacman -Qu` rows: `name current -> available`.
pub fn parse_pacman_updates(raw: &str) -> Vec<Value> {
    let mut rows = Vec::new();
    for line in raw.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let mut parts = line.split_whitespace();
        let Some(name) = parts.next() else { continue };
        let current = parts.next();
        let arrow = parts.next();
        let available = parts.next();
        rows.push(json!({
            "name": clip(name),
            "current": current.map(clip),
            "available": if arrow == Some("->") { available.map(clip) } else { None::<String> },
        }));
    }
    rows
}

fn updates(env: &mut dyn Env, detail: Detail, doc: &mut Doc) {
    let mut rows = Vec::new();
    let mut reason = None;
    if env.cmd("pacman", &["-Qq"]).is_some() {
        match env.cmd("pacman", &["-Qu"]) {
            // `pacman -Qu` exits 1 when nothing is pending, so "no output" and
            // "command failed" are the same signal here; both mean "none".
            Some(raw) => rows = parse_pacman_updates(&raw),
            None => rows = Vec::new(),
        }
    } else if env.exists("/usr/bin/dpkg-query") && env.exists("/var/lib/dpkg/status") {
        reason = Some("pending updates need `apt-get -s upgrade` (not an allowlisted query)");
    } else if env.exists("/usr/bin/rpm") {
        reason = Some("pending updates need `dnf check-update` (refreshes metadata, not run)");
    } else {
        reason = Some("no supported package manager found");
    }

    doc.count("pending_updates", rows.len());
    let mut sample = rows;
    if truncate(&mut sample, detail.items(MAX_UPDATES, SAMPLE)) {
        doc.truncated("updates");
    }
    doc.put("updates", json!({ "pending": sample }));

    match reason {
        Some(message) => {
            doc.cap("updates", CAP_PARTIAL);
            doc.error("updates", message);
        }
        None => doc.cap("updates", CAP_OK),
    }
}

// ---------------------------------------------------------------------------
// Directory service membership (the Linux counterpart of domain join)
// ---------------------------------------------------------------------------

fn directory_service(env: &mut dyn Env, doc: &mut Doc) {
    let sssd = env.read("/etc/sssd/sssd.conf").map(|raw| {
        let mut domains = Vec::new();
        let mut services = Vec::new();
        for line in raw.lines() {
            let line = line.trim();
            if let Some((key, value)) = line.split_once('=') {
                let key = key.trim().to_ascii_lowercase();
                if key == "domains" {
                    domains = value
                        .split(',')
                        .map(|d| clip(d.trim()))
                        .filter(|d| !d.is_empty())
                        .collect();
                } else if key == "services" {
                    services = value
                        .split(',')
                        .map(|d| clip(d.trim()))
                        .filter(|d| !d.is_empty())
                        .collect();
                }
            }
        }
        json!({ "domains": domains, "services": services })
    });
    let krb5 = env.read("/etc/krb5.conf").map(|raw| {
        let mut realm = Value::Null;
        for line in raw.lines() {
            if let Some((key, value)) = line.split_once('=') {
                if key.trim().eq_ignore_ascii_case("default_realm") {
                    realm = json!(clip(value.trim().trim_end_matches('}').trim()));
                }
            }
        }
        json!({ "default_realm": realm })
    });

    let joined = sssd
        .as_ref()
        .map(|sssd| {
            !sssd["domains"]
                .as_array()
                .map(Vec::is_empty)
                .unwrap_or(true)
        })
        .unwrap_or(false);
    doc.count_value("ad_joined", json!(joined));
    doc.put(
        "ad",
        json!({
            "joined": joined,
            "sssd": sssd,
            "kerberos": krb5,
            "winbind": env.exists("/etc/samba/smb.conf"),
        }),
    );
    let state = if joined {
        CAP_OK
    } else if sssd.is_some() || krb5.is_some() {
        CAP_PARTIAL
    } else {
        CAP_NA
    };
    doc.cap("ad", state);
}

// ---------------------------------------------------------------------------
// DLP control presence
// ---------------------------------------------------------------------------

fn dlp(env: &mut dyn Env, doc: &mut Doc) {
    // fapolicyd is the Linux "what may execute / reach removable media" control
    // that a DLP conversation maps to; its absence is a real finding, stated as
    // `unavailable` with the reason rather than an empty domain.
    let Some(raw) = env.read("/etc/fapolicyd/fapolicyd.conf") else {
        doc.put("dlp", json!({ "control": "fapolicyd", "present": false }));
        doc.cap("dlp", CAP_UNAVAILABLE);
        doc.error(
            "dlp",
            "fapolicyd not installed (no file/execution policy control)",
        );
        return;
    };
    let mut config = Map::new();
    for line in raw.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some((key, value)) = line.split_once('=') {
            config.insert(key.trim().to_ascii_lowercase(), json!(clip(value.trim())));
        }
    }
    doc.put(
        "dlp",
        json!({
            "control": "fapolicyd",
            "present": true,
            "permissive": config.get("permissive"),
            "integrity": config.get("integrity"),
            "config_keys": config.len(),
            "rules": env.exists("/etc/fapolicyd/rules.d"),
        }),
    );
    doc.cap("dlp", CAP_OK);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::env::FakeEnv;

    #[test]
    fn timers_take_the_unit_from_the_right_edge() {
        let raw = "Mon 2026-12-14 00:00:00 IST  1 day left  Sun 2026-12-07 00:00:00 IST  1 week ago  logrotate.timer  logrotate.service\n\
                   n/a  n/a  -  -  hbs-agent.timer  hbs-agent.service\n";
        let rows = parse_timers(raw);
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0]["unit"], "logrotate.timer");
        assert_eq!(rows[0]["activates"], "logrotate.service");
        assert_eq!(rows[1]["activates"], "hbs-agent.service");
    }

    #[test]
    fn cron_keeps_schedule_and_command_and_skips_noise() {
        let raw = "# comment\nSHELL=/bin/sh\n17 *\t* * *\troot    cd / && run-parts --report /etc/cron.hourly\n@reboot root /usr/bin/thing --flag\n";
        let rows = parse_cron(raw, "/etc/crontab");
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0]["schedule"], "17 * * * *");
        assert_eq!(
            rows[0]["command"],
            "root cd / && run-parts --report /etc/cron.hourly"
        );
        assert_eq!(rows[1]["schedule"], "@reboot");
        assert_eq!(rows[1]["line"], 4);
    }

    #[test]
    fn connections_handle_the_filtered_shape_and_ipv6() {
        // Captured from `ss -tun state established`: no State column, interface
        // scope on link-scope addresses, and `users:(...)` after `-p`.
        let raw = "Netid Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n\
                   udp   0      0      192.168.0.146%enp13s0:68       192.168.0.1:67\n\
                   tcp   0      0                  127.0.0.1:49474      127.0.0.1:36035 users:((\"firefox\",pid=1,fd=9))\n\
                   tcp   0      0                        [::1]:5353          [::1]:5353\n";
        let rows = parse_connections(raw);
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[0]["local"]["address"], "192.168.0.146");
        assert_eq!(rows[0]["local"]["port"], 68);
        assert_eq!(rows[0]["peer"]["port"], 67);
        assert_eq!(rows[0]["state"], "established");
        assert_eq!(rows[1]["local"]["port"], 49474);
        assert_eq!(rows[2]["local"]["address"], "[::1]");
    }

    #[test]
    fn modules_parse_dependencies() {
        let raw = "snd_hda_intel 614400 8 snd_hda_codec,snd_pcm Live 0x0000000000000000\n\
                   vboxdrv 0 0 - Live 0x0000000000000000\n";
        let rows = parse_modules(raw);
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0]["size_bytes"], 614400);
        assert_eq!(rows[0]["depends_on"][1], "snd_pcm");
        assert_eq!(rows[1]["depends_on"].as_array().unwrap().len(), 0);
    }

    #[test]
    fn sshd_config_first_value_wins_and_stops_at_match() {
        let raw = "Port 22\nPermitRootLogin no\nPermitRootLogin yes\nMatch User backup\nPasswordAuthentication yes\n";
        let map = parse_sshd_config(raw);
        assert_eq!(map["permitrootlogin"], "no");
        assert_eq!(map["port"], "22");
        assert!(map.get("passwordauthentication").is_none());
    }

    #[test]
    fn sudoers_flags_only_passwordless_rules() {
        let raw =
            "%wheel ALL=(ALL) ALL\n%dana ALL=(ALL) NOPASSWD: /usr/bin/systemctl restart nginx\n";
        let rows = parse_sudoers(raw, "/etc/sudoers.d/ops");
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["principal"], "%dana");
        assert_eq!(rows[0]["line"], 2);
    }

    #[test]
    fn pacman_updates_parse_the_arrow_form() {
        let rows = parse_pacman_updates("linux 6.12.1-1 -> 6.12.2-1\nvim 9.1-1 -> 9.1-2\n");
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0]["name"], "linux");
        assert_eq!(rows[0]["available"], "6.12.2-1");
    }

    #[test]
    fn tasks_merges_timers_and_cron_and_reports_counts() {
        let mut env = FakeEnv::new()
            .with_cmd(
                "systemctl",
                "Sun 2026-12-13 00:00:00 IST  6h left  Sat 2026-12-06 00:00:00 IST  6 days ago  logrotate.timer  logrotate.service\n",
            )
            .with_file("/etc/crontab", "0 3 * * * root /usr/bin/backup\n")
            .with_dir("/etc/cron.d", &["hbs"])
            .with_file("/etc/cron.d/hbs", "*/5 * * * * root /usr/bin/hbs-ping\n");
        let mut doc = Doc::default();
        tasks(&mut env, Detail::Full, &mut doc);
        let value = doc.finish(Detail::Full);
        assert_eq!(value["counts"]["timers"], 1);
        assert_eq!(value["counts"]["cron_entries"], 2);
        assert_eq!(value["counts"]["scheduled_tasks"], 3);
        assert_eq!(value["capabilities"]["tasks"], "ok");
    }

    #[test]
    fn connections_report_unavailable_without_ss() {
        let mut env = FakeEnv::new();
        let mut doc = Doc::default();
        connections(&mut env, Detail::Full, &mut doc);
        let value = doc.finish(Detail::Full);
        assert_eq!(value["capabilities"]["connections"], "unavailable");
        assert_eq!(value["errors"][0], "connections: ss not available");
    }

    #[test]
    fn dlp_reports_the_missing_control() {
        let mut env = FakeEnv::new();
        let mut doc = Doc::default();
        dlp(&mut env, &mut doc);
        let value = doc.finish(Detail::Full);
        assert_eq!(value["capabilities"]["dlp"], "unavailable");
        assert_eq!(value["dlp"]["present"], false);
    }

    #[test]
    fn directory_service_marks_a_non_member_not_applicable() {
        let mut env = FakeEnv::new();
        let mut doc = Doc::default();
        directory_service(&mut env, &mut doc);
        assert_eq!(
            doc.finish(Detail::Full)["capabilities"]["ad"],
            "not_applicable"
        );

        let mut joined = FakeEnv::new().with_file(
            "/etc/sssd/sssd.conf",
            "[sssd]\nservices = nss, pam\ndomains = corp.example\n",
        );
        let mut doc = Doc::default();
        directory_service(&mut joined, &mut doc);
        let value = doc.finish(Detail::Full);
        assert_eq!(value["capabilities"]["ad"], "ok");
        assert_eq!(value["ad"]["joined"], true);
        assert_eq!(value["ad"]["sssd"]["domains"][0], "corp.example");
    }

    #[test]
    fn policies_marks_the_unreadable_sudoers_file() {
        let mut env = FakeEnv::new().with_file("/etc/ssh/sshd_config", "Port 22\n");
        let mut doc = Doc::default();
        policies(&mut env, Detail::Full, &mut doc);
        let value = doc.finish(Detail::Full);
        assert_eq!(value["capabilities"]["policies"], "ok");
        assert_eq!(value["counts"]["sudoers_nopasswd"], 0);
    }

    #[test]
    fn columns_helper_is_used_by_the_shared_parser_contract() {
        assert_eq!(crate::collect::columns("a b c").len(), 3);
    }
}
