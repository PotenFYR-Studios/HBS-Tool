//! Linux asset collection. Everything here reads `/proc`, `/sys` or an
//! allowlisted read-only command; nothing enumerates a directory, so the
//! collection cannot walk outside the paths it names.

use serde_json::{json, Value};

use super::{
    clip, columns, parse_key_values, truncate, Detail, Doc, CAP_DENIED, CAP_OK, CAP_PARTIAL,
    CAP_UNAVAILABLE,
};
use crate::env::Env;

const MAX_ADAPTERS: usize = 64;
const MAX_MOUNTS: usize = 64;
const MAX_SERVICES: usize = 600;
const MAX_SERVICE_SAMPLE: usize = 40;
const MAX_LISTENERS: usize = 400;
const MAX_LISTENER_SAMPLE: usize = 40;
const MAX_ACCOUNTS: usize = 600;
const MAX_ACCOUNT_SAMPLE: usize = 60;
const MAX_PACKAGES: usize = 4000;
const MAX_PACKAGE_SAMPLE: usize = 60;

pub fn collect(env: &mut dyn Env, detail: Detail, doc: &mut Doc) {
    hardware(env, doc);
    os(env, doc);
    volumes(env, detail, doc);
    adapters(env, detail, doc);
    services(env, detail, doc);
    listeners(env, detail, doc);
    accounts(env, detail, doc);
    packages(env, detail, doc);
    security(env, doc);
    resources(env, doc);
    super::linux_more::collect(env, detail, doc);
}

// ---------------------------------------------------------------------------
// Hardware
// ---------------------------------------------------------------------------

fn dmi(env: &mut dyn Env, name: &str) -> Value {
    env.read(&format!("/sys/class/dmi/id/{name}"))
        .map(|v| json!(clip(&v)))
        .unwrap_or(Value::Null)
}

fn hardware(env: &mut dyn Env, doc: &mut Doc) {
    let mut value = json!({
        "vendor": dmi(env, "sys_vendor"),
        "product": dmi(env, "product_name"),
        "product_version": dmi(env, "product_version"),
        "serial": dmi(env, "product_serial"),
        "board_vendor": dmi(env, "board_vendor"),
        "board_name": dmi(env, "board_name"),
        "bios_vendor": dmi(env, "bios_vendor"),
        "bios_version": dmi(env, "bios_version"),
        "bios_date": dmi(env, "bios_date"),
    });

    let cpu = env.read("/proc/cpuinfo").map(|raw| parse_cpuinfo(&raw));
    let memory_kb = env
        .read("/proc/meminfo")
        .and_then(|raw| meminfo_value(&raw, "MemTotal"));
    let tpm = env
        .read("/sys/class/tpm/tpm0/uevent")
        .map(|raw| parse_key_values(&raw));

    if let Some(map) = value.as_object_mut() {
        map.insert("cpu".into(), cpu.unwrap_or(Value::Null));
        map.insert("memory_total_kb".into(), json!(memory_kb));
        map.insert("tpm".into(), tpm.map(Value::Object).unwrap_or(Value::Null));
        map.insert(
            "firmware".into(),
            json!({
                "uefi": env.exists("/sys/firmware/efi"),
                "secure_boot_efivars": env.exists("/sys/firmware/efi/efivars"),
            }),
        );
    }

    let readable = value
        .as_object()
        .map(|m| m.get("vendor").map(|v| !v.is_null()).unwrap_or(false))
        .unwrap_or(false);
    doc.cap("hardware", if readable { CAP_OK } else { CAP_PARTIAL });
    doc.put("hardware", value);
}

pub fn parse_cpuinfo(raw: &str) -> Value {
    let mut model = Value::Null;
    let mut vendor = Value::Null;
    let mut cores = 0usize;
    let mut logical = 0usize;
    for line in raw.lines() {
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let key = key.trim();
        let value = value.trim();
        match key {
            "model name" if model.is_null() => model = json!(clip(value)),
            "vendor_id" if vendor.is_null() => vendor = json!(clip(value)),
            "cpu cores" => cores = value.parse().unwrap_or(cores),
            "processor" => logical += 1,
            _ => {}
        }
    }
    json!({
        "model": model,
        "vendor": vendor,
        "cores": if cores == 0 { Value::Null } else { json!(cores) },
        "logical_cpus": if logical == 0 { Value::Null } else { json!(logical) },
    })
}

pub fn meminfo_value(raw: &str, field: &str) -> Option<u64> {
    raw.lines().find_map(|line| {
        let (key, rest) = line.split_once(':')?;
        if key.trim() != field {
            return None;
        }
        rest.split_whitespace().next()?.parse::<u64>().ok()
    })
}

// ---------------------------------------------------------------------------
// OS
// ---------------------------------------------------------------------------

fn os(env: &mut dyn Env, doc: &mut Doc) {
    let release = env
        .read("/etc/os-release")
        .map(|raw| Value::Object(parse_key_values(&raw)));
    let kernel = env
        .read("/proc/sys/kernel/osrelease")
        .map(|v| json!(clip(&v)));
    let hostname = env.read("/etc/hostname").map(|v| json!(clip(&v)));
    let uptime = env.read("/proc/uptime").and_then(|raw| {
        raw.split_whitespace()
            .next()
            .and_then(|v| v.parse::<f64>().ok())
    });
    let modules = env
        .read("/proc/modules")
        .map(|raw| raw.lines().filter(|l| !l.trim().is_empty()).count());

    doc.count_value("kernel_modules", json!(modules));
    doc.put(
        "os",
        json!({
            "release": release.unwrap_or(Value::Null),
            "kernel": kernel,
            "hostname": hostname,
            "uptime_seconds": uptime.map(|v| json!(v as u64)).unwrap_or(Value::Null),
            "pending_reboot": env.exists("/var/run/reboot-required"),
            "kernel_modules_loaded": modules,
            "systemd": env.exists("/run/systemd/system"),
        }),
    );
    doc.cap("os", CAP_OK);
}

// ---------------------------------------------------------------------------
// Volumes
// ---------------------------------------------------------------------------

fn volumes(env: &mut dyn Env, detail: Detail, doc: &mut Doc) {
    let Some(raw) = env.read("/proc/mounts") else {
        doc.cap("volumes", CAP_UNAVAILABLE);
        return;
    };
    let mut items: Vec<Value> = parse_mounts(&raw)
        .into_iter()
        .map(|(device, mount, fstype)| {
            let usage = usage_of(&mount);
            json!({
                "device": clip(&device),
                "mount": clip(&mount),
                "fstype": clip(&fstype),
                "size_bytes": usage.0,
                "free_bytes": usage.1,
            })
        })
        .collect();
    doc.count("volumes", items.len());
    if truncate(&mut items, detail.items(MAX_MOUNTS, MAX_MOUNTS / 4)) {
        doc.truncated("volumes");
    }
    doc.put("volumes", Value::Array(items));
    doc.cap("volumes", CAP_OK);
}

/// Real filesystems only: pseudo mounts tell an operator nothing about storage.
pub fn parse_mounts(raw: &str) -> Vec<(String, String, String)> {
    let pseudo = [
        "proc",
        "sysfs",
        "devpts",
        "cgroup",
        "cgroup2",
        "securityfs",
        "pstore",
        "bpf",
        "debugfs",
        "tracing",
        "hugetlbfs",
        "mqueue",
        "fusectl",
        "configfs",
        "ramfs",
        "autofs",
        "binfmt_misc",
        "rpc_pipefs",
        "nsfs",
        "devtmpfs",
        "squashfs",
        "overlay",
    ];
    raw.lines()
        .filter_map(|line| {
            let cols = columns(line);
            if cols.len() < 3 {
                return None;
            }
            let (device, mount, fstype) = (cols[0], cols[1], cols[2]);
            if pseudo.contains(&fstype) || fstype.starts_with("cgroup") {
                return None;
            }
            Some((device.to_string(), mount.to_string(), fstype.to_string()))
        })
        .take(256)
        .collect()
}

#[cfg(unix)]
fn usage_of(mount: &str) -> (Option<u64>, Option<u64>) {
    use std::ffi::CString;
    let Ok(path) = CString::new(mount) else {
        return (None, None);
    };
    // SAFETY: `path` is a valid NUL-terminated string and `st` is fully
    // initialised by statvfs on success.
    unsafe {
        let mut st: libc::statvfs = std::mem::zeroed();
        if libc::statvfs(path.as_ptr(), &mut st) != 0 {
            return (None, None);
        }
        let block = st.f_frsize.max(1) as u64;
        (
            Some(st.f_blocks as u64 * block),
            Some(st.f_bavail as u64 * block),
        )
    }
}

#[cfg(not(unix))]
fn usage_of(_mount: &str) -> (Option<u64>, Option<u64>) {
    (None, None)
}

// ---------------------------------------------------------------------------
// Network adapters
// ---------------------------------------------------------------------------

fn adapters(env: &mut dyn Env, detail: Detail, doc: &mut Doc) {
    let Some(raw) = env.read("/proc/net/dev") else {
        doc.cap("network", CAP_UNAVAILABLE);
        return;
    };
    let mut items: Vec<Value> = parse_proc_net_dev(&raw)
        .into_iter()
        .map(|mut entry| {
            let name = entry["name"].as_str().unwrap_or_default().to_string();
            let base = format!("/sys/class/net/{name}");
            let read = |env: &mut dyn Env, file: &str| {
                env.read(&format!("{base}/{file}")).map(|v| clip(&v))
            };
            let mac = read(env, "address");
            let state = read(env, "operstate");
            let mtu = read(env, "mtu");
            let speed = read(env, "speed");
            let kind = read(env, "type");
            let virtual_device = !env.exists(&format!("{base}/device"));
            if let Some(map) = entry.as_object_mut() {
                map.insert("mac".into(), mac.map(Value::String).unwrap_or(Value::Null));
                map.insert(
                    "state".into(),
                    state.map(Value::String).unwrap_or(Value::Null),
                );
                map.insert("mtu".into(), mtu.map(Value::String).unwrap_or(Value::Null));
                map.insert(
                    "speed_mbps".into(),
                    speed
                        .and_then(|s| s.parse::<i64>().ok())
                        .filter(|v| *v > 0)
                        .map(|v| json!(v))
                        .unwrap_or(Value::Null),
                );
                map.insert(
                    "type".into(),
                    kind.map(Value::String).unwrap_or(Value::Null),
                );
                map.insert("virtual".into(), json!(virtual_device));
            }
            entry
        })
        .collect();
    doc.count("network_adapters", items.len());
    if truncate(&mut items, detail.items(MAX_ADAPTERS, MAX_ADAPTERS)) {
        doc.truncated("network_adapters");
    }
    doc.put("network", json!({ "adapters": Value::Array(items) }));
    doc.cap("network", CAP_OK);
}

/// `/proc/net/dev`: per-interface byte/packet/error counters (traffic).
pub fn parse_proc_net_dev(raw: &str) -> Vec<Value> {
    raw.lines()
        .filter_map(|line| {
            let (name, rest) = line.split_once(':')?;
            let name = name.trim();
            if name.is_empty() || name == "Inter-|   Receive" {
                return None;
            }
            let cols = columns(rest);
            let number = |idx: usize| -> u64 {
                cols.get(idx)
                    .and_then(|v| v.parse::<u64>().ok())
                    .unwrap_or(0)
            };
            Some(json!({
                "name": clip(name),
                "rx_bytes": number(0),
                "rx_packets": number(1),
                "rx_errors": number(2),
                "rx_dropped": number(3),
                "tx_bytes": number(8),
                "tx_packets": number(9),
                "tx_errors": number(10),
                "tx_dropped": number(11),
            }))
        })
        .take(MAX_ADAPTERS)
        .collect()
}

// ---------------------------------------------------------------------------
// Services / listeners
// ---------------------------------------------------------------------------

fn services(env: &mut dyn Env, detail: Detail, doc: &mut Doc) {
    let Some(raw) = env.cmd(
        "systemctl",
        &[
            "list-units",
            "--type=service",
            "--all",
            "--no-legend",
            "--plain",
        ],
    ) else {
        doc.cap("services", CAP_UNAVAILABLE);
        return;
    };
    let mut items = parse_systemctl(&raw);
    doc.count("services", items.len());
    doc.count(
        "services_failed",
        items
            .iter()
            .filter(|v| v["active"].as_str() == Some("failed"))
            .count(),
    );
    if truncate(&mut items, detail.items(MAX_SERVICES, MAX_SERVICE_SAMPLE)) {
        doc.truncated("services");
    }
    doc.put("services", Value::Array(items));
    doc.cap("services", CAP_OK);
}

pub fn parse_systemctl(raw: &str) -> Vec<Value> {
    raw.lines()
        .filter_map(|line| {
            let cols = columns(line);
            if cols.len() < 4 {
                return None;
            }
            let unit = cols[0];
            if !unit.contains('.') {
                return None;
            }
            Some(json!({
                "unit": clip(unit),
                "load": clip(cols[1]),
                "active": clip(cols[2]),
                "sub": clip(cols[3]),
                "description": clip(&cols[4..].join(" ")),
            }))
        })
        .collect()
}

fn listeners(env: &mut dyn Env, detail: Detail, doc: &mut Doc) {
    let Some(raw) = env.cmd("ss", &["-tulpn"]) else {
        doc.cap("listeners", CAP_UNAVAILABLE);
        return;
    };
    let mut items = parse_ss(&raw);
    doc.count("listeners", items.len());
    doc.count(
        "listeners_exposed",
        items
            .iter()
            .filter(|v| v["exposure"].as_str() == Some("wildcard"))
            .count(),
    );
    if truncate(&mut items, detail.items(MAX_LISTENERS, MAX_LISTENER_SAMPLE)) {
        doc.truncated("listeners");
    }
    doc.put("listeners", Value::Array(items));
    doc.cap("listeners", CAP_OK);
}

/// `ss -tulpn` rows: protocol, local address/port, owning process, exposure.
pub fn parse_ss(raw: &str) -> Vec<Value> {
    raw.lines()
        .filter_map(|line| {
            let cols = columns(line);
            if cols.len() < 5 {
                return None;
            }
            let proto = cols[0].to_ascii_lowercase();
            if !matches!(proto.as_str(), "tcp" | "udp" | "raw" | "sctp") {
                return None;
            }
            let local = cols[4];
            let idx = local.rfind(':')?;
            let (address, port) = (&local[..idx], &local[idx + 1..]);
            let port: u16 = port.parse().ok()?;
            let host = address.trim_matches(['[', ']']);
            let exposure = if matches!(host, "0.0.0.0" | "::" | "*" | "") {
                "wildcard"
            } else if host.starts_with("127.") || host == "::1" {
                "loopback"
            } else {
                "scoped"
            };
            let process = line
                .split("((\"")
                .nth(1)
                .and_then(|rest| rest.split('"').next())
                .map(clip);
            Some(json!({
                "proto": proto,
                "address": clip(host),
                "port": port,
                "process": process,
                "exposure": exposure,
            }))
        })
        .take(MAX_LISTENERS)
        .collect()
}

// ---------------------------------------------------------------------------
// Accounts / packages
// ---------------------------------------------------------------------------

fn accounts(env: &mut dyn Env, detail: Detail, doc: &mut Doc) {
    let Some(passwd) = env.read("/etc/passwd") else {
        doc.cap("accounts", CAP_UNAVAILABLE);
        return;
    };
    let mut users = parse_passwd(&passwd);
    let groups = env
        .read("/etc/group")
        .map(|raw| parse_group(&raw))
        .unwrap_or_default();
    doc.count("accounts", users.len());
    doc.count(
        "accounts_privileged",
        users.iter().filter(|v| v["privileged"] == true).count(),
    );
    doc.count("groups", groups.len());
    doc.count(
        "accounts_with_shell",
        users.iter().filter(|v| v["login_shell"] == true).count(),
    );
    if truncate(&mut users, detail.items(MAX_ACCOUNTS, MAX_ACCOUNT_SAMPLE)) {
        doc.truncated("accounts");
    }
    doc.put(
        "accounts",
        json!({ "users": Value::Array(users), "groups": Value::Array(groups) }),
    );
    doc.cap("accounts", CAP_OK);
}

pub fn parse_passwd(raw: &str) -> Vec<Value> {
    raw.lines()
        .filter_map(|line| {
            let cols: Vec<&str> = line.split(':').collect();
            if cols.len() < 7 {
                return None;
            }
            let uid: u32 = cols[2].parse().unwrap_or(u32::MAX);
            let gid: u32 = cols[3].parse().unwrap_or(u32::MAX);
            let shell = cols[6];
            Some(json!({
                "name": clip(cols[0]),
                "uid": uid,
                "gid": gid,
                "home": clip(cols[5]),
                "shell": clip(shell),
                "privileged": uid == 0,
                "system": uid < 1000 && uid != 0,
                "login_shell": !shell.is_empty()
                    && !shell.ends_with("nologin")
                    && !shell.ends_with("/false"),
            }))
        })
        .take(MAX_ACCOUNTS)
        .collect()
}

pub fn parse_group(raw: &str) -> Vec<Value> {
    raw.lines()
        .filter_map(|line| {
            let cols: Vec<&str> = line.split(':').collect();
            if cols.len() < 3 {
                return None;
            }
            let members = cols[3].split(',').filter(|m| !m.is_empty()).count();
            Some(json!({
                "name": clip(cols[0]),
                "gid": cols[2].parse::<u32>().unwrap_or(u32::MAX),
                "members": members,
            }))
        })
        .take(600)
        .collect()
}

fn packages(env: &mut dyn Env, detail: Detail, doc: &mut Doc) {
    let queries: [(&str, &str, &[&str]); 3] = [
        ("dpkg", "dpkg-query", &["-W", "-f=${Package}\t${Version}\n"]),
        (
            "rpm",
            "rpm",
            &["-qa", "--qf", "%{NAME}\t%{VERSION}-%{RELEASE}\n"],
        ),
        ("pacman", "pacman", &["-Q"]),
    ];
    for (label, program, args) in queries {
        let Some(raw) = env.cmd(program, args) else {
            continue;
        };
        let mut items = parse_packages(&raw);
        if items.is_empty() {
            continue;
        }
        doc.count("packages", items.len());
        if truncate(&mut items, detail.items(MAX_PACKAGES, MAX_PACKAGE_SAMPLE)) {
            doc.truncated("packages");
        }
        doc.put(
            "packages",
            json!({ "manager": label, "items": Value::Array(items) }),
        );
        doc.cap("packages", CAP_OK);
        return;
    }
    doc.cap("packages", CAP_UNAVAILABLE);
}

pub fn parse_packages(raw: &str) -> Vec<Value> {
    raw.lines()
        .filter_map(|line| {
            // dpkg/rpm separate with a tab, `pacman -Q` with a space.
            let (name, version) = line
                .split_once('\t')
                .or_else(|| line.trim().split_once(' '))?;
            let name = name.trim();
            if name.is_empty() {
                return None;
            }
            Some(json!({ "name": clip(name), "version": clip(version.trim()) }))
        })
        .collect()
}

// ---------------------------------------------------------------------------
// Security posture / resources
// ---------------------------------------------------------------------------

fn security(env: &mut dyn Env, doc: &mut Doc) {
    let selinux = env.read("/sys/fs/selinux/enforce").map(|v| clip(&v) == "1");
    let apparmor_profiles = env
        .read("/sys/kernel/security/apparmor/profiles")
        .map(|raw| raw.lines().filter(|l| !l.trim().is_empty()).count());
    let auditd = env.cmd("systemctl", &["is-active", "auditd"]);
    let crypttab = env.read("/etc/crypttab").map(|raw| {
        raw.lines()
            .filter(|l| !l.trim().is_empty() && !l.trim_start().starts_with('#'))
            .count()
    });

    doc.count_value("selinux_enforcing", json!(selinux));
    doc.count_value("apparmor_profiles", json!(apparmor_profiles));
    doc.count_value("encrypted_volumes", json!(crypttab));
    doc.put(
        "security",
        json!({
            "selinux": { "present": selinux.is_some(), "enforcing": selinux },
            "apparmor": { "profiles": apparmor_profiles },
            "auditd": auditd.as_deref().map(|v| json!(clip(v))).unwrap_or(Value::Null),
            "luks_volumes": crypttab,
        }),
    );
    let state = if selinux.is_some() || apparmor_profiles.is_some() {
        CAP_OK
    } else {
        CAP_PARTIAL
    };
    if auditd.is_none() {
        doc.cap_if_unset("security_auditd", CAP_DENIED);
    }
    doc.cap("security", state);
}

fn resources(env: &mut dyn Env, doc: &mut Doc) {
    let load = env.read("/proc/loadavg").map(|raw| {
        let cols = columns(&raw);
        json!({
            "1m": cols.first().and_then(|v| v.parse::<f64>().ok()),
            "5m": cols.get(1).and_then(|v| v.parse::<f64>().ok()),
            "15m": cols.get(2).and_then(|v| v.parse::<f64>().ok()),
            "runnable": cols.get(3).map(|v| clip(v)),
        })
    });
    let mem = env.read("/proc/meminfo").map(|raw| {
        json!({
            "total_kb": meminfo_value(&raw, "MemTotal"),
            "available_kb": meminfo_value(&raw, "MemAvailable"),
            "free_kb": meminfo_value(&raw, "MemFree"),
            "swap_total_kb": meminfo_value(&raw, "SwapTotal"),
            "swap_free_kb": meminfo_value(&raw, "SwapFree"),
        })
    });
    let pressure = |env: &mut dyn Env, which: &str| -> Value {
        env.read(&format!("/proc/pressure/{which}"))
            .map(|raw| {
                let mut map = serde_json::Map::new();
                for token in raw.split_whitespace() {
                    if let Some((key, value)) = token.split_once('=') {
                        map.insert(key.to_string(), json!(value));
                    }
                }
                Value::Object(map)
            })
            .unwrap_or(Value::Null)
    };
    let cpu_pressure = pressure(env, "cpu");
    let io_pressure = pressure(env, "io");
    let mem_pressure = pressure(env, "memory");

    doc.put(
        "resources",
        json!({
            "load": load,
            "memory": mem,
            "pressure": { "cpu": cpu_pressure, "io": io_pressure, "memory": mem_pressure },
        }),
    );
    doc.cap("resources", CAP_OK);
}
