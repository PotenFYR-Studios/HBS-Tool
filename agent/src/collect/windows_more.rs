//! The post-P0 Windows domains: scheduled tasks, listening sockets, drivers,
//! applied Group Policy, domain membership and the DLP/MDE posture.
//!
//! Queries stay read-only and query-shaped (`netstat -ano`, `driverquery`,
//! `gpresult /r`, CIM/cmdlet selects). Parsers are pure and compiled on every
//! platform so the captured output can be tested on Linux CI.

use serde_json::{json, Value};

use super::clip;

#[cfg(windows)]
use super::windows::as_array;
#[cfg(windows)]
use super::{truncate, Detail, Doc, CAP_NA, CAP_OK, CAP_PARTIAL, CAP_UNAVAILABLE};
#[cfg(windows)]
use crate::env::Env;

#[cfg(windows)]
const MAX_TASKS: usize = 900;
#[cfg(windows)]
const MAX_LISTENERS: usize = 600;
#[cfg(windows)]
const MAX_DRIVERS: usize = 600;
#[cfg(windows)]
const SAMPLE: usize = 50;

fn field(row: &Value, key: &str) -> Value {
    match row.get(key) {
        Some(Value::String(s)) => json!(clip(s)),
        Some(Value::Number(n)) => json!(n),
        Some(Value::Bool(b)) => json!(b),
        _ => Value::Null,
    }
}

/// One `Get-ScheduledTask` row.
pub fn task_row(row: &Value) -> Value {
    json!({
        "name": field(row, "TaskName"),
        "path": field(row, "TaskPath"),
        "state": field(row, "State"),
        "author": field(row, "Author"),
        "action": field(row, "Action"),
    })
}

/// `netstat -ano` rows into `{proto, address, port, state, pid}`.
///
/// The table is fixed-width but the address column varies, so the record is
/// parsed from the right: pid, optional state, foreign address, local address.
pub fn parse_netstat(raw: &str) -> Vec<Value> {
    let mut rows = Vec::new();
    for line in raw.lines() {
        let tokens: Vec<&str> = line.split_whitespace().collect();
        if tokens.len() < 4 {
            continue;
        }
        let proto = tokens[0].to_ascii_uppercase();
        if proto != "TCP" && proto != "UDP" {
            continue;
        }
        let (local, foreign, state, pid) = match tokens.len() {
            4 => (tokens[1], tokens[2], "", tokens[3]),
            5 => (tokens[1], tokens[2], tokens[3], tokens[4]),
            // `netstat -ano` can emit a trailing `[fe80::1%12]` style address with
            // spaces removed; anything longer than five fields falls back to the
            // last two columns.
            _ => {
                let n = tokens.len();
                (tokens[n - 4], tokens[n - 3], tokens[n - 2], tokens[n - 1])
            }
        };
        let split = |value: &str| -> (Value, Value) {
            match value.rsplit_once(':') {
                Some((host, port)) => (
                    json!(clip(host)),
                    port.parse::<u16>().map(|p| json!(p)).unwrap_or(Value::Null),
                ),
                None => (json!(clip(value)), Value::Null),
            }
        };
        let (address, port) = split(local);
        let (peer, peer_port) = split(foreign);
        rows.push(json!({
            "proto": clip(&proto),
            "address": address,
            "port": port,
            "peer": peer,
            "peer_port": peer_port,
            "state": if state.is_empty() { Value::Null } else { json!(clip(state)) },
            "pid": pid.parse::<u32>().ok(),
        }));
    }
    rows
}

/// `driverquery /v /fo csv` into rows keyed by the header names.
pub fn parse_driverquery(raw: &str) -> Vec<Value> {
    let mut lines = raw.lines().filter(|line| !line.trim().is_empty());
    let Some(header) = lines.next() else {
        return Vec::new();
    };
    let keys = split_csv(header);
    let mut rows = Vec::new();
    for line in lines {
        let values = split_csv(line);
        if values.len() < keys.len().min(4) {
            continue;
        }
        let mut row = serde_json::Map::new();
        for (index, key) in keys.iter().enumerate() {
            let key = key.to_ascii_lowercase().replace(' ', "_");
            let value = values.get(index).map(String::as_str).unwrap_or("");
            row.insert(key, json!(clip(value)));
        }
        rows.push(Value::Object(row));
    }
    rows
}

/// Minimal CSV split that understands quoted fields (no embedded newlines in
/// `driverquery` output).
pub fn split_csv(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut current = String::new();
    let mut quoted = false;
    for ch in line.chars() {
        match ch {
            '"' => quoted = !quoted,
            ',' if !quoted => {
                out.push(current.trim().to_string());
                current.clear();
            }
            _ => current.push(ch),
        }
    }
    out.push(current.trim().to_string());
    out
}

/// `gpresult /r /scope computer` -> the facts an operator needs.
pub fn parse_gpresult(raw: &str) -> Value {
    let mut applied = Vec::new();
    let mut not_applied = Vec::new();
    let mut domain = Value::Null;
    let mut domain_type = Value::Null;
    let mut last_applied = Value::Null;
    let mut applied_from = Value::Null;
    let mut section = "";

    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let lowered = trimmed.to_ascii_lowercase();
        if lowered.starts_with("applied group policy objects") {
            section = "applied";
            continue;
        }
        if lowered.starts_with("the following gpos were not applied")
            || lowered.starts_with("the user is a part of")
            || lowered.starts_with("the computer is a part of")
        {
            section = if lowered.contains("not applied") {
                "not_applied"
            } else {
                "done"
            };
            continue;
        }
        if let Some((key, value)) = trimmed.split_once(':') {
            let key = key.trim().to_ascii_lowercase();
            let value = clip(value.trim());
            match key.as_str() {
                "domain name" => domain = json!(value),
                "domain type" => domain_type = json!(value),
                "last time group policy was applied" => last_applied = json!(value),
                "group policy was applied from" => applied_from = json!(value),
                _ => {}
            }
            continue;
        }
        // Rule separators (`-----`) belong to the heading, not the list.
        let rule = trimmed.chars().all(|c| matches!(c, '-' | '=' | '_' | ' '));
        if rule {
            continue;
        }
        match section {
            "applied" if trimmed.len() > 1 => applied.push(json!(clip(trimmed))),
            "not_applied" if trimmed.len() > 1 => not_applied.push(json!(clip(trimmed))),
            _ => {}
        }
    }

    json!({
        "domain": domain,
        "domain_type": domain_type,
        "last_applied": last_applied,
        "applied_from": applied_from,
        "applied": applied,
        "not_applied": not_applied,
    })
}

// ---------------------------------------------------------------------------
// Collectors (Windows only)
// ---------------------------------------------------------------------------

#[cfg(windows)]
pub fn collect(env: &mut dyn Env, detail: Detail, doc: &mut Doc) {
    tasks(env, detail, doc);
    listeners(env, detail, doc);
    drivers(env, detail, doc);
    gpo(env, doc);
    domain_membership(env, doc);
    dlp(env, doc);
}

#[cfg(windows)]
fn ps(env: &mut dyn Env, script: &str) -> Option<String> {
    env.cmd(
        "powershell",
        &["-NoProfile", "-NonInteractive", "-Command", script],
    )
}

#[cfg(windows)]
fn tasks(env: &mut dyn Env, detail: Detail, doc: &mut Doc) {
    const QUERY: &str = "Get-ScheduledTask | Select-Object TaskName,TaskPath,Author,State,@{n='Action';e={($_.Actions | ForEach-Object {$_.Execute + ' ' + $_.Arguments}) -join '; '}} | ConvertTo-Json -Compress";
    let Some(raw) = ps(env, QUERY) else {
        doc.cap("tasks", CAP_UNAVAILABLE);
        doc.error("tasks", "Get-ScheduledTask unavailable");
        return;
    };
    let mut rows: Vec<Value> = as_array(&raw).iter().map(task_row).collect();
    doc.count("scheduled_tasks", rows.len());
    doc.count(
        "scheduled_tasks_enabled",
        rows.iter().filter(|row| row["state"] == "Ready").count(),
    );
    if truncate(&mut rows, detail.items(MAX_TASKS, SAMPLE)) {
        doc.truncated("tasks");
    }
    doc.put("tasks", Value::Array(rows));
    doc.cap("tasks", CAP_OK);
}

#[cfg(windows)]
fn listeners(env: &mut dyn Env, detail: Detail, doc: &mut Doc) {
    let Some(raw) = env.cmd("netstat", &["-ano"]) else {
        doc.cap("listeners", CAP_UNAVAILABLE);
        doc.error("listeners", "netstat -ano unavailable");
        return;
    };
    let rows = parse_netstat(&raw);
    let established: Vec<Value> = rows
        .iter()
        .filter(|row| row["state"] == "ESTABLISHED")
        .cloned()
        .collect();
    let mut listening: Vec<Value> = rows
        .iter()
        .filter(|row| {
            row["state"] == "LISTENING" || (row["proto"] == "UDP" && row["state"].is_null())
        })
        .cloned()
        .collect();

    doc.count("listeners", listening.len());
    doc.count(
        "listeners_exposed",
        listening
            .iter()
            .filter(|row| {
                matches!(
                    row["address"].as_str().unwrap_or_default(),
                    "0.0.0.0" | "::" | "[::]"
                )
            })
            .count(),
    );
    doc.count("connections_established", established.len());
    if truncate(&mut listening, detail.items(MAX_LISTENERS, SAMPLE)) {
        doc.truncated("listeners");
    }
    doc.put(
        "listeners",
        json!({
            "listening": listening,
            "established_sample": established
                .into_iter()
                .take(detail.items(MAX_LISTENERS, SAMPLE))
                .collect::<Vec<_>>(),
        }),
    );
    doc.cap("listeners", CAP_OK);
    doc.cap("connections", CAP_OK);
}

#[cfg(windows)]
fn drivers(env: &mut dyn Env, detail: Detail, doc: &mut Doc) {
    let Some(raw) = env.cmd("driverquery", &["/v", "/fo", "csv"]) else {
        doc.cap("drivers", CAP_UNAVAILABLE);
        doc.error("drivers", "driverquery unavailable");
        return;
    };
    let mut rows = parse_driverquery(&raw);
    doc.count("drivers", rows.len());
    doc.count(
        "drivers_running",
        rows.iter()
            .filter(|row| row["state"].as_str().unwrap_or_default() == "Running")
            .count(),
    );
    if truncate(&mut rows, detail.items(MAX_DRIVERS, SAMPLE)) {
        doc.truncated("drivers");
    }
    doc.put("drivers", json!({ "kind": "driverquery", "drivers": rows }));
    doc.cap("drivers", CAP_OK);
}

#[cfg(windows)]
fn gpo(env: &mut dyn Env, doc: &mut Doc) {
    let Some(raw) = env.cmd("gpresult", &["/r", "/scope", "computer"]) else {
        doc.cap("gpo", CAP_UNAVAILABLE);
        doc.error(
            "gpo",
            "gpresult unavailable (Server Core or policy service stopped)",
        );
        return;
    };
    let parsed = parse_gpresult(&raw);
    let applied = parsed["applied"].as_array().map(Vec::len).unwrap_or(0);
    doc.count("gpo_applied", applied);
    let state = if applied > 0 {
        CAP_OK
    } else if parsed["domain"].is_null() {
        CAP_PARTIAL
    } else {
        CAP_OK
    };
    doc.put("gpo", parsed);
    doc.cap("gpo", state);
}

#[cfg(windows)]
fn domain_membership(env: &mut dyn Env, doc: &mut Doc) {
    const QUERY: &str = "Get-CimInstance -ClassName Win32_ComputerSystem | Select-Object Name,Domain,PartOfDomain,Workgroup,DomainRole | ConvertTo-Json -Compress";
    let Some(raw) = ps(env, QUERY) else {
        doc.cap("ad", CAP_UNAVAILABLE);
        doc.error("ad", "Win32_ComputerSystem query failed");
        return;
    };
    let row = as_array(&raw).into_iter().next().unwrap_or(Value::Null);
    let joined = row["PartOfDomain"].as_bool().unwrap_or(false);
    doc.count_value("ad_joined", json!(joined));
    doc.put(
        "ad",
        json!({
            "joined": joined,
            "name": field(&row, "Name"),
            "domain": field(&row, "Domain"),
            "workgroup": field(&row, "Workgroup"),
            "domain_role": field(&row, "DomainRole"),
        }),
    );
    doc.cap("ad", CAP_OK);
}

#[cfg(windows)]
fn dlp(env: &mut dyn Env, doc: &mut Doc) {
    const SENSOR: &str = "Get-Service -Name Sense,MsSense -ErrorAction SilentlyContinue | Select-Object Name,Status | ConvertTo-Json -Compress";
    const POLICIES: &str = "Get-ChildItem 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows Defender' -ErrorAction SilentlyContinue | Select-Object -ExpandProperty PSChildName";
    let sensor = ps(env, SENSOR)
        .map(|raw| as_array(&raw))
        .unwrap_or_default();
    let policies: Vec<Value> = ps(env, POLICIES)
        .map(|raw| {
            raw.lines()
                .map(|line| clip(line.trim()))
                .filter(|line| !line.is_empty() && !line.starts_with('{'))
                .map(|line| json!(line))
                .collect()
        })
        .unwrap_or_default();

    let sensor_running = sensor
        .iter()
        .any(|row| row["Status"] == 4 || row["Status"] == "Running");
    doc.count_value("mde_sensor_running", json!(sensor_running));
    doc.count_value("defender_policy_keys", json!(policies.len()));
    doc.put(
        "dlp",
        json!({
            "control": "purview-dlp (MDE sensor + Defender policy keys)",
            "sensor": sensor,
            "sensor_running": sensor_running,
            "policy_keys": policies,
        }),
    );
    if sensor_running {
        doc.cap("dlp", CAP_OK);
    } else if !policies.is_empty() {
        doc.cap("dlp", CAP_PARTIAL);
        doc.error(
            "dlp",
            "Defender policy keys present but the MDE sensor is not running",
        );
    } else {
        doc.cap("dlp", CAP_UNAVAILABLE);
        doc.error(
            "dlp",
            "no MDE sensor and no Defender policy keys (Purview DLP not deployed)",
        );
    }
}

/// Everything the Linux side owns and Windows has no equivalent for.
#[cfg(windows)]
pub fn not_applicable(doc: &mut Doc) {
    for domain in ["policies", "updates"] {
        doc.cap(domain, CAP_NA);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn netstat_split_is_tcp_and_udp_aware() {
        let raw = "\
Active Connections

  Proto  Local Address          Foreign Address        State           PID
  TCP    0.0.0.0:135            0.0.0.0:0              LISTENING       1120
  TCP    10.0.0.5:49712         140.82.121.4:443       ESTABLISHED     4412
  UDP    0.0.0.0:5353           *:*                                    2216
";
        let rows = parse_netstat(raw);
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[0]["address"], "0.0.0.0");
        assert_eq!(rows[0]["port"], 135);
        assert_eq!(rows[0]["state"], "LISTENING");
        assert_eq!(rows[1]["peer_port"], 443);
        assert_eq!(rows[2]["proto"], "UDP");
        assert_eq!(rows[2]["state"], Value::Null);
        assert_eq!(rows[2]["pid"], 2216);
    }

    #[test]
    fn driverquery_csv_maps_header_to_keys() {
        let raw = "\"Module Name\",\"Display Name\",\"Driver Type\",\"Start Mode\",\"State\"\r\n\"ACPI\",\"Microsoft ACPI Driver\",\"Kernel\",\"Boot\",\"Running\"\r\n\"tcpip\",\"TCP/IP Protocol Driver\",\"Kernel\",\"System\",\"Running\"\r\n";
        let rows = parse_driverquery(raw);
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0]["module_name"], "ACPI");
        assert_eq!(rows[0]["driver_type"], "Kernel");
        assert_eq!(rows[1]["state"], "Running");
    }

    #[test]
    fn csv_split_keeps_commas_inside_quotes() {
        let fields = split_csv("\"a,b\",c,\"d\"");
        assert_eq!(
            fields,
            vec!["a,b".to_string(), "c".to_string(), "d".to_string()]
        );
    }

    #[test]
    fn gpresult_extracts_applied_objects_and_domain() {
        let raw = "\
RSOP data for CORP\\admin on WS01 : Logging Mode
----------------------------------------------------------------
  OS Configuration:            Member Workstation
  Domain Name:                 CORP
  Domain Type:                 Windows 2008 or later
  Last time Group Policy was applied: 12/12/2026 at 08:15:00
  Group Policy was applied from:      DC01.corp.example

  Applied Group Policy Objects
  ----------------------------
      Default Domain Policy
      Workstation Baseline

  The following GPOs were not applied because of filtering:
      Local Group Policy
";
        let parsed = parse_gpresult(raw);
        assert_eq!(parsed["domain"], "CORP");
        assert_eq!(parsed["applied_from"], "DC01.corp.example");
        assert_eq!(parsed["applied"].as_array().unwrap().len(), 2);
        assert_eq!(parsed["applied"][1], "Workstation Baseline");
        assert_eq!(parsed["not_applied"][0], "Local Group Policy");
    }

    #[test]
    fn task_row_clips_and_maps_columns() {
        let row = json!({
            "TaskName": "\\Microsoft\\Windows\\UpdateOrchestrator\\Schedule Scan",
            "TaskPath": "\\Microsoft\\Windows\\UpdateOrchestrator\\",
            "State": "Ready",
            "Author": "Microsoft Corporation",
            "Action": "C:\\Windows\\System32\\usoclient.exe StartScan"
        });
        let mapped = task_row(&row);
        assert_eq!(mapped["state"], "Ready");
        assert_eq!(mapped["path"], "\\Microsoft\\Windows\\UpdateOrchestrator\\");
        assert!(mapped["action"].as_str().unwrap().contains("usoclient.exe"));
    }
}
