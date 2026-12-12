//! Windows asset collection through allowlisted, read-only pipelines.
//!
//! Every query is a single `powershell -Command` pipeline that ends in
//! `ConvertTo-Json`: the evidence allowlist only accepts query-shaped
//! pipelines (no `;`, no redirection, no remote-session switches), so this
//! module never gains the ability to change a setting, and each domain reports
//! `denied`/`unavailable` with a reason when the cmdlet does not exist (Server
//! Core) or rights are missing.
//!
//! The JSON parsers are pure and compiled on every platform so they can be
//! unit-tested against captured output on Linux CI.

use serde_json::{json, Value};

use super::clip;

#[cfg(windows)]
use crate::env::Env;

#[cfg(windows)]
const MAX_SERVICES: usize = 800;
#[cfg(windows)]
const MAX_SOFTWARE: usize = 4000;
#[cfg(windows)]
const MAX_ADAPTERS: usize = 64;
#[cfg(windows)]
const MAX_ACCOUNTS: usize = 400;
#[cfg(windows)]
const MAX_PATCHES: usize = 500;
#[cfg(windows)]
const SAMPLE: usize = 50;

/// `ConvertTo-Json` emits an object for one row and an array for many; the
/// collectors all want an array.
pub fn as_array(raw: &str) -> Vec<Value> {
    match serde_json::from_str::<Value>(raw.trim()) {
        Ok(Value::Array(items)) => items,
        Ok(Value::Null) => Vec::new(),
        Ok(single @ Value::Object(_)) => vec![single],
        _ => Vec::new(),
    }
}

fn text(value: &Value, key: &str) -> Value {
    match value.get(key) {
        Some(Value::String(s)) => json!(clip(s)),
        Some(Value::Number(n)) => json!(n),
        Some(Value::Bool(b)) => json!(b),
        Some(Value::Array(items)) => json!(items
            .iter()
            .filter_map(|item| item.as_str().map(clip))
            .collect::<Vec<_>>()),
        _ => Value::Null,
    }
}

/// One `Win32_Service` row.
pub fn service_row(row: &Value) -> Value {
    json!({
        "name": text(row, "Name"),
        "display_name": text(row, "DisplayName"),
        "state": text(row, "State"),
        "start_mode": text(row, "StartMode"),
        "logon_account": text(row, "StartName"),
        "path": text(row, "PathName"),
        "delayed_start": text(row, "DelayedAutoStart"),
    })
}

/// One `Win32_NetworkAdapterConfiguration` row.
pub fn adapter_row(row: &Value) -> Value {
    let addresses = row
        .get("IPAddress")
        .and_then(Value::as_array)
        .map(|items| items.len())
        .unwrap_or(0);
    json!({
        "description": text(row, "Description"),
        "mac": text(row, "MACAddress"),
        "ipv4_addresses": row.get("IPAddress").cloned().unwrap_or(Value::Null),
        "subnets": row.get("IPSubnet").cloned().unwrap_or(Value::Null),
        "gateways": row.get("DefaultIPGateway").cloned().unwrap_or(Value::Null),
        "dns": row.get("DNSServerSearchOrder").cloned().unwrap_or(Value::Null),
        "dhcp": text(row, "DHCPEnabled"),
        "metric": text(row, "IPConnectionMetric"),
        "address_count": addresses,
    })
}

/// One uninstall-registry row; skips entries without a display name.
pub fn software_row(row: &Value) -> Option<Value> {
    let name = row
        .get("DisplayName")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())?;
    Some(json!({
        "name": clip(name),
        "version": row.get("DisplayVersion").map(|v| text(v_value(v), "")).unwrap_or(Value::Null),
        "publisher": text(row, "Publisher"),
        "install_date": text(row, "InstallDate"),
        "location": text(row, "InstallLocation"),
    }))
}

fn v_value(value: &Value) -> &Value {
    value
}

/// One `Get-HotFix` row.
pub fn patch_row(row: &Value) -> Value {
    json!({
        "id": text(row, "HotFixID"),
        "installed_on": text(row, "InstalledOn"),
        "description": text(row, "Description"),
    })
}

/// One `Get-LocalUser` row.
pub fn account_row(row: &Value) -> Value {
    json!({
        "name": text(row, "Name"),
        "enabled": text(row, "Enabled"),
        "last_logon": text(row, "LastLogon"),
        "password_last_set": text(row, "PasswordLastSet"),
        "description": text(row, "Description"),
    })
}

// ---------------------------------------------------------------------------
// Collection (Windows only)
// ---------------------------------------------------------------------------

#[cfg(windows)]
mod imp {
    use super::*;
    use crate::collect::{truncate, Detail, Doc, CAP_DENIED, CAP_OK, CAP_PARTIAL, CAP_UNAVAILABLE};

    pub fn ps(env: &mut dyn Env, script: &str) -> Option<String> {
        env.cmd(
            "powershell",
            &["-NoProfile", "-NonInteractive", "-Command", script],
        )
    }

    const CS: &str = "Get-CimInstance -ClassName Win32_ComputerSystem | Select-Object Manufacturer,Model,TotalPhysicalMemory,NumberOfLogicalProcessors,Domain,PartOfDomain,Workgroup | ConvertTo-Json -Compress";
    const CPU: &str = "Get-CimInstance -ClassName Win32_Processor | Select-Object Name,NumberOfCores,NumberOfLogicalProcessors,MaxClockSpeed,Manufacturer | ConvertTo-Json -Compress";
    const BIOS: &str = "Get-CimInstance -ClassName Win32_BIOS | Select-Object Manufacturer,SMBIOSBIOSVersion,ReleaseDate,SerialNumber | ConvertTo-Json -Compress";
    const BOARD: &str = "Get-CimInstance -ClassName Win32_BaseBoard | Select-Object Manufacturer,Product,SerialNumber | ConvertTo-Json -Compress";
    const SECURE_BOOT: &str = "Confirm-SecureBootUEFI | ConvertTo-Json -Compress";
    const OS: &str = "Get-CimInstance -ClassName Win32_OperatingSystem | Select-Object Caption,Version,BuildNumber,OSArchitecture,InstallDate,LastBootUpTime,TotalVisibleMemorySize,FreePhysicalMemory | ConvertTo-Json -Compress";
    const HOTFIX: &str =
        "Get-HotFix | Select-Object HotFixID,InstalledOn,Description | ConvertTo-Json -Compress";
    const VOLUMES: &str = "Get-CimInstance -ClassName Win32_LogicalDisk | Select-Object DeviceID,DriveType,FileSystem,Size,FreeSpace,VolumeName | ConvertTo-Json -Compress";
    const ADAPTERS: &str = "Get-CimInstance -ClassName Win32_NetworkAdapterConfiguration | Where-Object IPEnabled | Select-Object Description,MACAddress,IPAddress,IPSubnet,DefaultIPGateway,DNSServerSearchOrder,DHCPEnabled,IPConnectionMetric | ConvertTo-Json -Compress";
    const SERVICES: &str = "Get-CimInstance -ClassName Win32_Service | Select-Object Name,DisplayName,State,StartMode,StartName,PathName,DelayedAutoStart | ConvertTo-Json -Compress";
    const SOFTWARE: &str = "Get-ChildItem 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall' | ForEach-Object { Get-ItemProperty $_.PSPath } | Select-Object DisplayName,DisplayVersion,Publisher,InstallDate,InstallLocation | ConvertTo-Json -Compress";
    const USERS: &str = "Get-LocalUser | Select-Object Name,Enabled,LastLogon,PasswordLastSet,Description | ConvertTo-Json -Compress";
    const GROUPS: &str =
        "Get-LocalGroup | Select-Object Name,Description | ConvertTo-Json -Compress";
    const DEFENDER: &str = "Get-MpComputerStatus | Select-Object AntivirusEnabled,RealTimeProtectionEnabled,IsTamperProtected,AntivirusSignatureLastUpdated,AntispywareSignatureLastUpdated | ConvertTo-Json -Compress";
    const DEFENDER_PREFS: &str = "Get-MpPreference | Select-Object DisableRealtimeMonitoring,ControlledFolderAccessEnable,AttackSurfaceReductionRules_Ids,ExclusionPath | ConvertTo-Json -Compress";
    const FIREWALL: &str = "Get-NetFirewallProfile | Select-Object Name,Enabled,DefaultInboundAction,DefaultOutboundAction | ConvertTo-Json -Compress";

    pub fn hardware(env: &mut dyn Env, doc: &mut Doc) {
        let cs = ps(env, CS);
        let cpu = ps(env, CPU);
        let bios = ps(env, BIOS);
        let board = ps(env, BOARD);
        let secure_boot = ps(env, SECURE_BOOT);
        let first = |raw: &Option<String>| -> Value {
            raw.as_deref()
                .map(as_array)
                .and_then(|mut rows| rows.drain(..).next())
                .unwrap_or(Value::Null)
        };
        let cs_row = first(&cs);
        let cpu_rows = cpu.as_deref().map(as_array).unwrap_or_default();
        let value = json!({
            "system": cs_row,
            "cpu": cpu_rows,
            "bios": first(&bios),
            "board": first(&board),
            "secure_boot": secure_boot
                .as_deref()
                .map(|raw| matches!(raw.trim().to_ascii_lowercase().as_str(), "true"))
                .filter(|_| secure_boot.is_some()),
        });
        doc.cap(
            "hardware",
            if cs.is_some() {
                CAP_OK
            } else {
                CAP_UNAVAILABLE
            },
        );
        doc.put("hardware", value);
    }

    pub fn os(env: &mut dyn Env, detail: Detail, doc: &mut Doc) {
        let os = ps(env, OS);
        let row = os
            .as_deref()
            .map(as_array)
            .and_then(|mut rows| rows.drain(..).next())
            .unwrap_or(Value::Null);
        let mut patches = ps(env, HOTFIX)
            .as_deref()
            .map(as_array)
            .map(|rows| rows.iter().map(patch_row).collect::<Vec<_>>())
            .unwrap_or_default();
        doc.count("patches", patches.len());
        if truncate(&mut patches, detail.items(MAX_PATCHES, SAMPLE)) {
            doc.truncated("patches");
        }
        doc.put("os", json!({ "operating_system": row, "patches": patches }));
        doc.cap(
            "os",
            if os.is_some() {
                CAP_OK
            } else {
                CAP_UNAVAILABLE
            },
        );
        doc.cap(
            "patches",
            if patches.is_empty() {
                CAP_UNAVAILABLE
            } else {
                CAP_OK
            },
        );
    }

    pub fn volumes(env: &mut dyn Env, detail: Detail, doc: &mut Doc) {
        let Some(raw) = ps(env, VOLUMES) else {
            doc.cap("volumes", CAP_UNAVAILABLE);
            return;
        };
        let mut items = as_array(&raw);
        doc.count("volumes", items.len());
        if truncate(&mut items, detail.items(64, 16)) {
            doc.truncated("volumes");
        }
        doc.put("volumes", Value::Array(items));
        doc.cap("volumes", CAP_OK);
    }

    pub fn adapters(env: &mut dyn Env, detail: Detail, doc: &mut Doc) {
        let Some(raw) = ps(env, ADAPTERS) else {
            doc.cap("network", CAP_UNAVAILABLE);
            return;
        };
        let mut items: Vec<Value> = as_array(&raw).iter().map(adapter_row).collect();
        doc.count("network_adapters", items.len());
        if truncate(&mut items, detail.items(MAX_ADAPTERS, MAX_ADAPTERS)) {
            doc.truncated("network_adapters");
        }
        doc.put("network", json!({ "adapters": items }));
        doc.cap("network", CAP_OK);
    }

    pub fn services(env: &mut dyn Env, detail: Detail, doc: &mut Doc) {
        let Some(raw) = ps(env, SERVICES) else {
            doc.cap("services", CAP_UNAVAILABLE);
            return;
        };
        let mut items: Vec<Value> = as_array(&raw).iter().map(service_row).collect();
        doc.count("services", items.len());
        doc.count(
            "services_running",
            items
                .iter()
                .filter(|row| row["state"].as_str() == Some("Running"))
                .count(),
        );
        if truncate(&mut items, detail.items(MAX_SERVICES, SAMPLE)) {
            doc.truncated("services");
        }
        doc.put("services", Value::Array(items));
        doc.cap("services", CAP_OK);
    }

    pub fn software(env: &mut dyn Env, detail: Detail, doc: &mut Doc) {
        let Some(raw) = ps(env, SOFTWARE) else {
            doc.cap("software", CAP_DENIED);
            doc.error("software", "uninstall registry key not readable");
            return;
        };
        let mut items: Vec<Value> = as_array(&raw).iter().filter_map(software_row).collect();
        doc.count("software", items.len());
        if truncate(&mut items, detail.items(MAX_SOFTWARE, SAMPLE)) {
            doc.truncated("software");
        }
        doc.put("software", Value::Array(items));
        doc.cap("software", CAP_OK);
    }

    pub fn accounts(env: &mut dyn Env, detail: Detail, doc: &mut Doc) {
        let mut users = ps(env, USERS)
            .as_deref()
            .map(as_array)
            .map(|rows| rows.iter().map(account_row).collect::<Vec<_>>())
            .unwrap_or_default();
        let groups = ps(env, GROUPS).as_deref().map(as_array).unwrap_or_default();
        doc.count("accounts", users.len());
        doc.count(
            "accounts_enabled",
            users.iter().filter(|row| row["enabled"] == true).count(),
        );
        doc.count("groups", groups.len());
        let state = if users.is_empty() { CAP_DENIED } else { CAP_OK };
        if crate::collect::truncate(&mut users, detail.items(MAX_ACCOUNTS, SAMPLE)) {
            doc.truncated("accounts");
        }
        doc.put("accounts", json!({ "users": users, "groups": groups }));
        doc.cap("accounts", state);
    }

    pub fn security(env: &mut dyn Env, doc: &mut Doc) {
        let defender = ps(env, DEFENDER);
        let prefs = ps(env, DEFENDER_PREFS);
        let firewall = ps(env, FIREWALL);
        let defender_row = defender
            .as_deref()
            .map(as_array)
            .and_then(|mut rows| rows.drain(..).next())
            .unwrap_or(Value::Null);
        let prefs_row = prefs
            .as_deref()
            .map(as_array)
            .and_then(|mut rows| rows.drain(..).next())
            .unwrap_or(Value::Null);
        let firewall_rows = firewall.as_deref().map(as_array).unwrap_or_default();
        doc.count(
            "firewall_profiles",
            firewall_rows
                .iter()
                .filter(|row| row["Enabled"] == true || row["Enabled"] == 1)
                .count(),
        );
        doc.put(
            "security",
            json!({
                "defender": defender_row,
                "defender_preferences": prefs_row,
                "firewall_profiles": firewall_rows,
            }),
        );
        let state = if defender.is_some() {
            CAP_OK
        } else if firewall.is_some() {
            CAP_PARTIAL
        } else {
            CAP_DENIED
        };
        doc.cap("security", state);
    }

    pub fn collect(env: &mut dyn Env, detail: Detail, doc: &mut Doc) {
        hardware(env, doc);
        os(env, detail, doc);
        volumes(env, detail, doc);
        adapters(env, detail, doc);
        services(env, detail, doc);
        software(env, detail, doc);
        accounts(env, detail, doc);
        security(env, doc);
        // Absolute path: this code lives in `mod imp`, so `super` is `windows`,
        // not `collect` - which is exactly how this went unnoticed on Linux,
        // where the Windows path is not compiled.
        crate::collect::windows_more::collect(env, detail, doc);
        crate::collect::windows_more::not_applicable(doc);
    }
}

#[cfg(windows)]
pub use imp::collect;
