//! Service installation: the agent must survive reboot, so the installer writes
//! a real service definition rather than a shell profile hook.
//!
//! Linux: a systemd unit (`hbs-agent.service`) with `Restart=always`.
//! Windows: a service via `sc.exe` with automatic start (needs an elevated
//! shell, which the installer reports instead of pretending).

use std::path::{Path, PathBuf};

pub const UNIT_NAME: &str = "hbs-agent";

/// systemd unit for the current binary and data directory.
pub fn systemd_unit(
    exe: &Path,
    data_dir: &Path,
    interval_secs: u64,
    endpoint: Option<&str>,
    token_file: Option<&Path>,
) -> String {
    let mut exec = format!(
        "{} --interval {} --data-dir {}",
        exe.display(),
        interval_secs,
        data_dir.display()
    );
    if let Some(endpoint) = endpoint {
        exec.push_str(&format!(" --endpoint {endpoint}"));
    }
    if let Some(token) = token_file {
        exec.push_str(&format!(" --token-file {}", token.display()));
    }
    format!(
        "[Unit]\n\
         Description=HBS asset agent (read-only inventory)\n\
         After=network-online.target\n\
         Wants=network-online.target\n\
         \n\
         [Service]\n\
         Type=simple\n\
         ExecStart={exec}\n\
         Restart=always\n\
         RestartSec=30\n\
         # The agent only reads the host; it needs no write access outside its\n\
         # data directory and no new privileges.\n\
         ProtectSystem=strict\n\
         ProtectHome=read-only\n\
         ReadWritePaths={data}\n\
         NoNewPrivileges=true\n\
         PrivateTmp=true\n\
         \n\
         [Install]\n\
         WantedBy=multi-user.target\n",
        exec = exec,
        data = data_dir.display()
    )
}

/// Path of the unit file for this install.
pub fn unit_path() -> PathBuf {
    PathBuf::from(format!("/etc/systemd/system/{UNIT_NAME}.service"))
}

#[cfg(target_os = "linux")]
pub fn install(
    exe: &Path,
    data_dir: &Path,
    interval_secs: u64,
    endpoint: Option<&str>,
    token_file: Option<&Path>,
) -> Result<String, String> {
    let unit = systemd_unit(exe, data_dir, interval_secs, endpoint, token_file);
    let path = unit_path();
    std::fs::create_dir_all(data_dir)
        .map_err(|e| format!("data dir {}: {e}", data_dir.display()))?;
    std::fs::write(&path, unit).map_err(|e| {
        format!(
            "could not write {} ({e}); run the installer as root",
            path.display()
        )
    })?;
    let reload = std::process::Command::new("systemctl")
        .arg("daemon-reload")
        .status();
    if !matches!(reload, Ok(status) if status.success()) {
        return Err("systemctl daemon-reload failed".into());
    }
    let enabled = std::process::Command::new("systemctl")
        .args(["enable", "--now", &format!("{UNIT_NAME}.service")])
        .status();
    match enabled {
        Ok(status) if status.success() => Ok(format!(
            "installed {} and started {UNIT_NAME}.service (interval {interval_secs}s)",
            path.display()
        )),
        _ => Err("systemctl enable --now failed".into()),
    }
}

#[cfg(target_os = "linux")]
pub fn uninstall() -> Result<String, String> {
    let _ = std::process::Command::new("systemctl")
        .args(["disable", "--now", &format!("{UNIT_NAME}.service")])
        .status();
    let path = unit_path();
    if path.exists() {
        std::fs::remove_file(&path).map_err(|e| format!("remove {}: {e}", path.display()))?;
    }
    let _ = std::process::Command::new("systemctl")
        .arg("daemon-reload")
        .status();
    Ok(format!("removed {}", path.display()))
}

#[cfg(windows)]
pub fn install(
    exe: &Path,
    data_dir: &Path,
    interval_secs: u64,
    endpoint: Option<&str>,
    token_file: Option<&Path>,
) -> Result<String, String> {
    std::fs::create_dir_all(data_dir).map_err(|e| format!("data dir: {e}"))?;
    let mut bin = format!(
        "{} --interval {} --data-dir {}",
        exe.display(),
        interval_secs,
        data_dir.display()
    );
    if let Some(endpoint) = endpoint {
        bin.push_str(&format!(" --endpoint {endpoint}"));
    }
    if let Some(token) = token_file {
        bin.push_str(&format!(" --token-file {}", token.display()));
    }
    let create = std::process::Command::new("sc")
        .args([
            "create",
            "HBSAgent",
            "binPath=",
            &bin,
            "start=",
            "auto",
            "DisplayName=",
            "HBS Asset Agent",
        ])
        .status();
    match create {
        Ok(status) if status.success() => {
            let _ = std::process::Command::new("sc")
                .args(["start", "HBSAgent"])
                .status();
            Ok("installed HBSAgent service (auto start)".into())
        }
        _ => Err("sc create failed; run the installer from an elevated prompt".into()),
    }
}

#[cfg(windows)]
pub fn uninstall() -> Result<String, String> {
    let _ = std::process::Command::new("sc")
        .args(["stop", "HBSAgent"])
        .status();
    let delete = std::process::Command::new("sc")
        .args(["delete", "HBSAgent"])
        .status();
    match delete {
        Ok(status) if status.success() => Ok("removed HBSAgent service".into()),
        _ => Err("sc delete failed; run from an elevated prompt".into()),
    }
}

#[cfg(not(any(target_os = "linux", windows)))]
pub fn install(
    _exe: &Path,
    _data_dir: &Path,
    _interval: u64,
    _endpoint: Option<&str>,
    _token: Option<&Path>,
) -> Result<String, String> {
    Err(
        "this platform has no service installer yet (Linux systemd and Windows sc are supported)"
            .into(),
    )
}

#[cfg(not(any(target_os = "linux", windows)))]
pub fn uninstall() -> Result<String, String> {
    Err("this platform has no service installer yet".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unit_carries_interval_data_dir_and_endpoint() {
        let unit = systemd_unit(
            Path::new("/usr/local/bin/hbs-agent"),
            Path::new("/var/lib/hbs-agent"),
            300,
            Some("https://hbs.example.test/api/agent/asset"),
            Some(Path::new("/etc/hbs-agent/token")),
        );
        assert!(unit.contains(
            "ExecStart=/usr/local/bin/hbs-agent --interval 300 --data-dir /var/lib/hbs-agent"
        ));
        assert!(unit.contains("--endpoint https://hbs.example.test/api/agent/asset"));
        assert!(unit.contains("--token-file /etc/hbs-agent/token"));
        assert!(unit.contains("Restart=always"));
        assert!(unit.contains("NoNewPrivileges=true"));
        assert!(unit.contains("ReadWritePaths=/var/lib/hbs-agent"));
        assert!(unit.contains("WantedBy=multi-user.target"));
    }

    #[test]
    fn unit_omits_optional_flags_when_unset() {
        let unit = systemd_unit(
            Path::new("/bin/hbs-agent"),
            Path::new("/tmp/d"),
            60,
            None,
            None,
        );
        assert!(!unit.contains("--endpoint"));
        assert!(!unit.contains("--token-file"));
    }
}
