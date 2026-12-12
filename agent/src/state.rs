//! Local snapshot state: the agent keeps the current and previous collection so
//! the dashboard can show deltas even if a push was missed.

use std::path::{Path, PathBuf};

use serde_json::{json, Value};

pub const AGENT_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Payload the dashboard receives. Stable keys; `assets` is the collector output.
///
/// `pubkey` is the agent's X25519 key (base64url), so the dashboard can seal
/// commands for this host; `actionResults` closes the loop for the previous
/// command batch; `actions` is what this host's policy actually permits.
pub fn payload(
    host: &str,
    seq: u64,
    collected_at: &str,
    assets: Value,
    pubkey: &str,
    action_results: &[Value],
    policy: &Value,
) -> Value {
    json!({
        "agent": {
            "version": AGENT_VERSION,
            "host": host,
            "seq": seq,
            "collectedAt": collected_at,
            "pubkey": pubkey,
        },
        "assets": assets,
        "actions": policy,
        "actionResults": action_results,
    })
}

/// Directory holding `current.json`, `previous.json` and `status.json`.
pub fn snapshot_paths(data_dir: &Path) -> (PathBuf, PathBuf, PathBuf) {
    (
        data_dir.join("current.json"),
        data_dir.join("previous.json"),
        data_dir.join("status.json"),
    )
}

/// Rotate `current.json` into `previous.json`, then write the new snapshot.
/// A failure here must never abort collection: the next tick overwrites it.
pub fn write_snapshot(data_dir: &Path, payload: &Value) -> std::io::Result<PathBuf> {
    std::fs::create_dir_all(data_dir)?;
    let (current, previous, _) = snapshot_paths(data_dir);
    if current.exists() {
        let _ = std::fs::rename(&current, &previous);
    }
    let body = serde_json::to_vec(payload).map_err(std::io::Error::other)?;
    std::fs::write(&current, body)?;
    Ok(current)
}

/// Last collection/push outcome, for `--status` and the installer's checks.
pub fn write_status(data_dir: &Path, status: &Value) -> std::io::Result<()> {
    std::fs::create_dir_all(data_dir)?;
    let (_, _, status_path) = snapshot_paths(data_dir);
    std::fs::write(status_path, serde_json::to_vec_pretty(status)?)
}

pub fn read_status(data_dir: &Path) -> Option<Value> {
    let (_, _, status_path) = snapshot_paths(data_dir);
    let raw = std::fs::read_to_string(status_path).ok()?;
    serde_json::from_str(&raw).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("hbs-agent-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    #[test]
    fn payload_carries_agent_identity_and_assets() {
        let value = payload(
            "web-01",
            7,
            "2026-03-10T00:00:00Z",
            json!({"version": 1}),
            "pk",
            &[],
            &json!({"allowed": []}),
        );
        assert_eq!(value["agent"]["host"], "web-01");
        assert_eq!(value["agent"]["seq"], 7);
        assert_eq!(value["agent"]["version"], AGENT_VERSION);
        assert_eq!(value["assets"]["version"], 1);
    }

    #[test]
    fn second_write_rotates_previous() {
        let dir = temp_dir("rotate");
        let first = payload("h", 1, "t1", json!({"n": 1}), "pk", &[], &json!({}));
        let second = payload("h", 2, "t2", json!({"n": 2}), "pk", &[], &json!({}));
        write_snapshot(&dir, &first).unwrap();
        write_snapshot(&dir, &second).unwrap();
        let (current, previous, _) = snapshot_paths(&dir);
        let current: Value =
            serde_json::from_str(&std::fs::read_to_string(current).unwrap()).unwrap();
        let previous: Value =
            serde_json::from_str(&std::fs::read_to_string(previous).unwrap()).unwrap();
        assert_eq!(current["agent"]["seq"], 2);
        assert_eq!(previous["agent"]["seq"], 1);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn status_round_trips() {
        let dir = temp_dir("status");
        write_status(&dir, &json!({"ok": true})).unwrap();
        assert_eq!(read_status(&dir).unwrap()["ok"], true);
        std::fs::remove_dir_all(&dir).ok();
    }
}
