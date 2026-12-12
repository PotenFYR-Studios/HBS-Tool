//! The agent's own X25519 identity.
//!
//! Generated on first start and stored next to the snapshots (0600). The public
//! half travels in every push so the dashboard can seal commands for this host;
//! the secret half never leaves the machine and is used only to open the command
//! envelope. Rotating the file is enough to invalidate every pending command.

use std::path::{Path, PathBuf};

use serde_json::Value;

use crate::seal;

pub struct Identity {
    secret: [u8; 32],
    public: String,
}

fn path_of(data_dir: &Path) -> PathBuf {
    data_dir.join("identity.json")
}

impl Identity {
    pub fn public_b64(&self) -> &str {
        &self.public
    }

    /// Open a sealed envelope addressed to this agent.
    pub fn open(&self, envelope: &Value) -> Result<Vec<u8>, String> {
        seal::open(&self.secret, &envelope.to_string())
    }
}

pub fn load_or_create(data_dir: &Path) -> Result<Identity, String> {
    let path = path_of(data_dir);
    if let Ok(raw) = std::fs::read_to_string(&path) {
        if let Ok(value) = serde_json::from_str::<Value>(&raw) {
            if let Some(secret) = value.get("secret").and_then(Value::as_str) {
                if let Ok(bytes) = seal::parse_key(secret) {
                    let public = seal::parse_key_b64(&seal::public_of(&bytes));
                    return Ok(Identity {
                        secret: bytes,
                        public,
                    });
                }
            }
        }
        // A corrupt identity is replaced rather than silently reused: the
        // dashboard will re-learn the public key from the next push.
        let _ = std::fs::rename(&path, path.with_extension("json.bad"));
    }

    let (secret, public) = seal::generate_keypair()?;
    let _ = std::fs::create_dir_all(data_dir);
    let body = serde_json::json!({ "secret": seal::parse_key_b64(&secret) });
    std::fs::write(
        &path,
        serde_json::to_vec_pretty(&body).map_err(|e| e.to_string())?,
    )
    .map_err(|e| format!("identity {}: {e}", path.display()))?;
    restrict(&path);
    Ok(Identity {
        secret,
        public: seal::parse_key_b64(&public),
    })
}

/// 0600 on Unix; a no-op elsewhere (the service runs as LocalSystem).
fn restrict(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("hbs-id-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    #[test]
    fn creates_then_reuses_the_same_identity() {
        let dir = dir("reuse");
        let first = load_or_create(&dir).unwrap();
        let second = load_or_create(&dir).unwrap();
        assert_eq!(first.public_b64(), second.public_b64());
        assert_eq!(seal::parse_key(first.public_b64()).unwrap().len(), 32);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_corrupt_identity_is_replaced_not_reused() {
        let dir = dir("corrupt");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(path_of(&dir), "{not json").unwrap();
        let identity = load_or_create(&dir).unwrap();
        assert_eq!(seal::parse_key(identity.public_b64()).unwrap().len(), 32);
        assert!(dir.join("identity.json.bad").exists());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn opens_an_envelope_sealed_to_its_public_key() {
        let dir = dir("open");
        let identity = load_or_create(&dir).unwrap();
        let public = seal::parse_key(identity.public_b64()).unwrap();
        let sealed = seal::seal(&public, b"{\"commands\":[]}").unwrap();
        let value: Value = serde_json::from_str(&sealed).unwrap();
        assert_eq!(identity.open(&value).unwrap(), b"{\"commands\":[]}");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn identity_file_is_not_world_readable() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dir = dir("mode");
            load_or_create(&dir).unwrap();
            let mode = std::fs::metadata(path_of(&dir))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600, "identity must not be world readable");
            std::fs::remove_dir_all(&dir).ok();
        }
    }
}
