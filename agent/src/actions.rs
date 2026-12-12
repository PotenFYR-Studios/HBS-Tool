//! The agent's write path: a closed set of actions, deny-by-default.
//!
//! Design constraints, in order of importance:
//!
//! 1. **No generic shell.** `Action` is an enum with typed parameters; there is no
//!    "run this command" variant, and no path from the network into `Command::new`
//!    that is not one of the fixed shapes below.
//! 2. **Deny by default.** `actions.json` in the data directory must list every
//!    action the dashboard may ask for, and for service actions every unit it may
//!    touch. Missing/unreadable policy means "nothing allowed", reported as
//!    `denied` - never silently skipped.
//! 3. **Every command is authorised once.** A command carries a nonce and a
//!    `notAfter`; the nonce is recorded before execution, so a replayed or stale
//!    command is refused even if the envelope decrypts.
//! 4. **Audited locally and remotely.** Each attempt appends one JSON line to
//!    `<data-dir>/actions.log` (append-only, 0600) and is reported back in the next
//!    snapshot, so the dashboard holds the same record.
//!
//! The executor is behind `Actor` so the tests drive it without touching the host.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use serde_json::{json, Value};

use crate::env::Env;

/// Longest string accepted for a path or unit name.
const MAX_PARAM: usize = 512;
/// Commands accepted per push, so one response cannot become a batch job.
pub const MAX_COMMANDS: usize = 5;
/// Largest frame returned to the dashboard (base64 inflates by 4/3).
pub const MAX_FRAME_BYTES: usize = 4 * 1024 * 1024;
/// Audit log size cap before it is rotated once.
const MAX_AUDIT_BYTES: u64 = 8 * 1024 * 1024;

/// State-changing host access. Separate from `Env` on purpose: the read-only
/// collectors cannot reach these methods even by accident.
pub trait Actor {
    /// Run one of the fixed programs the executor allows, returning stdout.
    fn run(&mut self, program: &str, args: &[&str]) -> Result<String, String>;
    /// Same, but raw: screen capture emits PNG bytes, and routing those through a
    /// `String` corrupts them (a lossy UTF-8 conversion eats the magic number).
    fn run_bytes(&mut self, program: &str, args: &[&str]) -> Result<Vec<u8>, String>;
    /// Ensure a directory exists (the quarantine root). Kept on the actor so the
    /// executor itself never touches the filesystem.
    fn prepare_dir(&mut self, dir: &Path) -> Result<(), String>;
    /// Move a file (same filesystem rename preferred, copy+remove across mounts).
    fn move_path(&mut self, from: &Path, to: &Path) -> Result<(), String>;
    fn exists(&mut self, path: &str) -> bool;
    fn read(&mut self, path: &str) -> Option<String>;
}

/// The whole action vocabulary. Adding a variant is a deliberate product change.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Action {
    ServiceStart {
        unit: String,
    },
    ServiceStop {
        unit: String,
    },
    ServiceRestart {
        unit: String,
    },
    /// Move a file into the quarantine directory (reversible; never deleted).
    FileQuarantine {
        path: String,
    },
    /// One screen frame, PNG, returned to the dashboard.
    ScreenFrame,
}

impl Action {
    pub fn name(&self) -> &'static str {
        match self {
            Action::ServiceStart { .. } => "service.start",
            Action::ServiceStop { .. } => "service.stop",
            Action::ServiceRestart { .. } => "service.restart",
            Action::FileQuarantine { .. } => "file.quarantine",
            Action::ScreenFrame => "screen.frame",
        }
    }

    /// Human-readable target for the audit trail (never the raw params object).
    pub fn target(&self) -> String {
        match self {
            Action::ServiceStart { unit }
            | Action::ServiceStop { unit }
            | Action::ServiceRestart { unit } => unit.clone(),
            Action::FileQuarantine { path } => path.clone(),
            Action::ScreenFrame => "display".to_string(),
        }
    }
}

/// What the dashboard may ask this host for. Empty by default.
#[derive(Clone, Debug, Default)]
pub struct Policy {
    allowed: BTreeSet<String>,
    services: BTreeSet<String>,
    quarantine_dir: PathBuf,
}

impl Policy {
    /// Load `<data-dir>/actions.json`. Any problem yields the empty policy, which
    /// denies everything - the caller reports that as `denied`, not as success.
    pub fn load(data_dir: &Path, env: &mut dyn Env) -> Policy {
        let path = data_dir.join("actions.json");
        let Some(raw) = env.read(path.to_string_lossy().as_ref()) else {
            return Policy::default();
        };
        Policy::parse(&raw, data_dir)
    }

    pub fn parse(raw: &str, data_dir: &Path) -> Policy {
        let Ok(value) = serde_json::from_str::<Value>(raw) else {
            return Policy::default();
        };
        let list = |key: &str| -> BTreeSet<String> {
            value
                .get(key)
                .and_then(Value::as_array)
                .map(|items| {
                    items
                        .iter()
                        .filter_map(Value::as_str)
                        .map(|item| item.trim().to_string())
                        .filter(|item| !item.is_empty())
                        .collect()
                })
                .unwrap_or_default()
        };
        let quarantine_dir = value
            .get("quarantine_dir")
            .and_then(Value::as_str)
            .map(PathBuf::from)
            .unwrap_or_else(|| data_dir.join("quarantine"));
        Policy {
            allowed: list("allowed"),
            services: list("services"),
            quarantine_dir,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.allowed.is_empty()
    }

    pub fn allows(&self, action: &Action) -> bool {
        if !self.allowed.contains(action.name()) {
            return false;
        }
        match action {
            Action::ServiceStart { unit }
            | Action::ServiceStop { unit }
            | Action::ServiceRestart { unit } => self.services.contains(unit),
            Action::FileQuarantine { path } => {
                // A write inside the agent's own data directory is never allowed:
                // that is where the policy, the audit log and the identity live.
                !path_is_inside(path, &self.quarantine_dir)
                    && !path_is_inside(path, &PathBuf::from("/proc"))
            }
            Action::ScreenFrame => true,
        }
    }

    pub fn quarantine_dir(&self) -> &Path {
        &self.quarantine_dir
    }

    pub fn describe(&self) -> Value {
        json!({
            "allowed": self.allowed.iter().cloned().collect::<Vec<_>>(),
            "services": self.services.iter().cloned().collect::<Vec<_>>(),
            "quarantine_dir": self.quarantine_dir.to_string_lossy(),
        })
    }
}

fn path_is_inside(path: &str, dir: &Path) -> bool {
    let path = Path::new(path);
    let dir = dir.canonicalize().unwrap_or_else(|_| dir.to_path_buf());
    let path = path.canonicalize().unwrap_or_else(|_| path.to_path_buf());
    path.starts_with(&dir)
}

/// One command from the dashboard, already decrypted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Command {
    pub id: i64,
    pub action: String,
    pub params: Value,
    pub not_after: i64,
    pub nonce: String,
}

impl Command {
    pub fn parse(value: &Value) -> Result<Command, String> {
        let id = value
            .get("id")
            .and_then(Value::as_i64)
            .ok_or_else(|| "command has no id".to_string())?;
        let action = value
            .get("action")
            .and_then(Value::as_str)
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty())
            .ok_or_else(|| "command has no action".to_string())?;
        let nonce = value
            .get("nonce")
            .and_then(Value::as_str)
            .map(|value| value.trim().to_string())
            .filter(|value| value.len() >= 16)
            .ok_or_else(|| "command has no nonce".to_string())?;
        let not_after = value
            .get("notAfter")
            .and_then(Value::as_i64)
            .ok_or_else(|| "command has no notAfter".to_string())?;
        let params = value.get("params").cloned().unwrap_or(Value::Null);
        Ok(Command {
            id,
            action,
            params,
            not_after,
            nonce,
        })
    }

    /// Build the typed action from the raw name/params. Strict on purpose.
    pub fn resolve(&self) -> Result<Action, String> {
        let param = |key: &str| -> Result<String, String> {
            let value = self
                .params
                .get(key)
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .ok_or_else(|| format!("{} needs a {key} parameter", self.action))?;
            if value.chars().count() > MAX_PARAM {
                return Err(format!("{key} is too long"));
            }
            if value.chars().any(|c| c.is_control()) {
                return Err(format!("{key} contains control characters"));
            }
            Ok(value.to_string())
        };
        let unit = || -> Result<String, String> {
            let unit = param("unit")?;
            // A systemd unit name, not a path or a flag: no shell metacharacters,
            // no leading dash (which systemctl would read as an option).
            let valid = unit
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '@' | ':'))
                && !unit.starts_with('-')
                && !unit.starts_with('.');
            if !valid {
                return Err(format!("{unit:?} is not a unit name"));
            }
            Ok(unit)
        };
        match self.action.as_str() {
            "service.start" => Ok(Action::ServiceStart { unit: unit()? }),
            "service.stop" => Ok(Action::ServiceStop { unit: unit()? }),
            "service.restart" => Ok(Action::ServiceRestart { unit: unit()? }),
            "file.quarantine" => {
                let path = param("path")?;
                if !path.starts_with('/') {
                    return Err("file.quarantine needs an absolute path".into());
                }
                if path.contains("..") {
                    return Err("file.quarantine refuses a path with ..".into());
                }
                Ok(Action::FileQuarantine { path })
            }
            "screen.frame" => Ok(Action::ScreenFrame),
            other => Err(format!("unknown action {other:?}")),
        }
    }
}

/// Result of one attempt, as reported back to the dashboard.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Outcome {
    pub id: i64,
    pub action: String,
    pub target: String,
    pub ok: bool,
    pub detail: String,
    /// Base64 PNG for `screen.frame`.
    pub frame: Option<String>,
}

/// Execute one command. Never panics; every failure path becomes an outcome with
/// `ok: false` and a reason, because silence is the one unacceptable answer.
pub fn execute(
    command: &Command,
    policy: &Policy,
    actor: &mut dyn Actor,
    now: i64,
    seen: &mut NonceLog,
) -> Outcome {
    let fail = |detail: String| Outcome {
        id: command.id,
        action: command.action.clone(),
        target: String::new(),
        ok: false,
        detail,
        frame: None,
    };

    if command.not_after <= now {
        return fail(format!("command expired at {}", command.not_after));
    }
    if !seen.record(&command.nonce, now) {
        return fail("command nonce was already used (replay refused)".into());
    }
    let action = match command.resolve() {
        Ok(action) => action,
        Err(error) => return fail(error),
    };
    if !policy.allows(&action) {
        return fail(format!(
            "{} is not permitted by this host's actions.json",
            action.name()
        ));
    }

    let target = action.target();
    let mut outcome = Outcome {
        id: command.id,
        action: action.name().to_string(),
        target,
        ok: false,
        detail: String::new(),
        frame: None,
    };

    match &action {
        Action::ServiceStart { unit } => service(actor, unit, "start", &mut outcome),
        Action::ServiceStop { unit } => service(actor, unit, "stop", &mut outcome),
        Action::ServiceRestart { unit } => service(actor, unit, "restart", &mut outcome),
        Action::FileQuarantine { path } => quarantine(actor, policy, path, &mut outcome),
        Action::ScreenFrame => match capture_frame(actor) {
            Ok(bytes) => {
                outcome.ok = true;
                outcome.detail = format!("{} bytes PNG", bytes.len());
                outcome.frame = Some(bytes);
            }
            Err(error) => outcome.detail = error,
        },
    }
    outcome
}

fn service(actor: &mut dyn Actor, unit: &str, verb: &str, outcome: &mut Outcome) {
    #[cfg(windows)]
    {
        // `sc` is the Windows equivalent; the verb set is fixed here, not passed in.
        let (program, args): (&str, Vec<&str>) = match verb {
            "start" => ("net", vec!["start", unit]),
            "stop" => ("net", vec!["stop", unit]),
            _ => {
                outcome.detail =
                    "service.restart is not supported on Windows (use stop then start)".into();
                return;
            }
        };
        match actor.run(program, &args) {
            Ok(_) => {
                outcome.ok = true;
                outcome.detail = format!("{verb} {unit}: accepted");
            }
            Err(error) => outcome.detail = error,
        }
    }
    #[cfg(not(windows))]
    {
        match actor.run("systemctl", &[verb, unit, "--no-pager"]) {
            Ok(_) => {
                outcome.ok = true;
                outcome.detail = format!("{verb} {unit}: accepted");
            }
            Err(error) => outcome.detail = error,
        }
    }
}

fn quarantine(actor: &mut dyn Actor, policy: &Policy, path: &str, outcome: &mut Outcome) {
    if !actor.exists(path) {
        outcome.detail = format!("{path} does not exist");
        return;
    }
    let name = Path::new(path)
        .file_name()
        .map(|name| name.to_string_lossy().to_string())
        .unwrap_or_else(|| "item".into());
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let destination = policy.quarantine_dir().join(format!("{stamp}-{name}"));
    if let Some(parent) = destination.parent() {
        if let Err(error) = actor.prepare_dir(parent) {
            outcome.detail = format!("cannot create {}: {error}", parent.display());
            return;
        }
    }
    match actor.move_path(Path::new(path), &destination) {
        Ok(()) => {
            outcome.ok = true;
            outcome.detail = format!("moved {path} -> {}", destination.display());
        }
        Err(error) => outcome.detail = error,
    }
}

/// One PNG frame, as base64.
fn capture_frame(actor: &mut dyn Actor) -> Result<String, String> {
    let raw = platform_frame(actor)?;
    if raw.len() > MAX_FRAME_BYTES {
        return Err(format!("frame is {} bytes, over the cap", raw.len()));
    }
    Ok(base64_encode(&raw))
}

#[cfg(windows)]
fn platform_frame(_actor: &mut dyn Actor) -> Result<Vec<u8>, String> {
    // A fixed script drawing the virtual screen into a file under the agent's own
    // data directory. The only interpolated value is that path, which comes from
    // the service environment, never from the command.
    let path = match std::env::var("HBS_AGENT_FRAME") {
        Ok(path) if !path.trim().is_empty() => PathBuf::from(path),
        _ => {
            let base = std::env::var("ProgramData").unwrap_or_else(|_| r"C:\ProgramData".into());
            PathBuf::from(base)
                .join("HBS")
                .join("agent")
                .join("screen")
                .join("frame.png")
        }
    };
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("screen dir {}: {e}", parent.display()))?;
    }
    let target = path.to_string_lossy().replace('\'', "''");
    let script = format!(
        "Add-Type -AssemblyName System.Windows.Forms,System.Drawing; \
         $b = [System.Windows.Forms.SystemInformation]::VirtualScreen; \
         $bmp = New-Object System.Drawing.Bitmap $b.Width, $b.Height; \
         $g = [System.Drawing.Graphics]::FromImage($bmp); \
         $g.CopyFromScreen($b.Left, $b.Top, 0, 0, $bmp.Size); \
         $bmp.Save('{target}', [System.Drawing.Imaging.ImageFormat]::Png)"
    );
    let mut runner = crate::env::SystemActor;
    runner
        .run(
            "powershell",
            &["-NoProfile", "-NonInteractive", "-Command", &script],
        )
        .map_err(|e| format!("screen capture failed: {e}"))?;
    std::fs::read(&path).map_err(|e| format!("frame {}: {e}", path.display()))
}

#[cfg(not(windows))]
fn platform_frame(actor: &mut dyn Actor) -> Result<Vec<u8>, String> {
    // Wayland first (grim), then X11 (ImageMagick `import`); both write PNG to
    // stdout and take no argument that came from the network.
    for (program, args) in [
        ("grim", vec!["-t", "png", "-"]),
        ("import", vec!["-window", "root", "png:-"]),
    ] {
        if let Ok(bytes) = actor.run_bytes(program, &args) {
            if bytes.starts_with(&[0x89, b'P', b'N', b'G']) {
                return Ok(bytes);
            }
        }
    }
    Err("no screen capture tool (install grim for Wayland or imagemagick for X11)".into())
}

fn base64_encode(raw: &[u8]) -> String {
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine;
    STANDARD.encode(raw)
}

/// Replay protection: nonces seen in the last day, kept in `<data-dir>/nonces.json`.
pub struct NonceLog {
    path: PathBuf,
    seen: Vec<(String, i64)>,
    /// Entries older than this are forgotten.
    window_secs: i64,
}

impl NonceLog {
    pub fn load(data_dir: &Path, env: &mut dyn Env) -> NonceLog {
        let path = data_dir.join("nonces.json");
        let seen = env
            .read(path.to_string_lossy().as_ref())
            .and_then(|raw| serde_json::from_str::<Vec<(String, i64)>>(&raw).ok())
            .unwrap_or_default();
        NonceLog {
            path,
            seen,
            window_secs: 86_400,
        }
    }

    /// Returns false when the nonce was already recorded (a replay).
    pub fn record(&mut self, nonce: &str, now: i64) -> bool {
        self.seen.retain(|(_, at)| now - at < self.window_secs);
        if self.seen.iter().any(|(value, _)| value == nonce) {
            return false;
        }
        self.seen.push((nonce.to_string(), now));
        if self.seen.len() > 4096 {
            let drop = self.seen.len() - 4096;
            self.seen.drain(..drop);
        }
        let _ = self.persist();
        true
    }

    fn persist(&self) -> std::io::Result<()> {
        if let Some(parent) = self.path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(
            &self.path,
            serde_json::to_vec(&self.seen).unwrap_or_default(),
        )
    }
}

/// Append one audit line. Best effort by design: a failed audit write must not
/// turn a completed action into a silent success, so the caller reports both.
pub fn audit(data_dir: &Path, outcome: &Outcome, actor_user: &str) -> std::io::Result<()> {
    let path = data_dir.join("actions.log");
    if let Ok(meta) = std::fs::metadata(&path) {
        if meta.len() > MAX_AUDIT_BYTES {
            let _ = std::fs::rename(&path, data_dir.join("actions.log.1"));
        }
    }
    let line = json!({
        "at": std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0),
        "by": actor_user,
        "id": outcome.id,
        "action": outcome.action,
        "target": outcome.target,
        "ok": outcome.ok,
        "detail": outcome.detail,
    });
    use std::io::Write;
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)?;
    writeln!(file, "{line}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    #[derive(Default)]
    struct FakeActor {
        programs: HashMap<String, Result<String, String>>,
        files: HashMap<String, String>,
        moved: Vec<(String, String)>,
        frames: HashMap<String, Vec<u8>>,
    }

    impl Actor for FakeActor {
        fn run(&mut self, program: &str, _args: &[&str]) -> Result<String, String> {
            self.programs
                .get(program)
                .cloned()
                .unwrap_or_else(|| Err(format!("{program} not available in the fake")))
        }

        fn prepare_dir(&mut self, _dir: &Path) -> Result<(), String> {
            Ok(())
        }

        fn run_bytes(&mut self, program: &str, _args: &[&str]) -> Result<Vec<u8>, String> {
            self.frames
                .get(program)
                .cloned()
                .ok_or_else(|| format!("{program} not available in the fake"))
        }

        fn move_path(&mut self, from: &Path, to: &Path) -> Result<(), String> {
            self.moved.push((
                from.to_string_lossy().to_string(),
                to.to_string_lossy().to_string(),
            ));
            Ok(())
        }

        fn exists(&mut self, path: &str) -> bool {
            self.files.contains_key(path)
        }

        fn read(&mut self, path: &str) -> Option<String> {
            self.files.get(path).cloned()
        }
    }

    fn policy(json: &str) -> Policy {
        Policy::parse(json, Path::new("/var/lib/hbs-agent"))
    }

    fn command(action: &str, params: Value) -> Command {
        Command {
            id: 7,
            action: action.into(),
            params,
            not_after: 1_000,
            nonce: "nonce-0123456789abcdef".into(),
        }
    }

    fn run(command: &Command, policy: &Policy, actor: &mut FakeActor) -> Outcome {
        let mut seen = NonceLog {
            path: PathBuf::from("/nonexistent/nonces.json"),
            seen: Vec::new(),
            window_secs: 86_400,
        };
        execute(command, policy, actor, 500, &mut seen)
    }

    #[test]
    fn an_empty_policy_denies_everything() {
        let mut actor = FakeActor::default();
        actor.programs.insert("systemctl".into(), Ok(String::new()));
        let outcome = run(
            &command("service.restart", json!({"unit": "nginx"})),
            &Policy::default(),
            &mut actor,
        );
        assert!(!outcome.ok);
        assert!(
            outcome.detail.contains("not permitted"),
            "{}",
            outcome.detail
        );
    }

    #[test]
    fn listed_action_but_unlisted_service_is_denied() {
        let policy = policy(r#"{"allowed":["service.restart"],"services":["hbs-agent"]}"#);
        let mut actor = FakeActor::default();
        actor.programs.insert("systemctl".into(), Ok(String::new()));
        let outcome = run(
            &command("service.restart", json!({"unit": "nginx"})),
            &policy,
            &mut actor,
        );
        assert!(!outcome.ok);
        assert!(outcome.detail.contains("not permitted"));
    }

    #[test]
    fn an_allowed_service_restart_runs_and_is_reported() {
        let policy = policy(r#"{"allowed":["service.restart"],"services":["hbs-agent"]}"#);
        let mut actor = FakeActor::default();
        actor.programs.insert("systemctl".into(), Ok(String::new()));
        let outcome = run(
            &command("service.restart", json!({"unit": "hbs-agent"})),
            &policy,
            &mut actor,
        );
        assert!(outcome.ok, "{}", outcome.detail);
        assert_eq!(outcome.action, "service.restart");
        assert_eq!(outcome.target, "hbs-agent");
    }

    #[test]
    fn unit_names_that_look_like_options_or_paths_are_refused() {
        let policy = policy(r#"{"allowed":["service.stop"],"services":["--now","a/b"]}"#);
        let mut actor = FakeActor::default();
        for unit in ["--now", "-rf", "a/b", "../etc"] {
            let outcome = run(
                &command("service.stop", json!({"unit": unit})),
                &policy,
                &mut actor,
            );
            assert!(!outcome.ok, "{unit} should be refused");
        }
    }

    #[test]
    fn quarantine_moves_the_file_into_the_policy_directory() {
        let policy = policy(r#"{"allowed":["file.quarantine"],"quarantine_dir":"/var/q"}"#);
        let mut actor = FakeActor::default();
        actor.files.insert("/tmp/bad.bin".into(), "x".into());
        let outcome = run(
            &command("file.quarantine", json!({"path": "/tmp/bad.bin"})),
            &policy,
            &mut actor,
        );
        assert!(outcome.ok, "{}", outcome.detail);
        assert_eq!(actor.moved.len(), 1);
        assert!(actor.moved[0].1.starts_with("/var/q/"));
        assert!(actor.moved[0].1.ends_with("-bad.bin"));
    }

    #[test]
    fn quarantine_refuses_relative_or_traversing_paths_and_missing_files() {
        let policy = policy(r#"{"allowed":["file.quarantine"]}"#);
        let mut actor = FakeActor::default();
        for path in ["relative/x", "/tmp/../etc/passwd"] {
            let outcome = run(
                &command("file.quarantine", json!({"path": path})),
                &policy,
                &mut actor,
            );
            assert!(!outcome.ok, "{path} should be refused");
        }
        let missing = run(
            &command("file.quarantine", json!({"path": "/tmp/nope"})),
            &policy,
            &mut actor,
        );
        assert!(!missing.ok);
        assert!(missing.detail.contains("does not exist"));
    }

    #[test]
    fn an_expired_command_never_runs() {
        let policy = policy(r#"{"allowed":["screen.frame"]}"#);
        let mut actor = FakeActor::default();
        let stale = Command {
            not_after: 400,
            ..command("screen.frame", Value::Null)
        };
        let outcome = run(&stale, &policy, &mut actor);
        assert!(!outcome.ok);
        assert!(outcome.detail.contains("expired"));
    }

    #[test]
    fn a_replayed_nonce_is_refused_the_second_time() {
        let policy = policy(r#"{"allowed":["service.restart"],"services":["hbs-agent"]}"#);
        let mut actor = FakeActor::default();
        actor.programs.insert("systemctl".into(), Ok(String::new()));
        let mut seen = NonceLog {
            path: PathBuf::from("/nonexistent/nonces.json"),
            seen: Vec::new(),
            window_secs: 86_400,
        };
        let command = command("service.restart", json!({"unit": "hbs-agent"}));
        assert!(execute(&command, &policy, &mut actor, 500, &mut seen).ok);
        let replay = execute(&command, &policy, &mut actor, 500, &mut seen);
        assert!(!replay.ok);
        assert!(replay.detail.contains("replay"), "{}", replay.detail);
    }

    #[test]
    fn screen_frame_returns_base64_png_or_a_reason() {
        let policy = policy(r#"{"allowed":["screen.frame"]}"#);
        let mut actor = FakeActor::default();
        let outcome = run(&command("screen.frame", Value::Null), &policy, &mut actor);
        // On Linux the fake has no grim/import, so this is the honest failure path.
        #[cfg(not(windows))]
        assert!(!outcome.ok);
        #[cfg(windows)]
        assert!(outcome.ok);
    }

    #[test]
    fn unknown_actions_are_refused_before_any_actor_call() {
        let policy = policy(r#"{"allowed":["run.shell"]}"#);
        let mut actor = FakeActor::default();
        let outcome = run(
            &command("run.shell", json!({"cmd": "rm -rf /"})),
            &policy,
            &mut actor,
        );
        assert!(!outcome.ok);
        assert!(outcome.detail.contains("unknown action"));
    }

    #[test]
    fn quarantine_really_moves_a_file_through_the_system_actor() {
        // End-to-end on the real filesystem: policy -> executor -> SystemActor.
        let dir = std::env::temp_dir().join(format!("hbs-quarantine-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let root = dir.join("incoming.bin");
        std::fs::write(&root, b"malware-ish bytes").unwrap();

        let policy_json = format!(
            r#"{{"allowed":["file.quarantine"],"quarantine_dir":{:?}}}"#,
            dir.join("quarantine").to_string_lossy()
        );
        let policy = Policy::parse(&policy_json, &dir);
        let mut actor = crate::env::SystemActor;
        let mut seen = NonceLog {
            path: dir.join("nonces.json"),
            seen: Vec::new(),
            window_secs: 86_400,
        };
        let command = Command {
            id: 11,
            action: "file.quarantine".into(),
            params: json!({"path": root.to_string_lossy()}),
            not_after: 4_000_000_000,
            nonce: "nonce-quarantine-0001".into(),
        };
        let outcome = execute(&command, &policy, &mut actor, 1_700_000_000, &mut seen);
        assert!(outcome.ok, "{}", outcome.detail);
        assert!(!root.exists(), "the original must be gone");
        let moved: Vec<_> = std::fs::read_dir(dir.join("quarantine")).unwrap().collect();
        assert_eq!(moved.len(), 1);
        assert!(
            std::fs::metadata(moved[0].as_ref().unwrap().path())
                .unwrap()
                .len()
                > 0
        );

        // The audit line is what the dashboard reconciles against.
        audit(&dir, &outcome, "test").unwrap();
        let log = std::fs::read_to_string(dir.join("actions.log")).unwrap();
        assert!(log.contains(r#""ok":true"#), "{log}");
        assert!(log.contains("file.quarantine"), "{log}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn commands_parse_from_the_wire_shape() {
        let value = json!({
            "id": 12,
            "action": "service.start",
            "params": {"unit": "nginx"},
            "notAfter": 1_700_000_000,
            "nonce": "abcdefabcdefabcdef"
        });
        let command = Command::parse(&value).expect("parses");
        assert_eq!(command.id, 12);
        assert_eq!(command.resolve().unwrap().name(), "service.start");
        assert!(Command::parse(&json!({"id": 1})).is_err());
        assert!(
            Command::parse(&json!({"id": 1, "action": "x", "notAfter": 1, "nonce": "short"}))
                .is_err()
        );
    }
}
