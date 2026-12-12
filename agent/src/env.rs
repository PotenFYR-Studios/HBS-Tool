//! The agent's only way to touch the host: named reads and a fixed command set.
//!
//! There is deliberately no directory walk and no shell: a collector can read a
//! path it names and run one of the queries below. That keeps the agent's
//! read-only promise enforceable by review instead of by discipline.

use std::path::Path;
use std::process::{Command, Stdio};

/// Read-only host access used by the collectors (and faked by tests).
pub trait Env {
    fn read(&mut self, path: &str) -> Option<String>;
    fn exists(&mut self, path: &str) -> bool;
    fn cmd(&mut self, program: &str, args: &[&str]) -> Option<String>;
    /// Names in one directory, sorted and bounded. Deliberately not a walk: a
    /// collector must name the directory it reads (`/etc/cron.d`, a spool dir),
    /// so there is still no way to enumerate the filesystem.
    fn list(&mut self, dir: &str) -> Vec<String>;
}

/// Per-command timeout, matching the scanner's bounded-command policy.
const COMMAND_TIMEOUT_MS: u64 = 10_000;
/// Largest file the agent will read into memory (1 MiB, same as the scanner).
const MAX_READ: u64 = 1024 * 1024;
/// Largest directory listing kept (cron spools, sudoers.d).
const MAX_LIST: usize = 512;

/// Programs the collectors may invoke. Everything here is a query; nothing can
/// change state, and the argument shapes are fixed at the call site.
const ALLOWED_PROGRAMS: &[&str] = &[
    "systemctl",
    "ss",
    "dpkg-query",
    "rpm",
    "apk",
    "pacman",
    "zypper",
    "powershell",
    // Post-P0 asset domains. All three are queries with fixed arguments:
    // `netstat -ano` (listeners/connections), `driverquery /v /fo csv`
    // (installed drivers), `gpresult /r /scope computer` (applied policy).
    "netstat",
    "driverquery",
    "gpresult",
];

pub struct SystemEnv;

impl Env for SystemEnv {
    fn read(&mut self, path: &str) -> Option<String> {
        // Bounded read: refuse anything that is not a small regular file.
        let meta = std::fs::metadata(path).ok()?;
        if !meta.is_file() || meta.len() > MAX_READ {
            return None;
        }
        std::fs::read_to_string(path).ok()
    }

    fn exists(&mut self, path: &str) -> bool {
        Path::new(path).exists()
    }

    fn list(&mut self, dir: &str) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(dir)
            .into_iter()
            .flatten()
            .filter_map(|entry| entry.ok())
            .map(|entry| entry.file_name().to_string_lossy().to_string())
            .filter(|name| !name.is_empty() && !name.starts_with('.'))
            .take(MAX_LIST)
            .collect();
        names.sort();
        names
    }

    fn cmd(&mut self, program: &str, args: &[&str]) -> Option<String> {
        if !ALLOWED_PROGRAMS.contains(&program) {
            return None;
        }
        let mut child = Command::new(program)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .ok()?;

        // Drain stdout on its own thread: a large `pacman -Q` / `systemctl`
        // listing fills the pipe buffer and would otherwise deadlock against a
        // parent that waits before reading. The thread also means the exit
        // status can be polled without reaping the child behind the reader.
        let mut stdout = child.stdout.take()?;
        let reader = std::thread::spawn(move || {
            use std::io::Read;
            let mut buf = Vec::new();
            let _ = stdout.read_to_end(&mut buf);
            String::from_utf8_lossy(&buf).to_string()
        });
        let started = std::time::Instant::now();
        loop {
            match child.try_wait() {
                Ok(Some(status)) => {
                    let text = reader.join().unwrap_or_default();
                    return if status.success() { Some(text) } else { None };
                }
                Ok(None) => {
                    if started.elapsed().as_millis() as u64 > COMMAND_TIMEOUT_MS {
                        let _ = child.kill();
                        let _ = child.wait();
                        return None;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                Err(_) => return None,
            }
        }
    }
}

/// Programs the *action* executor may run. Deliberately separate from
/// `ALLOWED_PROGRAMS`: everything here changes host state, and every call site is
/// a fixed verb in `actions.rs` (`systemctl <start|stop|restart>`, `net start`,
/// one compiled-in PowerShell capture script, two screen grabbers).
const ACTION_PROGRAMS: &[&str] = &["systemctl", "net", "powershell", "grim", "import"];

/// `Actor` implementation used by the installed service.
pub struct SystemActor;

impl crate::actions::Actor for SystemActor {
    fn run(&mut self, program: &str, args: &[&str]) -> Result<String, String> {
        if !ACTION_PROGRAMS.contains(&program) {
            return Err(format!("{program} is not an action program"));
        }
        let mut child = Command::new(program)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|error| format!("{program}: {error}"))?;
        let mut stdout = child.stdout.take().ok_or("no stdout")?;
        let mut stderr = child.stderr.take().ok_or("no stderr")?;
        let out = std::thread::spawn(move || {
            use std::io::Read;
            let mut buf = Vec::new();
            let _ = stdout.read_to_end(&mut buf);
            buf
        });
        let err = std::thread::spawn(move || {
            use std::io::Read;
            let mut buf = Vec::new();
            let _ = stderr.read_to_end(&mut buf);
            buf
        });
        let started = std::time::Instant::now();
        loop {
            match child.try_wait() {
                Ok(Some(status)) => {
                    let out = out.join().unwrap_or_default();
                    let err = err.join().unwrap_or_default();
                    if status.success() {
                        return Ok(String::from_utf8_lossy(&out).to_string());
                    }
                    let reason = String::from_utf8_lossy(&err);
                    let reason = reason.trim();
                    return Err(if reason.is_empty() {
                        format!("{program} exited with {status}")
                    } else {
                        reason.chars().take(240).collect::<String>()
                    });
                }
                Ok(None) => {
                    if started.elapsed().as_millis() as u64 > COMMAND_TIMEOUT_MS {
                        let _ = child.kill();
                        let _ = child.wait();
                        return Err(format!("{program} timed out"));
                    }
                    std::thread::sleep(std::time::Duration::from_millis(20));
                }
                Err(error) => return Err(format!("{program}: {error}")),
            }
        }
    }

    fn run_bytes(&mut self, program: &str, args: &[&str]) -> Result<Vec<u8>, String> {
        if !ACTION_PROGRAMS.contains(&program) {
            return Err(format!("{program} is not an action program"));
        }
        let output = Command::new(program)
            .args(args)
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output()
            .map_err(|error| format!("{program}: {error}"))?;
        if output.status.success() {
            Ok(output.stdout)
        } else {
            Err(format!("{program} exited with {}", output.status))
        }
    }

    fn prepare_dir(&mut self, dir: &Path) -> Result<(), String> {
        std::fs::create_dir_all(dir).map_err(|error| error.to_string())
    }

    fn move_path(&mut self, from: &Path, to: &Path) -> Result<(), String> {
        if std::fs::rename(from, to).is_ok() {
            return Ok(());
        }
        // Across filesystems: copy, then unlink only after the copy succeeded.
        std::fs::copy(from, to).map_err(|error| format!("copy failed: {error}"))?;
        std::fs::remove_file(from)
            .map_err(|error| format!("copied but could not remove the original: {error}"))
    }

    fn exists(&mut self, path: &str) -> bool {
        Path::new(path).exists()
    }

    fn read(&mut self, path: &str) -> Option<String> {
        let meta = std::fs::metadata(path).ok()?;
        if !meta.is_file() || meta.len() > MAX_READ {
            return None;
        }
        std::fs::read_to_string(path).ok()
    }
}

/// Test double: canned file contents and command output, nothing else.
#[cfg(test)]
pub struct FakeEnv {
    pub files: std::collections::HashMap<String, String>,
    pub commands: std::collections::HashMap<String, String>,
    pub dirs: std::collections::HashMap<String, Vec<String>>,
}

#[cfg(test)]
impl Default for FakeEnv {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
impl FakeEnv {
    pub fn new() -> Self {
        FakeEnv {
            files: Default::default(),
            commands: Default::default(),
            dirs: Default::default(),
        }
    }

    pub fn with_file(mut self, path: &str, body: &str) -> Self {
        self.files.insert(path.to_string(), body.to_string());
        self
    }

    pub fn with_cmd(mut self, program: &str, body: &str) -> Self {
        self.commands.insert(program.to_string(), body.to_string());
        self
    }

    pub fn with_dir(mut self, dir: &str, names: &[&str]) -> Self {
        self.dirs.insert(
            dir.to_string(),
            names.iter().map(|n| n.to_string()).collect(),
        );
        self
    }
}

#[cfg(test)]
impl Env for FakeEnv {
    fn read(&mut self, path: &str) -> Option<String> {
        self.files.get(path).cloned()
    }

    fn exists(&mut self, path: &str) -> bool {
        self.files.contains_key(path)
    }

    fn cmd(&mut self, program: &str, _args: &[&str]) -> Option<String> {
        self.commands.get(program).cloned()
    }

    fn list(&mut self, dir: &str) -> Vec<String> {
        let mut names = self.dirs.get(dir).cloned().unwrap_or_default();
        names.sort();
        names
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn system_env_refuses_programs_outside_the_list() {
        let mut env = SystemEnv;
        assert!(env.cmd("rm", &["-rf", "/"]).is_none());
        assert!(env.cmd("sh", &["-c", "id"]).is_none());
    }

    #[test]
    fn system_env_reads_real_files_and_caps_them() {
        let mut env = SystemEnv;
        let probe = std::env::temp_dir().join("hbs-agent-env-probe");
        std::fs::write(&probe, "hello").unwrap();
        assert_eq!(env.read(probe.to_str().unwrap()).as_deref(), Some("hello"));
        assert!(env.exists(probe.to_str().unwrap()));
        assert!(env.read("/no/such/path/hbs").is_none());
        std::fs::remove_file(&probe).ok();
    }
}
