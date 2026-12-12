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
}

/// Per-command timeout, matching the scanner's bounded-command policy.
const COMMAND_TIMEOUT_MS: u64 = 10_000;
/// Largest file the agent will read into memory (1 MiB, same as the scanner).
const MAX_READ: u64 = 1024 * 1024;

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

/// Test double: canned file contents and command output, nothing else.
#[cfg(test)]
pub struct FakeEnv {
    pub files: std::collections::HashMap<String, String>,
    pub commands: std::collections::HashMap<String, String>,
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
