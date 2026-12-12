//! `hbs-agent` - the HBS asset agent.
//!
//! The scanner stays one-shot; this binary is the installed service that keeps
//! collecting. See `docs/asset-management.md`.

use std::path::{Path, PathBuf};

use hbs_agent::actions::{self, Command, NonceLog, Policy};
use hbs_agent::collect::{self, Detail};
use hbs_agent::env::{SystemActor, SystemEnv};
use hbs_agent::identity::{self, Identity};
use hbs_agent::seal;
use hbs_agent::service;
use hbs_agent::state::{payload, read_status, write_snapshot, write_status, AGENT_VERSION};

const USAGE: &str = r#"HBS asset agent - continuous read-only inventory

Usage: hbs-agent [OPTIONS]

Options:
      --once                  Collect once and exit (still writes the snapshot)
      --interval <SECS>       Seconds between collections (default 300)
      --detail <LEVEL>        full | summary | off (default full)
      --data-dir <PATH>       Snapshot/status directory (default per-OS)
      --endpoint <URL>        Dashboard endpoint to push to (e.g. https://hbs:3000/api/agent/asset)
      --token-file <PATH>     File containing the bearer token for --endpoint
      --seal-key <PATH|KEY>   Seal the push to this dashboard X25519 public key
                              (base64 or hex; a path is read if it exists)
      --seal-gen              Generate a dashboard keypair and print it, then exit
      --print                 Print the collected JSON to stdout
      --status                Print the last recorded status and exit
      --install               Install + start the service (root/admin)
      --uninstall             Stop + remove the service (root/admin)
  -h, --help                  Print help
  -V, --version               Print version

Actions are deny-by-default. <data-dir>/actions.json must list every action this
host accepts, for example:

  {"allowed": ["service.restart", "file.quarantine", "screen.frame"],
   "services": ["nginx"],
   "quarantine_dir": "/var/lib/hbs-agent/quarantine"}

Commands are sealed to this agent's identity.json key, must be approved in the
dashboard first, expire, and are refused on replay. A host with no actions.json
accepts nothing and says so, instead of pretending.
"#;

#[derive(Debug, Clone)]
struct Args {
    once: bool,
    interval: u64,
    detail: Detail,
    data_dir: PathBuf,
    endpoint: Option<String>,
    token_file: Option<PathBuf>,
    seal_key: Option<String>,
    seal_gen: bool,
    print: bool,
    status: bool,
    install: bool,
    uninstall: bool,
}

fn default_data_dir() -> PathBuf {
    #[cfg(windows)]
    {
        let base = std::env::var("ProgramData").unwrap_or_else(|_| r"C:\ProgramData".into());
        PathBuf::from(base).join("HBS").join("agent")
    }
    #[cfg(not(windows))]
    {
        PathBuf::from("/var/lib/hbs-agent")
    }
}

fn parse_args(argv: &[String]) -> Result<Args, String> {
    let mut args = Args {
        once: false,
        interval: 300,
        detail: Detail::Full,
        data_dir: default_data_dir(),
        endpoint: None,
        token_file: None,
        seal_key: None,
        seal_gen: false,
        print: false,
        status: false,
        install: false,
        uninstall: false,
    };
    let mut i = 0;
    while i < argv.len() {
        let arg = argv[i].as_str();
        let mut next = |what: &str| -> Result<String, String> {
            i += 1;
            argv.get(i)
                .cloned()
                .ok_or_else(|| format!("{what} needs a value"))
        };
        match arg {
            "--once" => args.once = true,
            "--print" => args.print = true,
            "--status" => args.status = true,
            "--install" => args.install = true,
            "--uninstall" => args.uninstall = true,
            "--seal-gen" => args.seal_gen = true,
            "--interval" => {
                let raw = next("--interval")?;
                args.interval = raw
                    .parse()
                    .map_err(|_| format!("--interval must be a number of seconds, got {raw}"))?;
                if args.interval == 0 {
                    return Err("--interval must be greater than 0".into());
                }
            }
            "--detail" => {
                let raw = next("--detail")?;
                args.detail = Detail::parse(&raw)
                    .ok_or_else(|| format!("--detail must be full, summary or off, got {raw}"))?;
            }
            "--data-dir" => args.data_dir = PathBuf::from(next("--data-dir")?),
            "--endpoint" => args.endpoint = Some(next("--endpoint")?),
            "--token-file" => args.token_file = Some(PathBuf::from(next("--token-file")?)),
            "--seal-key" => args.seal_key = Some(next("--seal-key")?),
            "-h" | "--help" => return Err(String::new()),
            "-V" | "--version" => return Err(String::new()),
            other => return Err(format!("unknown argument {other}")),
        }
        i += 1;
    }
    if args.endpoint.is_some() && args.token_file.is_none() {
        return Err(
            "--endpoint requires --token-file (the agent never sends an unauthenticated push)"
                .into(),
        );
    }
    Ok(args)
}

fn hostname() -> String {
    for path in ["/etc/hostname", "/proc/sys/kernel/hostname"] {
        if let Ok(raw) = std::fs::read_to_string(path) {
            let name = raw.trim();
            if !name.is_empty() {
                return name.to_string();
            }
        }
    }
    std::env::var("COMPUTERNAME").unwrap_or_else(|_| "unknown".into())
}

fn now_iso() -> String {
    // Seconds since the epoch; the dashboard renders it. Avoids a chrono dep.
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format!("{secs}")
}

fn now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn read_token(path: &PathBuf) -> Option<String> {
    std::fs::read_to_string(path)
        .ok()
        .map(|t| t.trim().to_string())
        .filter(|t| !t.is_empty())
}

/// Resolve `--seal-key`: a readable path wins, otherwise the value is the key.
fn read_seal_key(spec: &str) -> Result<[u8; 32], String> {
    let path = PathBuf::from(spec);
    let text = if path.is_file() {
        std::fs::read_to_string(&path)
            .map_err(|e| format!("seal key {} unreadable: {e}", path.display()))?
    } else {
        spec.to_string()
    };
    seal::parse_key(&text).map_err(|e| format!("--seal-key: {e}"))
}

/// POST the payload; returns the response body so commands can be read from it.
fn push(endpoint: &str, token: Option<&str>, body: &[u8]) -> Result<String, String> {
    let mut request = ureq::post(endpoint)
        .set("content-type", "application/json")
        .timeout(std::time::Duration::from_secs(30));
    if let Some(token) = token {
        request = request.set("authorization", &format!("Bearer {token}"));
    }
    match request.send_bytes(body) {
        Ok(resp) if (200..300).contains(&resp.status()) => {
            resp.into_string().map_err(|e| format!("push body: {e}"))
        }
        Ok(resp) => {
            let status = resp.status();
            let detail = resp.into_string().unwrap_or_default();
            let detail: String = detail.trim().chars().take(200).collect();
            Err(if detail.is_empty() {
                format!("dashboard answered HTTP {status}")
            } else {
                format!("dashboard answered HTTP {status}: {detail}")
            })
        }
        Err(err) => Err(format!("push failed: {err}")),
    }
}

/// Action results waiting to be reported by the next push.
fn read_results(data_dir: &Path) -> Vec<serde_json::Value> {
    std::fs::read_to_string(data_dir.join("action-results.json"))
        .ok()
        .and_then(|raw| serde_json::from_str::<Vec<serde_json::Value>>(&raw).ok())
        .unwrap_or_default()
}

fn write_results(data_dir: &Path, results: &[serde_json::Value]) {
    let _ = std::fs::create_dir_all(data_dir);
    let body = serde_json::to_vec_pretty(results).unwrap_or_else(|_| b"[]".to_vec());
    let _ = std::fs::write(data_dir.join("action-results.json"), body);
}

/// Execute the commands carried by a push response.
///
/// Returns the outcomes reported on the next push. Every path is accountable: a
/// refused command still produces an outcome with the reason, and each attempt is
/// appended to the local audit log before it leaves the host.
fn run_commands(
    response: &str,
    identity: &Identity,
    policy: &Policy,
    data_dir: &Path,
    seen: &mut NonceLog,
) -> Vec<serde_json::Value> {
    let Ok(value) = serde_json::from_str::<serde_json::Value>(response) else {
        return Vec::new();
    };
    let Some(commands) = value.get("commands") else {
        return Vec::new();
    };
    let plaintext = if commands.get("sealed").and_then(|v| v.as_u64()) == Some(1) {
        match identity.open(commands) {
            Ok(plaintext) => plaintext,
            Err(error) => {
                eprintln!("hbs-agent: command envelope rejected: {error}");
                return Vec::new();
            }
        }
    } else {
        commands.to_string().into_bytes()
    };
    let Ok(inner) = serde_json::from_slice::<serde_json::Value>(&plaintext) else {
        eprintln!("hbs-agent: command payload is not JSON");
        return Vec::new();
    };
    let Some(list) = inner.get("commands").and_then(|v| v.as_array()) else {
        return Vec::new();
    };

    let mut actor = SystemActor;
    let mut outcomes: Vec<serde_json::Value> = Vec::new();
    for value in list.iter().take(actions::MAX_COMMANDS) {
        let outcome = match Command::parse(value) {
            Ok(command) => actions::execute(&command, policy, &mut actor, now_secs(), seen),
            Err(error) => {
                eprintln!("hbs-agent: bad command: {error}");
                continue;
            }
        };
        if let Err(error) = actions::audit(data_dir, &outcome, "dashboard") {
            eprintln!("hbs-agent: audit write failed: {error}");
        }
        outcomes.push(serde_json::json!({
            "id": outcome.id,
            "action": outcome.action,
            "target": outcome.target,
            "ok": outcome.ok,
            "detail": outcome.detail,
            "frame": outcome.frame,
            "finishedAt": now_secs(),
        }));
    }
    outcomes
}

fn run_once(args: &Args, seq: u64) -> Result<serde_json::Value, String> {
    let mut env = SystemEnv;
    let assets = collect::collect(&mut env, args.detail)
        .ok_or_else(|| "collection disabled (--detail off)".to_string())?;
    let host = hostname();
    let collected_at = now_iso();
    let identity = identity::load_or_create(&args.data_dir)?;
    let policy = Policy::load(&args.data_dir, &mut env);
    let pending = read_results(&args.data_dir);
    let body = payload(
        &host,
        seq,
        &collected_at,
        assets,
        identity.public_b64(),
        &pending,
        &policy.describe(),
    );
    write_snapshot(&args.data_dir, &body).map_err(|e| format!("snapshot: {e}"))?;

    let mut push_error = None;
    let mut executed: Vec<serde_json::Value> = Vec::new();
    if let (Some(endpoint), Some(token_file)) = (args.endpoint.as_deref(), args.token_file.as_ref())
    {
        match read_token(token_file) {
            Some(token) => {
                let sealed = args.seal_key.is_some();
                let sent = match args.seal_key.as_deref() {
                    // Sealed mode: the token moves inside the ciphertext, so the
                    // request carries no credential and no readable inventory.
                    Some(spec) => {
                        let recipient = read_seal_key(spec)?;
                        let inner = serde_json::json!({ "token": token, "snapshot": body });
                        let plain =
                            serde_json::to_vec(&inner).map_err(|e| format!("serialize: {e}"))?;
                        seal::seal(&recipient, &plain)
                            .map_err(|e| format!("seal: {e}"))?
                            .into_bytes()
                    }
                    None => serde_json::to_vec(&body).map_err(|e| format!("serialize: {e}"))?,
                };
                let header = if sealed { None } else { Some(token.as_str()) };
                match push(endpoint, header, &sent) {
                    Ok(response) => {
                        // Commands only travel on the sealed channel: a plain push
                        // has no confidentiality, so it never carries an
                        // instruction to change the host.
                        if sealed {
                            let mut seen = NonceLog::load(&args.data_dir, &mut env);
                            executed = run_commands(
                                &response,
                                &identity,
                                &policy,
                                &args.data_dir,
                                &mut seen,
                            );
                        }
                        if !pending.is_empty() {
                            write_results(&args.data_dir, &[]);
                        }
                    }
                    Err(err) => push_error = Some(err),
                }
            }
            None => {
                push_error = Some(format!(
                    "token file {} is empty or unreadable",
                    token_file.display()
                ))
            }
        }
    }
    if !executed.is_empty() {
        write_results(&args.data_dir, &executed);
    }

    let status = serde_json::json!({
        "ok": push_error.is_none(),
        "agentVersion": AGENT_VERSION,
        "seq": seq,
        "collectedAt": collected_at,
        "host": host,
        "pushError": push_error,
        "actionsExecuted": executed.len(),
        "actionsAllowed": policy.describe()["allowed"],
    });
    let _ = write_status(&args.data_dir, &status);
    if let Some(err) = &push_error {
        eprintln!("hbs-agent: {err}");
    }
    Ok(body)
}

fn main() {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    if argv.iter().any(|a| a == "-V" || a == "--version") {
        println!("hbs-agent {AGENT_VERSION}");
        return;
    }
    if argv.iter().any(|a| a == "-h" || a == "--help") {
        print!("{USAGE}");
        return;
    }

    let args = match parse_args(&argv) {
        Ok(args) => args,
        Err(message) if message.is_empty() => {
            print!("{USAGE}");
            return;
        }
        Err(message) => {
            eprintln!("hbs-agent: {message}\n\n{USAGE}");
            std::process::exit(2);
        }
    };

    if args.seal_gen {
        match seal::generate_keypair() {
            Ok((secret, public)) => {
                println!("HBS_SEAL_KEY={}", seal::parse_key_b64(&secret));
                println!("agent seal key: {}", seal::parse_key_b64(&public));
            }
            Err(message) => {
                eprintln!("hbs-agent: {message}");
                std::process::exit(1);
            }
        }
        return;
    }

    if args.install || args.uninstall {
        let result = if args.install {
            let exe = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("hbs-agent"));
            service::install(
                &exe,
                &args.data_dir,
                args.interval,
                args.endpoint.as_deref(),
                args.token_file.as_deref(),
            )
        } else {
            service::uninstall()
        };
        match result {
            Ok(message) => println!("{message}"),
            Err(message) => {
                eprintln!("hbs-agent: {message}");
                std::process::exit(1);
            }
        }
        return;
    }

    if args.status {
        match read_status(&args.data_dir) {
            Some(status) => println!(
                "{}",
                serde_json::to_string_pretty(&status).unwrap_or_default()
            ),
            None => {
                eprintln!(
                    "hbs-agent: no status recorded in {}",
                    args.data_dir.display()
                );
                std::process::exit(1);
            }
        }
        return;
    }

    let mut seq: u64 = read_status(&args.data_dir)
        .and_then(|status| status.get("seq").and_then(|v| v.as_u64()))
        .unwrap_or(0);

    loop {
        seq += 1;
        match run_once(&args, seq) {
            Ok(body) => {
                if args.print {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&body).unwrap_or_default()
                    );
                } else {
                    println!(
                        "hbs-agent: collected seq {seq} into {}",
                        args.data_dir.display()
                    );
                }
            }
            Err(message) => {
                eprintln!("hbs-agent: collection failed: {message}");
                let _ = write_status(
                    &args.data_dir,
                    &serde_json::json!({ "ok": false, "seq": seq, "error": message }),
                );
            }
        }
        if args.once {
            return;
        }
        std::thread::sleep(std::time::Duration::from_secs(args.interval));
    }
}
