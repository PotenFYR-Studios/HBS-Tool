//! `hbs-agent` - the HBS asset agent.
//!
//! The scanner stays one-shot; this binary is the installed service that keeps
//! collecting. See `docs/asset-management.md`.

use std::path::PathBuf;

use hbs_agent::collect::{self, Detail};
use hbs_agent::env::SystemEnv;
use hbs_agent::seal;
use hbs_agent::service;
use hbs_agent::state::{payload, read_status, write_snapshot, write_status, AGENT_VERSION};

const USAGE: &str = "\
HBS asset agent - read-only, continuous host inventory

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
";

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
            "--seal-gen" => args.seal_gen = true,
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

fn read_token(path: &PathBuf) -> Option<String> {
    std::fs::read_to_string(path)
        .ok()
        .map(|t| t.trim().to_string())
        .filter(|t| !t.is_empty())
}

fn push(endpoint: &str, token: Option<&str>, body: &[u8]) -> Result<(), String> {
    let mut request = ureq::post(endpoint)
        .set("content-type", "application/json")
        .timeout(std::time::Duration::from_secs(20));
    if let Some(token) = token {
        request = request.set("authorization", &format!("Bearer {token}"));
    }
    let response = request.send_bytes(body);
    match response {
        Ok(resp) if (200..300).contains(&resp.status()) => Ok(()),
        Ok(resp) => Err(format!("dashboard answered HTTP {}", resp.status())),
        Err(err) => Err(format!("push failed: {err}")),
    }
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

fn run_once(args: &Args, seq: u64) -> Result<serde_json::Value, String> {
    let mut env = SystemEnv;
    let assets = collect::collect(&mut env, args.detail)
        .ok_or_else(|| "collection disabled (--detail off)".to_string())?;
    let host = hostname();
    let collected_at = now_iso();
    let body = payload(&host, seq, &collected_at, assets);
    write_snapshot(&args.data_dir, &body).map_err(|e| format!("snapshot: {e}"))?;

    let mut push_error = None;
    if let (Some(endpoint), Some(token_file)) = (args.endpoint.as_deref(), args.token_file.as_ref())
    {
        match read_token(token_file) {
            Some(token) => {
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
                let header = if args.seal_key.is_some() {
                    None
                } else {
                    Some(token.as_str())
                };
                if let Err(err) = push(endpoint, header, &sent) {
                    push_error = Some(err);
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

    let status = serde_json::json!({
        "ok": push_error.is_none(),
        "agentVersion": AGENT_VERSION,
        "seq": seq,
        "collectedAt": collected_at,
        "host": host,
        "pushError": push_error,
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
