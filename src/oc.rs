//! opencode integration: proxy env injection, free-model probe (port of ky()),
//! and `run` with auto-rotation on limit errors.

use std::io::{BufRead, Write};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use crate::config::{self, Config};
use crate::shell::{run, sleep_ms};
use crate::{proxy, tor, warp};

/// Proxy URL opencode should use, per mode (port of zv()).
pub fn proxy_url(cfg: &Config) -> Option<String> {
    match cfg.mode.as_str() {
        "WARP" => Some(warp::WARP_PROXY.to_string()),
        "TOR" => Some(format!("http://127.0.0.1:{}", tor::BRIDGE_PORT)),
        "PROXY" => {
            let p = cfg.proxy.trim();
            if p.is_empty() {
                None
            } else {
                Some(p.to_string())
            }
        }
        _ => None,
    }
}

/// Env vars injected into the opencode spawn (port of Bv()).
pub fn env_for(cfg: &Config) -> Vec<(String, String)> {
    let mut v = Vec::new();
    if let Some(p) = proxy_url(cfg) {
        for k in ["HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"] {
            v.push((k.to_string(), p.clone()));
        }
        let no_proxy = "127.0.0.1,localhost,::1";
        v.push(("NO_PROXY".into(), no_proxy.into()));
        v.push(("no_proxy".into(), no_proxy.into()));
    }
    v
}

/// Limit detection (port of Dy() regex, extended with v2 error strings seen in
/// opencode logs: provider.free-limit / QuotaExceeded).
pub fn is_limit(text: &str) -> bool {
    let t = text.to_lowercase();
    [
        "free usage limit",
        "usage limit reached",
        "rate limit",
        "too many requests",
        "provider.free-limit",
        "quotaexceeded",
        "free-limit",
    ]
    .iter()
    .any(|p| t.contains(p))
}

#[derive(Debug, PartialEq)]
pub enum Probe {
    Ok,
    Limit,
    Failed(String),
}

/// Port of ky(): ask the free model to say "pong" through the current proxy.
pub fn probe(cfg: &Config, model: &str) -> Probe {
    let env = env_for(cfg);
    let out = run(
        "opencode",
        &[
            "run",
            "--standalone",
            "--archived",
            "-m",
            model,
            "Reply with exactly the word: pong",
        ],
        Duration::from_secs(150),
        &env,
    );
    let text = out.text();
    if out.ok && text.to_lowercase().contains("pong") {
        Probe::Ok
    } else if is_limit(&text) {
        Probe::Limit
    } else {
        Probe::Failed(out.tail(4))
    }
}

/// Rotate the IP for the current mode; persists a new PROXY-mode choice.
pub fn rotate_ip(cfg: &Config) -> Result<String, String> {
    match cfg.mode.as_str() {
        "TOR" => tor::rotate(&cfg.country).map(|ip| format!("new tor exit IP: {ip}")),
        "WARP" => warp::rotate(&cfg.country)
            .map(|(ip, loc, n)| format!("new WARP identity #{n}: IP {ip} ({loc})")),
        "PROXY" => {
            let mut custom = cfg.custom.clone();
            if let Some(v) = proxy::validate(&cfg.proxy) {
                custom.retain(|c| c != &v);
            }
            match proxy::pick_auto(&custom) {
                Some((url, msg)) => {
                    let mut nc = cfg.clone();
                    nc.proxy = url.clone();
                    let _ = config::save(&nc);
                    Ok(format!("switched proxy -> {url} ({msg})"))
                }
                None => Err("no working free proxy found; try again".into()),
            }
        }
        _ => Err("NONE mode: nothing to rotate".into()),
    }
}

/// Current public IP as seen through the active path (port of xy()).
pub fn current_ip(cfg: &Config) -> Option<(String, String)> {
    match cfg.mode.as_str() {
        "TOR" => tor::trace_socks().map(|(ip, loc, _)| (ip, loc)),
        "WARP" => warp::trace_via_proxy().map(|(ip, loc, _)| (ip, loc)),
        "PROXY" => {
            let p = cfg.proxy.trim();
            if p.is_empty() {
                return None;
            }
            let o = crate::shell::curl(
                &["-s", "-m", "8", "-x", p, tor::TRACE_URL],
                Duration::from_secs(10),
            );
            tor::parse_trace(&o).map(|(ip, loc, _)| (ip, loc))
        }
        _ => {
            let o = crate::shell::curl(&["-s", "-m", "8", tor::TRACE_URL], Duration::from_secs(10));
            tor::parse_trace(&o).map(|(ip, loc, _)| (ip, loc))
        }
    }
}

/// Make sure the TOR bridge is up (bind check + spawn if needed). Call before
/// any opencode spawn in TOR mode.
pub fn ensure_bridge() {
    if std::net::TcpStream::connect(("127.0.0.1", tor::BRIDGE_PORT)).is_ok() {
        return; // something already serves the bridge
    }
    crate::bridge::spawn_bridge();
    for _ in 0..20 {
        if std::net::TcpStream::connect(("127.0.0.1", tor::BRIDGE_PORT)).is_ok() {
            return;
        }
        sleep_ms(100);
    }
    eprintln!("[ocinf] warning: bridge on port {} did not come up", tor::BRIDGE_PORT);
}

/// `ocinf run`: opencode through the proxy, optional auto-rotate+retry on limits.
pub fn run_cmd(cfg: &mut Config, args: &[String], auto: bool) -> i32 {
    if cfg.mode == "TOR" {
        ensure_bridge();
    }
    let env = env_for(cfg);
    let mut args = args.to_vec();
    // normalize: ensure a `run` subcommand, --standalone (so provider calls
    // happen in-process and inherit our proxy env), and --archived (keep the
    // probe session out of the user's session list, like the original).
    if args.first().map(|a| a.as_str()) != Some("run") {
        args.insert(0, "run".to_string());
    }
    if !args.iter().any(|a| a == "--standalone") {
        args.insert(1, "--standalone".to_string());
    }
    if !args.iter().any(|a| a == "--archived") {
        args.insert(2, "--archived".to_string());
    }

    let mut attempt = 0u32;
    loop {
        attempt += 1;
        let mut cmd = Command::new("opencode");
        cmd.args(&args)
            .envs(crate::shell::env_pairs(&env))
            .stdin(Stdio::inherit());
        let child = match cmd.stdout(Stdio::piped()).stderr(Stdio::piped()).spawn() {
            Ok(c) => c,
            Err(e) => {
                eprintln!("[ocinf] failed to spawn opencode: {e}");
                return 127;
            }
        };
        let limit = Arc::new(AtomicBool::new(false));
        let (code, hit) = forward(child, &limit);
        if !auto || !hit {
            return code;
        }
        if attempt >= 8 {
            eprintln!("[ocinf] auto-rotate gave up after {attempt} attempts");
            return code;
        }
        eprintln!("[ocinf] free-limit hit - rotating IP (attempt {attempt}/8)...");
        match rotate_ip(cfg) {
            Ok(msg) => eprintln!("[ocinf] {msg}"),
            Err(e) => {
                eprintln!("[ocinf] rotation failed: {e}");
                return code;
            }
        }
        // carry the conversation: continue the same session on the new exit
        if !args.iter().any(|a| a == "--continue" || a == "-c") {
            args.push("--continue".to_string());
            eprintln!("[ocinf] continuing session context on the new exit");
        }
        sleep_ms(3000);
    }
}

/// Stream child output to us, scanning for limit patterns. Returns (exit code,
/// limit seen).
fn spawn_reader<R: std::io::Read + Send + 'static>(
    r: R,
    limit: &Arc<AtomicBool>,
) -> std::thread::JoinHandle<()> {
    let l = limit.clone();
    std::thread::spawn(move || {
        let mut reader = std::io::BufReader::new(r);
        let mut line = String::new();
        loop {
            line.clear();
            match reader.read_line(&mut line) {
                Ok(0) => break,
                Ok(_) => {
                    let mut out = std::io::stdout();
                    let _ = out.write_all(line.as_bytes());
                    let _ = out.flush();
                    if is_limit(&line) {
                        l.store(true, Ordering::Relaxed);
                    }
                }
                Err(_) => break,
            }
        }
    })
}

fn forward(mut child: std::process::Child, limit: &Arc<AtomicBool>) -> (i32, bool) {
    let mut joins = Vec::new();
    if let Some(r) = child.stdout.take() {
        joins.push(spawn_reader(r, limit));
    }
    if let Some(r) = child.stderr.take() {
        joins.push(spawn_reader(r, limit));
    }
    let code = match child.wait() {
        Ok(s) => s.code().unwrap_or(1),
        Err(_) => 1,
    };
    for j in joins {
        let _ = j.join();
    }
    (code, limit.load(Ordering::Relaxed))
}