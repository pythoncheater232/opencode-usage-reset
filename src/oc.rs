//! opencode integration: proxy env injection, free-model probe (port of ky()),
//! and `run` with auto-rotation on limit errors.

use std::io::{BufRead, Write};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use crate::config::{self, Config};
use crate::shell::{run, run_with, sleep_ms};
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

// --- session cloning --------------------------------------------------------

/// Uniform base62 source from /dev/urandom. Bytes >= 248 are rejected (248 =
/// 4*62) so `b % 62` stays unbiased; the rejected byte is consumed, never
/// re-read.
struct IdRng {
    buf: [u8; 4096],
    pos: usize,
}

impl IdRng {
    fn new() -> Self {
        let mut r = IdRng {
            buf: [0u8; 4096],
            pos: 4096,
        };
        r.refill();
        r
    }
    fn refill(&mut self) {
        use std::io::Read;
        if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
            let _ = f.read_exact(&mut self.buf);
        }
        self.pos = 0;
    }
    fn byte(&mut self) -> u8 {
        if self.pos >= self.buf.len() {
            self.refill();
        }
        let b = self.buf[self.pos];
        self.pos += 1;
        b
    }
    /// `prefix` + 26 base62 chars, same shape as opencode ids.
    fn token(&mut self, prefix: &str) -> String {
        const ALPHA: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
        let mut s = String::with_capacity(prefix.len() + 26);
        s.push_str(prefix);
        let want = prefix.len() + 26;
        while s.len() < want {
            let b = self.byte();
            if b >= 248 {
                continue;
            }
            s.push(ALPHA[(b % 62) as usize] as char);
        }
        s
    }
}

/// Collect unique quoted id tokens (`"prefix_suffix"`, lowercase prefix 2..=8,
/// suffix 16..=40 alnum) from a session export. These are the ses_/msg_/call_
/// ids that must change so the import does not collide with the original.
fn id_tokens(s: &str) -> Vec<String> {
    use std::collections::HashSet;
    let b = s.as_bytes();
    let mut out: Vec<String> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'"' {
            let start = i + 1;
            let mut j = start;
            while j < b.len() && b[j].is_ascii_lowercase() {
                j += 1;
            }
            let plen = j - start;
            if (2..=8).contains(&plen) && j < b.len() && b[j] == b'_' {
                let k0 = j + 1;
                let mut k = k0;
                while k < b.len() && b[k].is_ascii_alphanumeric() {
                    k += 1;
                }
                let alen = k - k0;
                if (16..=40).contains(&alen) && k < b.len() && b[k] == b'"' {
                    let tok = &s[start..k];
                    if seen.insert(tok.to_string()) {
                        out.push(tok.to_string());
                    }
                    i = k + 1;
                    continue;
                }
            }
        }
        i += 1;
    }
    out
}

/// Replace every id token in an export with a fresh random id of the same
/// prefix. Returns (rewritten JSON, new session id).
fn rewrite_ids(json: &str) -> Result<(String, String), String> {
    let toks = id_tokens(json);
    if toks.is_empty() {
        return Err("export contains no id tokens".into());
    }
    let mut rng = IdRng::new();
    let mut map: Vec<(String, String)> = Vec::with_capacity(toks.len());
    let mut new_ses = String::new();
    for t in &toks {
        let cut = t.find('_').map(|i| i + 1).unwrap_or(0);
        let prefix = &t[..cut];
        let fresh = rng.token(prefix);
        if prefix == "ses_" && new_ses.is_empty() {
            new_ses = fresh.clone();
        }
        map.push((t.clone(), fresh));
    }
    if new_ses.is_empty() {
        return Err("export has no ses_ id".into());
    }
    // longest first so a short token can never clip a longer one
    map.sort_by(|a, b| b.0.len().cmp(&a.0.len()));
    let mut out = json.to_string();
    for (old, new) in &map {
        out = out.replace(old.as_str(), new.as_str());
    }
    Ok((out, new_ses))
}

/// Copy a session's full context 1:1 into a brand-new session: export it,
/// mint fresh ids for every ses_/msg_/call_ token, import the copy. The source
/// session is never modified or sent to a model. Returns the new session id.
pub fn clone_session(src: &str) -> Result<String, String> {
    let home = config::home();
    let out = run_with(
        "opencode",
        &["session", "export", src],
        Duration::from_secs(90),
        &[],
        Some(&home),
    );
    if !out.ok || out.stdout.trim().is_empty() {
        return Err(format!(
            "export failed: {}",
            out.tail(2).replace('\n', " | ")
        ));
    }
    for _attempt in 1..=3 {
        let (rewritten, new_id) = rewrite_ids(&out.stdout)?;
        let tmp = std::env::temp_dir().join(format!("ocinf-clone-{new_id}.json"));
        if let Err(e) = std::fs::write(&tmp, &rewritten) {
            return Err(format!("write temp failed: {e}"));
        }
        let path = tmp.to_string_lossy().to_string();
        let imp = run_with(
            "opencode",
            &["session", "import", &path],
            Duration::from_secs(90),
            &[],
            Some(&home),
        );
        let _ = std::fs::remove_file(&tmp);
        let text = imp.text();
        if imp.ok && text.contains("Imported session") {
            return Ok(new_id);
        }
        if text.to_lowercase().contains("already exists") {
            continue; // id collision: regenerate and retry
        }
        return Err(format!(
            "import failed: {}",
            out_tail(&text).replace('\n', " | ")
        ));
    }
    Err("import collided three times".into())
}

fn out_tail(t: &str) -> String {
    let lines: Vec<&str> = t.lines().filter(|l| !l.trim().is_empty()).collect();
    let n = lines.len();
    lines[n.saturating_sub(2)..].join(" ")
}

/// Best-effort `opencode session delete <id>`: cleans up a clone rejected by
/// the free-limit gate (it holds no work, only the failed prompt).
pub fn delete_session(id: &str) -> Result<(), String> {
    let out = run_with(
        "opencode",
        &["session", "delete", id],
        Duration::from_secs(30),
        &[],
        Some(&config::home()),
    );
    if out.ok {
        Ok(())
    } else {
        Err(out_tail(&out.text()))
    }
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