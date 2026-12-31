//! `ocinf gui`: local web dashboard (single embedded HTML page) served on
//! 127.0.0.1 and opened as a chromeless Chromium app window. Every action goes
//! through the same modules the CLI uses (tor, warp, proxy, oc, authswap).

use std::collections::VecDeque;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use crate::config::{self, Config};
use crate::shell;
use crate::{authswap, oc, proxy, tor, warp};

const HTML: &str = include_str!("gui.html");

// --- shared state -----------------------------------------------------------

#[derive(Clone)]
struct LogLine {
    id: u64,
    text: String,
}

#[derive(Clone)]
struct Stamp {
    time: String,
    kind: String,
    ok: bool,
    loc: String,
    ip: String,
    note: String,
}

/// Result of the last "Fix this session" run, shown in the UI until the next.
#[derive(Clone)]
struct FixInfo {
    ok: bool,
    title: String,
    old: String,
    new: String,
    fork_cleared: bool,
    messages: u64,
    note: String,
}

struct Hub {
    next_line: u64,
    lines: VecDeque<LogLine>,
    stamps: Vec<Stamp>,
    busy: Option<String>,
    progress: String,
    version: u64,
    ip: String,
    loc: String,
    city: String,
    /// IP the cached geo was fetched for; avoids re-querying every tick.
    geo_ip: String,
    // auto-switch state
    auto_running: bool,
    auto_session: String,
    /// Session the next clone is made from: the user's pick, then the last
    /// successful round's clone so context accumulates.
    auto_chain: String,
    auto_rounds: u32,
    auto_rotations: u32,
    auto_clones: u32,
    /// Recent auto-switch round outcomes for the watch feed in the UI.
    auto_feed: VecDeque<String>,
    /// Last "Fix this session" result.
    last_fix: Option<FixInfo>,
}

/// Set by POST /api/auto/stop; the auto-switch loop polls it between steps.
static AUTO_STOP: AtomicBool = AtomicBool::new(false);

fn hub() -> &'static Mutex<Hub> {
    static H: OnceLock<Mutex<Hub>> = OnceLock::new();
    H.get_or_init(|| {
        Mutex::new(Hub {
            next_line: 0,
            lines: VecDeque::new(),
            stamps: Vec::new(),
            busy: None,
            progress: String::new(),
            version: 0,
            ip: String::new(),
            loc: String::new(),
            city: String::new(),
            geo_ip: String::new(),
            auto_running: false,
            auto_session: String::new(),
            auto_chain: String::new(),
            auto_rounds: 0,
            auto_rotations: 0,
            auto_clones: 0,
            auto_feed: VecDeque::new(),
            last_fix: None,
        })
    })
}

fn auto_set<R>(f: impl FnOnce(&mut Hub) -> R) -> R {
    let mut h = hub().lock().unwrap();
    let r = f(&mut h);
    h.version += 1;
    r
}

/// Append one line to the auto-switch watch feed (keeps the last 12).
fn push_feed(line: String) {
    let mut h = hub().lock().unwrap();
    h.auto_feed.push_back(line);
    while h.auto_feed.len() > 12 {
        h.auto_feed.pop_front();
    }
    h.version += 1;
}

fn hms() -> String {
    std::process::Command::new("date")
        .arg("+%H:%M:%S")
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_default()
}

fn emit(msg: &str) {
    let stamp = hms();
    let mut h = hub().lock().unwrap();
    h.next_line += 1;
    let id = h.next_line;
    h.lines.push_back(LogLine {
        id,
        text: format!("{stamp} {msg}"),
    });
    while h.lines.len() > 400 {
        h.lines.pop_front();
    }
}

fn bump() {
    hub().lock().unwrap().version += 1;
}

fn set_progress(p: &str) {
    let mut h = hub().lock().unwrap();
    h.progress = p.to_string();
    h.version += 1;
}

fn push_stamp(kind: &str, ok: bool, loc: &str, ip: &str, note: &str) {
    let time = hms();
    let mut h = hub().lock().unwrap();
    h.stamps.insert(
        0,
        Stamp {
            time,
            kind: kind.into(),
            ok,
            loc: loc.to_uppercase(),
            ip: ip.into(),
            note: note.into(),
        },
    );
    h.stamps.truncate(24);
    h.version += 1;
}

// --- JSON helpers -----------------------------------------------------------

fn esc(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push(' '),
            c => out.push(c),
        }
    }
    out
}

fn jstr(s: &str) -> String {
    format!("\"{}\"", esc(s))
}

// --- geo + ip cache ---------------------------------------------------------

/// Extra curl args routing through the active mode. None = no route (PROXY
/// mode without a proxy chosen).
fn path_args(cfg: &Config) -> Option<Vec<String>> {
    match cfg.mode.as_str() {
        "TOR" => Some(vec![
            "--socks5-hostname".into(),
            format!("127.0.0.1:{}", tor::SOCKS_PORT),
        ]),
        "WARP" => Some(vec!["-x".into(), warp::WARP_PROXY.into()]),
        "PROXY" => {
            let p = cfg.proxy.trim();
            if p.is_empty() {
                None
            } else {
                Some(vec!["-x".into(), p.to_string()])
            }
        }
        _ => Some(Vec::new()),
    }
}

/// Real exit country + city for display. Cloudflare's trace reports "T1" for
/// Tor, so the GUI asks ifconfig.co, which answers a normal ISO code.
fn fetch_geo(cfg: &Config) -> (String, String) {
    let Some(pa) = path_args(cfg) else {
        return (String::new(), String::new());
    };
    let mut args: Vec<&str> = vec!["-s", "-m", "8"];
    for p in &pa {
        args.push(p.as_str());
    }
    args.push("https://ifconfig.co/json");
    let o = shell::curl(&args, Duration::from_secs(10));
    if !o.ok {
        return (String::new(), String::new());
    }
    let iso = config::jstr(&o.stdout, "country_iso")
        .unwrap_or_default()
        .to_uppercase();
    let city = config::jstr(&o.stdout, "city").unwrap_or_default();
    (iso, city)
}

fn refresh_now() {
    let cfg = config::load();
    let ip = match cfg.mode.as_str() {
        "PROXY" if cfg.proxy.trim().is_empty() => None,
        _ => oc::current_ip(&cfg),
    };
    let new_ip = ip.as_ref().map(|(i, _)| i.clone()).unwrap_or_default();
    let need_geo = {
        let mut h = hub().lock().unwrap();
        let changed = h.ip != new_ip;
        if changed {
            h.ip = new_ip.clone();
            h.version += 1;
        }
        if new_ip.is_empty() {
            if !h.loc.is_empty() || !h.city.is_empty() {
                h.loc.clear();
                h.city.clear();
                h.version += 1;
            }
            h.geo_ip.clear();
            false
        } else {
            ip.is_some() && h.geo_ip != new_ip
        }
    };
    if !need_geo {
        return;
    }
    let (iso, city) = fetch_geo(&cfg);
    let mut h = hub().lock().unwrap();
    h.geo_ip = new_ip;
    if h.loc != iso {
        h.loc = iso;
        h.version += 1;
    }
    if h.city != city {
        h.city = city;
        h.version += 1;
    }
}

// --- state snapshot ---------------------------------------------------------

fn state_json() -> String {
    let cfg = config::load();
    let (
        busy,
        progress,
        ip,
        loc,
        city,
        stamps,
        version,
        auto_running,
        auto_session,
        auto_chain,
        auto_rounds,
        auto_rotations,
        auto_clones,
        auto_feed,
        last_fix,
    ) = {
        let h = hub().lock().unwrap();
        (
            h.busy.clone(),
            h.progress.clone(),
            h.ip.clone(),
            h.loc.clone(),
            h.city.clone(),
            h.stamps.clone(),
            h.version,
            h.auto_running,
            h.auto_session.clone(),
            h.auto_chain.clone(),
            h.auto_rounds,
            h.auto_rotations,
            h.auto_clones,
            h.auto_feed.clone(),
            h.last_fix.clone(),
        )
    };
    let tor_run = tor::running();
    let bridge_up = TcpStream::connect_timeout(
        &SocketAddr::from((Ipv4Addr::LOCALHOST, tor::BRIDGE_PORT)),
        Duration::from_millis(150),
    )
    .is_ok();
    let warp_cli = warp::find().map(|p| p.to_string_lossy().to_string());
    let (auth_present, backups) = authswap::status();
    let verdict = if busy.is_some() {
        "busy"
    } else {
        match stamps.first() {
            Some(s) if s.ok => "ok",
            Some(_) => "limit",
            None => "idle",
        }
    };
    let stamps_json: Vec<String> = stamps
        .iter()
        .map(|s| {
            format!(
                "{{\"time\":{},\"kind\":{},\"ok\":{},\"loc\":{},\"ip\":{},\"note\":{}}}",
                jstr(&s.time),
                jstr(&s.kind),
                s.ok,
                jstr(&s.loc),
                jstr(&s.ip),
                jstr(&s.note)
            )
        })
        .collect();
    let backups_json: Vec<String> = backups.iter().map(|b| jstr(b)).collect();
    let feed_json: Vec<String> = auto_feed.iter().map(|f| jstr(f)).collect();
    let fix_json = match &last_fix {
        Some(f) => format!(
            "{{\"ok\":{},\"title\":{},\"old\":{},\"new\":{},\"fork_cleared\":{},\"messages\":{},\"note\":{}}}",
            f.ok,
            jstr(&f.title),
            jstr(&f.old),
            jstr(&f.new),
            f.fork_cleared,
            f.messages,
            jstr(&f.note)
        ),
        None => "null".into(),
    };
    format!(
        "{{\"v\":{},\"mode\":{},\"country\":{},\"model\":{},\"proxy\":{},\"busy\":{},\"progress\":{},\
         \"verdict\":{},\"ip\":{},\"loc\":{},\"city\":{},\"tor_running\":{},\"bridge_up\":{},\
         \"warp_cli\":{},\"auth_present\":{},\"backups\":[{}],\"stamps\":[{}],\
         \"auto_running\":{},\"auto_session\":{},\"auto_chain\":{},\"auto_rounds\":{},\
         \"auto_rotations\":{},\"auto_clones\":{},\"auto_feed\":[{}],\"last_fix\":{}}}",
        version,
        jstr(&cfg.mode),
        jstr(&cfg.country),
        jstr(&cfg.model),
        jstr(&cfg.proxy),
        match &busy {
            Some(b) => jstr(b),
            None => "null".into(),
        },
        jstr(&progress),
        jstr(verdict),
        jstr(&ip),
        jstr(&loc),
        jstr(&city),
        tor_run,
        bridge_up,
        match &warp_cli {
            Some(w) => jstr(w),
            None => "null".into(),
        },
        auth_present,
        backups_json.join(","),
        stamps_json.join(","),
        auto_running,
        jstr(&auto_session),
        jstr(&auto_chain),
        auto_rounds,
        auto_rotations,
        auto_clones,
        feed_json.join(","),
        fix_json
    )
}
// --- HTTP -------------------------------------------------------------------

fn find_sub(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

fn respond(stream: &mut TcpStream, code: u16, ctype: &str, body: &[u8]) {
    let reason = match code {
        200 => "OK",
        400 => "Bad Request",
        404 => "Not Found",
        409 => "Conflict",
        500 => "Internal Server Error",
        _ => "OK",
    };
    let head = format!(
        "HTTP/1.1 {code} {reason}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(body);
    let _ = stream.flush();
}

fn write_event(stream: &mut TcpStream, event: &str, data_json: &str) -> std::io::Result<()> {
    stream.write_all(format!("event: {event}\ndata: {data_json}\n\n").as_bytes())?;
    stream.flush()
}

fn sse(mut stream: TcpStream) {
    let head = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nConnection: keep-alive\r\n\r\n";
    if stream.write_all(head.as_bytes()).is_err() {
        return;
    }
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_read_timeout(Some(Duration::from_millis(10)));
    let mut last_id = 0u64;
    let mut last_ver = u64::MAX;
    loop {
        // detect a closed client
        let mut probe = [0u8; 1];
        match stream.read(&mut probe) {
            Ok(0) => break,
            Ok(_) => {}
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut => {}
            Err(_) => break,
        }
        let (ver, lines): (u64, Vec<(u64, String)>) = {
            let h = hub().lock().unwrap();
            let lines = h
                .lines
                .iter()
                .filter(|l| l.id > last_id)
                .map(|l| (l.id, l.text.clone()))
                .collect();
            (h.version, lines)
        };
        for (id, text) in lines {
            last_id = id;
            if write_event(&mut stream, "log", &jstr(&text)).is_err() {
                return;
            }
        }
        if ver != last_ver {
            last_ver = ver;
            if write_event(&mut stream, "state", &state_json()).is_err() {
                return;
            }
        }
        std::thread::sleep(Duration::from_millis(250));
    }
}

fn handle(mut stream: TcpStream) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
    let mut buf: Vec<u8> = Vec::new();
    let mut tmp = [0u8; 4096];
    let head_end;
    loop {
        match stream.read(&mut tmp) {
            Ok(0) => return,
            Ok(n) => buf.extend_from_slice(&tmp[..n]),
            Err(_) => return,
        }
        if let Some(i) = find_sub(&buf, b"\r\n\r\n") {
            head_end = i + 4;
            break;
        }
        if buf.len() > 65536 {
            return;
        }
    }
    let head = String::from_utf8_lossy(&buf[..head_end]).to_string();
    let mut lines = head.split("\r\n");
    let req = lines.next().unwrap_or("");
    let mut parts = req.split(' ');
    let method = parts.next().unwrap_or("").to_string();
    let raw_target = parts.next().unwrap_or("/").to_string();
    let path = raw_target
        .split('?')
        .next()
        .unwrap_or("/")
        .to_string();
    let mut content_len = 0usize;
    for l in lines {
        if let Some((k, v)) = l.split_once(':') {
            if k.eq_ignore_ascii_case("content-length") {
                content_len = v.trim().parse().unwrap_or(0);
            }
        }
    }
    let mut body = buf[head_end..].to_vec();
    while body.len() < content_len {
        match stream.read(&mut tmp) {
            Ok(0) => break,
            Ok(n) => body.extend_from_slice(&tmp[..n]),
            Err(_) => break,
        }
    }
    let body = String::from_utf8_lossy(&body[..body.len().min(content_len)]).to_string();

    if method == "GET" && (path == "/" || path == "/index.html") {
        respond(&mut stream, 200, "text/html; charset=utf-8", HTML.as_bytes());
        return;
    }
    if method == "GET" && path == "/api/events" {
        sse(stream);
        return;
    }
    if method == "GET" && path == "/api/state" {
        let j = state_json();
        respond(&mut stream, 200, "application/json", j.as_bytes());
        return;
    }
    if method == "GET" && path == "/api/sessions" {
        match sessions_json() {
            Ok(j) => respond(&mut stream, 200, "application/json", j.as_bytes()),
            Err(e) => {
                let j = format!("{{\"error\":{}}}", jstr(&e));
                respond(&mut stream, 500, "application/json", j.as_bytes());
            }
        }
        return;
    }
    if method == "POST" {
        match dispatch(&path, &body) {
            Ok(()) => respond(&mut stream, 200, "application/json", b"{\"ok\":true}"),
            Err((code, msg)) => {
                let j = format!("{{\"error\":{}}}", jstr(&msg));
                respond(&mut stream, code, "application/json", j.as_bytes());
            }
        }
        return;
    }
    respond(&mut stream, 404, "text/plain", b"not found");
}

fn spawn_action(
    name: &'static str,
    f: impl FnOnce() + Send + 'static,
) -> Result<(), (u16, String)> {
    {
        let mut h = hub().lock().unwrap();
        if h.auto_running {
            return Err((409, "auto-fix is running; turn it off first".into()));
        }
        if let Some(b) = &h.busy {
            return Err((409, format!("busy: {b} is still running")));
        }
        h.busy = Some(name.to_string());
        h.progress.clear();
        h.version += 1;
    }
    std::thread::spawn(move || {
        f();
        {
            let mut h = hub().lock().unwrap();
            h.busy = None;
            h.progress.clear();
            h.version += 1;
        }
        refresh_now();
    });
    Ok(())
}

fn dispatch(path: &str, body: &str) -> Result<(), (u16, String)> {
    match path {
        "/api/mode" => {
            let mut cfg = config::load();
            if let Some(m) = config::jstr(body, "mode") {
                let m = m.to_uppercase();
                if !["WARP", "TOR", "PROXY", "NONE"].contains(&m.as_str()) {
                    return Err((400, "mode must be TOR, WARP, PROXY or NONE".into()));
                }
                cfg.mode = m;
            }
            if body.contains("\"country\"") {
                let c = config::jstr(body, "country")
                    .unwrap_or_default()
                    .to_uppercase();
                if c.is_empty() || (c.len() == 2 && c.chars().all(|x| x.is_ascii_alphabetic())) {
                    cfg.country = c;
                } else {
                    return Err((400, "country must be two letters or empty".into()));
                }
            }
            if let Some(m) = config::jstr(body, "model") {
                if !m.trim().is_empty() {
                    cfg.model = m.trim().to_string();
                }
            }
            if let Some(a) = config::jbool(body, "auto") {
                cfg.auto = a;
            }
            config::save(&cfg).map_err(|e| (500, e.to_string()))?;
            emit(&format!(
                "settings: mode={} country={} model={}",
                cfg.mode,
                if cfg.country.is_empty() {
                    "any"
                } else {
                    &cfg.country
                },
                cfg.model
            ));
            bump();
            Ok(())
        }
        "/api/reset" => {
            let retries = config::jint(body, "retries").unwrap_or(5).clamp(1, 20) as usize;
            let auth = config::jbool(body, "auth").unwrap_or(false);
            spawn_action("reset", move || action_reset(retries, auth))
        }
        "/api/fix" => {
            let session = config::jstr(body, "session")
                .unwrap_or_default()
                .trim()
                .to_string();
            if session.is_empty() {
                return Err((400, "pick a session first".into()));
            }
            if session.len() > 128 || session.chars().any(|c| c.is_whitespace() || c.is_control()) {
                return Err((400, "invalid session id".into()));
            }
            let retries = config::jint(body, "retries").unwrap_or(5).clamp(1, 20) as usize;
            spawn_action("fix", move || action_fix(session, retries))
        }
        "/api/rekey" => {
            let session = config::jstr(body, "session")
                .unwrap_or_default()
                .trim()
                .to_string();
            if session.is_empty() {
                return Err((400, "session is required".into()));
            }
            if session.len() > 128 || session.chars().any(|c| c.is_whitespace() || c.is_control()) {
                return Err((400, "invalid session id".into()));
            }
            spawn_action("rekey", move || action_rekey(session))
        }
        "/api/probe" => spawn_action("probe", action_probe),
        "/api/rotate" => spawn_action("rotate", action_rotate),
        "/api/start" => spawn_action("start", action_start),
        "/api/stop" => spawn_action("stop", action_stop),
        "/api/proxy/auto" => spawn_action("proxy", action_proxy_auto),
        "/api/auth/backup" => spawn_action("auth", action_auth_backup),
        "/api/auth/restore" => spawn_action("auth", action_auth_restore),
        "/api/auto" => start_auto(body),
        "/api/auto/stop" => {
            AUTO_STOP.store(true, Ordering::Relaxed);
            emit("auto-fix: stop requested");
            Ok(())
        }
        _ => Err((404, "unknown endpoint".into())),
    }
}

// --- auto-switch ------------------------------------------------------------

fn trunc(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let t: String = s.chars().take(max).collect();
        format!("{t}...")
    }
}

/// `opencode session list` as JSON. Returns the raw array (trimmed to the
/// brackets) so the page can render titles and ids without a JSON crate.
/// opencode scopes the list to the project of the cwd, so run it in $HOME —
/// that is where the user's working sessions live, not in whatever directory
/// the GUI happened to start in.
fn sessions_json() -> Result<String, String> {
    let out = shell::run_with(
        "opencode",
        &["session", "list", "--format", "json", "-n", "50"],
        Duration::from_secs(20),
        &[],
        Some(&config::home()),
    );
    if !out.ok {
        return Err(format!("opencode session list failed: {}", trunc(&out.tail(3), 200)));
    }
    let body = out.stdout.trim();
    let (Some(start), Some(end)) = (body.find('['), body.rfind(']')) else {
        return Err("session list returned no JSON array".into());
    };
    if end < start {
        return Err("session list returned no JSON array".into());
    }
    Ok(body[start..=end].to_string())
}

/// POST /api/auto: start "auto-fix & continue" for a session. The loop below
/// fixes it once (fresh exit + new key), then keeps sending "Continue." to the
/// same session; whenever the free limit comes back it rekeys + rotates the
/// exit and carries on, until the checkbox is turned off.
fn start_auto(body: &str) -> Result<(), (u16, String)> {
    let session = config::jstr(body, "session")
        .unwrap_or_default()
        .trim()
        .to_string();
    if session.is_empty() {
        return Err((400, "session is required".into()));
    }
    if session.len() > 128 || session.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err((400, "invalid session id".into()));
    }
    {
        let mut h = hub().lock().unwrap();
        if h.auto_running {
            return Err((409, "auto-fix is already running".into()));
        }
        if let Some(b) = &h.busy {
            return Err((409, format!("busy: {b} is still running")));
        }
        AUTO_STOP.store(false, Ordering::Relaxed);
        h.auto_running = true;
        h.auto_session = session.clone();
        h.auto_chain = session.clone();
        h.auto_rounds = 0;
        h.auto_rotations = 0;
        h.auto_clones = 0;
        h.auto_feed.clear();
        h.version += 1;
    }
    emit(&format!(
        "auto-fix started for {session}: fix now, then keep continuing; limits get auto-fixed"
    ));
    std::thread::spawn(move || action_auto(session));
    Ok(())
}

/// Sleep in small slices, waking early (true) when a stop was requested.
fn sleep_stoppable(ms: u64) -> bool {
    let mut left = ms;
    while left > 0 {
        if AUTO_STOP.load(Ordering::Relaxed) {
            return true;
        }
        let step = left.min(100);
        shell::sleep_ms(step);
        left -= step;
    }
    AUTO_STOP.load(Ordering::Relaxed)
}

/// Spawn a command, mirror its output lines into the GUI log, and kill it on
/// timeout or stop. Returns (exit ok, combined stdout+stderr).
fn run_stream(
    program: &str,
    args: &[String],
    env: &[(String, String)],
    timeout: Duration,
    cwd: Option<&std::path::Path>,
) -> (bool, String) {
    use std::io::BufRead;
    use std::process::{Command, Stdio};
    use std::sync::Arc;
    use std::sync::atomic::AtomicUsize;

    let mut cmd = Command::new(program);
    cmd.args(args)
        .envs(shell::env_pairs(env))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(d) = cwd {
        cmd.current_dir(d);
    }
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => return (false, format!("spawn error: {e}")),
    };
    let buf = Arc::new(Mutex::new(String::new()));
    let shown = Arc::new(AtomicUsize::new(0));
    let mut joins = Vec::new();
    let pipes: Vec<Box<dyn Read + Send>> = [
        child.stdout.take().map(|p| Box::new(p) as Box<dyn Read + Send>),
        child.stderr.take().map(|p| Box::new(p) as Box<dyn Read + Send>),
    ]
    .into_iter()
    .flatten()
    .collect();
    for pipe in pipes {
        let buf = buf.clone();
        let shown = shown.clone();
        joins.push(std::thread::spawn(move || {
            let reader = std::io::BufReader::new(pipe);
            for line in reader.lines().map_while(Result::ok) {
                let t = line.trim();
                if t.is_empty() {
                    continue;
                }
                {
                    let mut b = buf.lock().unwrap();
                    if b.len() < 262_144 {
                        b.push_str(&line);
                        b.push('\n');
                    }
                }
                let n = shown.fetch_add(1, Ordering::Relaxed);
                if n < 80 {
                    emit(&format!("oc> {}", trunc(t, 240)));
                } else if n == 80 {
                    emit("oc> ... (more output)");
                }
            }
        }));
    }
    let start = std::time::Instant::now();
    let mut timed_out = false;
    let ok = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st.success(),
            Ok(None) => {
                if AUTO_STOP.load(Ordering::Relaxed) {
                    let _ = child.kill();
                    let _ = child.wait();
                    break false;
                }
                if start.elapsed() >= timeout {
                    timed_out = true;
                    let _ = child.kill();
                    let _ = child.wait();
                    break false;
                }
                shell::sleep_ms(100);
            }
            Err(e) => {
                let _ = child.kill();
                let mut b = buf.lock().unwrap();
                b.push_str(&format!("wait error: {e}\n"));
                break false;
            }
        }
    };
    for j in joins {
        let _ = j.join();
    }
    let mut text = buf.lock().unwrap().clone();
    if timed_out {
        text.push_str(&format!("timeout after {}s", timeout.as_secs()));
    }
    (ok, text)
}

/// Public exit (ip, loc) for the current mode, for stamps and log lines.
fn auto_exit_info(cfg: &Config) -> (String, String) {
    let ip = oc::current_ip(cfg);
    let ipstr = ip.as_ref().map(|(i, _)| i.clone()).unwrap_or_default();
    let trace_loc = ip.as_ref().map(|(_, l)| l.clone()).unwrap_or_default();
    let loc = loc_for(cfg, &trace_loc);
    (ipstr, loc)
}

/// Rekey the session that just hit the limit and remember the new id so the
/// next round continues it under the fresh key. Returns the new id on success.
fn auto_rekey(chain: &str, reason: &str) -> Option<String> {
    match oc::rekey_session(chain) {
        Ok(r) => {
            let new_id = r.new.clone();
            set_fix(FixInfo {
                ok: true,
                title: r.title.clone(),
                old: r.old.clone(),
                new: r.new.clone(),
                fork_cleared: r.fork_cleared,
                messages: r.messages,
                note: reason.to_string(),
            });
            auto_set(|h| {
                h.auto_chain = new_id.clone();
            });
            emit(&format!(
                "auto: session rekeyed {} -> {}{} ({} messages kept)",
                r.old,
                r.new,
                if r.fork_cleared {
                    " · fork link cleared"
                } else {
                    ""
                },
                r.messages
            ));
            Some(new_id)
        }
        Err(e) => {
            emit(&format!("auto: rekey failed: {e}"));
            push_feed(format!("rekey failed: {}", trunc(&e, 180)));
            None
        }
    }
}

/// Rotate the exit and probe until the free model answers (auto-fix path).
/// Counts one auto-fix rotation on success.
fn auto_rotate_until_pong() -> bool {
    match unlock_exit(5) {
        Some(_) => {
            auto_set(|h| {
                h.auto_rotations += 1;
            });
            true
        }
        None => false,
    }
}

fn action_auto(session: String) {
    let mut chain = session.clone();

    // Phase 1: fix the chosen session once — fresh exit that answers pong,
    // then a new quota key. If either step fails, retry after a short backoff.
    let mut fixed = false;
    while !AUTO_STOP.load(Ordering::Relaxed) {
        let cfg = config::load();
        if let Err(e) = ensure_backend() {
            emit(&format!("auto: backend failed: {e}"));
            if sleep_stoppable(10_000) {
                break;
            }
            continue;
        }
        if !auto_rotate_until_pong() {
            emit("auto: no working exit yet · retrying in 10s");
            push_feed("auto-fix: no working exit yet".into());
            if sleep_stoppable(10_000) {
                break;
            }
            continue;
        }
        match auto_rekey(&chain, "auto-fix") {
            Some(new_id) => {
                chain = new_id;
                fixed = true;
                break;
            }
            None => {
                if sleep_stoppable(10_000) {
                    break;
                }
            }
        }
        let _ = cfg;
    }
    if !fixed {
        auto_set(|h| {
            h.auto_running = false;
            h.auto_session.clear();
            h.auto_chain.clear();
        });
        emit("auto-fix stopped before the session was fixed");
        return;
    }
    emit(&format!(
        "auto: {chain} fixed · continuing it; free limits get auto-fixed"
    ));
    push_feed(format!("auto-fix ok · continuing {chain}"));

    // Phase 2: keep continuing the same session. Each OK round adds to it and
    // comes back after a short pause; a free limit rekeys + rotates the exit
    // (auto-fix) and retries the prompt on the new key.
    while !AUTO_STOP.load(Ordering::Relaxed) {
        let cfg = config::load();
        if cfg.mode == "TOR" {
            if !tor::running() {
                emit("auto: tor not running, starting it");
                match tor::start(&cfg.country, false) {
                    Ok(m) => emit(&m),
                    Err(e) => emit(&format!("auto: tor start failed: {e}")),
                }
            }
            oc::ensure_bridge();
        }
        let round = {
            let h = hub().lock().unwrap();
            h.auto_rounds + 1
        };
        emit(&format!("auto: round {round} · continuing {chain}"));
        let args: Vec<String> = vec![
            "run".into(),
            "--standalone".into(),
            "--session".into(),
            chain.clone(),
            "-m".into(),
            cfg.model.clone(),
            "Continue.".into(),
        ];
        let env = oc::env_for(&cfg);
        let (ok, text) =
            run_stream("opencode", &args, &env, Duration::from_secs(300), Some(&config::home()));
        if AUTO_STOP.load(Ordering::Relaxed) {
            break;
        }
        if oc::is_limit(&text) {
            let (ip, loc) = auto_exit_info(&cfg);
            let ip_disp = if ip.is_empty() { "?" } else { &ip };
            emit(&format!(
                "auto: free limit on round {round} (exit {} {}) · auto-fixing",
                ip_disp,
                disp_loc(&loc)
            ));
            push_stamp("auto", false, &loc, &ip, "limit · auto-fixing");
            let new_chain = auto_rekey(&chain, "auto-fix");
            if let Some(id) = new_chain {
                chain = id;
            }
            if !auto_rotate_until_pong() {
                emit("auto: rotation failed · retrying in 10s");
                push_feed(format!("round {round} · limit · rotate failed"));
                if sleep_stoppable(10_000) {
                    break;
                }
                continue;
            }
            emit(&format!("auto: fixed · retrying the prompt on {chain}"));
            push_feed(format!("round {round} · limit · auto-fixed, continuing {chain}"));
            if sleep_stoppable(1500) {
                break;
            }
            continue;
        }
        if ok {
            let (ip, loc) = auto_exit_info(&cfg);
            let rounds = auto_set(|h| {
                h.auto_rounds += 1;
                h.auto_rounds
            });
            push_stamp("auto", true, &loc, &ip, &format!("round {rounds}"));
            emit(&format!(
                "auto: round {rounds} ok on {chain} · continuing again shortly"
            ));
            push_feed(format!("round {rounds} · ok on {chain}"));
            if sleep_stoppable(2000) {
                break;
            }
            continue;
        }
        let last = text
            .lines()
            .rev()
            .take(3)
            .collect::<Vec<_>>()
            .join(" | ");
        emit(&format!("auto: round {round} failed: {}", trunc(&last, 240)));
        push_feed(format!(
            "round {round} · error: {}",
            trunc(&last, 160)
        ));
        if sleep_stoppable(10_000) {
            break;
        }
    }
    auto_set(|h| {
        h.auto_running = false;
        h.auto_session.clear();
        h.auto_chain.clear();
    });
    emit("auto-fix stopped");
}

// --- actions ----------------------------------------------------------------

fn ensure_backend() -> Result<(), String> {
    let cfg = config::load();
    match cfg.mode.as_str() {
        "TOR" => {
            if !tor::running() {
                emit("starting tor…");
                let msg = tor::start(&cfg.country, false)?;
                emit(&msg);
            }
            oc::ensure_bridge();
            Ok(())
        }
        "WARP" => {
            emit("waking warp-cli…");
            match warp::ensure() {
                Ok((ip, loc)) => {
                    emit(&format!("warp ready: {ip} ({loc})"));
                    Ok(())
                }
                Err(e) => Err(e),
            }
        }
        "PROXY" => {
            if cfg.proxy.trim().is_empty() {
                emit("picking a free proxy…");
                let (url, _) = proxy::pick_auto(&cfg.custom)
                    .ok_or_else(|| "no working free proxy found".to_string())?;
                let mut nc = config::load();
                nc.proxy = url.clone();
                let _ = config::save(&nc);
                emit(&format!("proxy picked: {url}"));
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

fn loc_for(cfg: &Config, fallback: &str) -> String {
    let (iso, _) = fetch_geo(cfg);
    if !iso.is_empty() {
        iso
    } else if cfg.mode == "TOR" {
        // Cloudflare reports "T1" for every Tor exit; better an honest blank
        String::new()
    } else {
        fallback.to_string()
    }
}

/// Push a freshly observed exit into the live hub so the dial follows each
/// rotation while the action is still running.
fn publish(ip: &str, loc: &str) {
    let mut h = hub().lock().unwrap();
    let mut changed = false;
    if h.ip != ip {
        h.ip = ip.to_string();
        changed = true;
    }
    if !loc.is_empty() && h.loc != loc {
        h.loc = loc.to_string();
        changed = true;
    }
    if !ip.is_empty() {
        h.geo_ip = ip.to_string();
    }
    if changed {
        h.version += 1;
    }
}

/// Readable loc for the wire log: Cloudflare reports "T1" for every Tor exit.
fn disp_loc(loc: &str) -> &str {
    if loc.eq_ignore_ascii_case("T1") {
        "tor"
    } else if loc.is_empty() {
        "?"
    } else {
        loc
    }
}

fn fmt_exit(ip: &Option<(String, String)>) -> String {
    match ip {
        Some((i, l)) => format!("{i} ({})", disp_loc(l)),
        None => "unknown".into(),
    }
}

/// Rotate the exit until the free model answers; returns (ip, loc) on success.
fn unlock_exit(retries: usize) -> Option<(String, String)> {
    let cfg = config::load();
    let before = oc::current_ip(&cfg);
    emit(&format!("IP before: {}", fmt_exit(&before)));
    for attempt in 1..=retries {
        set_progress(&format!("{attempt}/{retries}"));
        emit(&format!("attempt {attempt}/{retries}"));
        match oc::rotate_ip(&cfg) {
            Ok(m) => emit(&m),
            Err(e) => emit(&format!("rotation failed: {e}")),
        }
        let ip = oc::current_ip(&cfg);
        let ipstr = ip.as_ref().map(|(i, _)| i.clone()).unwrap_or_default();
        let trace_loc = ip.as_ref().map(|(_, l)| l.clone()).unwrap_or_default();
        emit(&format!("IP now: {}", fmt_exit(&ip)));
        emit(&format!("probing {}", cfg.model));
        let p = oc::probe(&cfg, &cfg.model);
        let loc = loc_for(&cfg, &trace_loc);
        publish(&ipstr, &loc);
        match &p {
            oc::Probe::Ok => {
                emit("probe: pong - free quota answers on this IP");
                push_stamp("reset", true, &loc, &ipstr, &format!("pong · try {attempt}"));
                emit(&format!("USAGE RESET OK - new IP {ipstr}"));
                return Some((ipstr, loc));
            }
            oc::Probe::Limit => {
                emit("probe: LIMIT - this exit is flagged");
                push_stamp("reset", false, &loc, &ipstr, &format!("flagged · try {attempt}"));
            }
            oc::Probe::Failed(t) => {
                emit(&format!("probe failed: {t}"));
                push_stamp("reset", false, &loc, &ipstr, &format!("probe error · try {attempt}"));
            }
        }
        shell::sleep_ms(1200);
    }
    emit(&format!("USAGE RESET FAILED after {retries} attempts"));
    None
}

fn action_reset(retries: usize, auth: bool) {
    let cfg = config::load();
    emit(&format!("mode={} model={}", cfg.mode, cfg.model));
    if auth {
        match authswap::backup() {
            Ok(m) => emit(&m),
            Err(e) => emit(&format!("auth swap skipped: {e}")),
        }
    }
    if let Err(e) = ensure_backend() {
        emit(&format!("backend failed: {e}"));
        push_stamp("reset", false, "", "", "backend down");
        return;
    }
    let _ = unlock_exit(retries);
}

fn set_fix(info: FixInfo) {
    auto_set(|h| h.last_fix = Some(info));
}

/// One-click fix for an existing session: fresh exit (until the free model
/// answers), then a new quota key for the session, history kept.
fn action_fix(session: String, retries: usize) {
    emit(&format!(
        "fix session {session}: fresh exit + new quota key (history kept)"
    ));
    if let Err(e) = ensure_backend() {
        emit(&format!("backend failed: {e}"));
        set_fix(FixInfo {
            ok: false,
            title: String::new(),
            old: session,
            new: String::new(),
            fork_cleared: false,
            messages: 0,
            note: format!("backend failed: {e}"),
        });
        return;
    }
    if unlock_exit(retries).is_none() {
        emit("fix stopped: no working exit yet; the session was left unchanged");
        push_feed("fix failed: no working exit".into());
        set_fix(FixInfo {
            ok: false,
            title: String::new(),
            old: session,
            new: String::new(),
            fork_cleared: false,
            messages: 0,
            note: "No working exit found. Try again or raise the exit count.".into(),
        });
        return;
    }
    match oc::rekey_session(&session) {
        Ok(r) => {
            emit(&format!(
                "session rekeyed {} -> {}{} ({} messages kept)",
                r.old,
                r.new,
                if r.fork_cleared {
                    " (fork link cleared)"
                } else {
                    ""
                },
                r.messages
            ));
            push_feed(format!("fixed {} -> {}", r.old, r.new));
            emit("reopen the session list and pick the same title under the new id");
            set_fix(FixInfo {
                ok: true,
                title: r.title,
                old: r.old,
                new: r.new,
                fork_cleared: r.fork_cleared,
                messages: r.messages,
                note: String::new(),
            });
        }
        Err(e) => {
            emit(&format!("rekey failed: {e}"));
            push_feed(format!("rekey failed: {}", trunc(&e, 180)));
            set_fix(FixInfo {
                ok: false,
                title: String::new(),
                old: session,
                new: String::new(),
                fork_cleared: false,
                messages: 0,
                note: e,
            });
        }
    }
}

fn action_rekey(session: String) {
    emit(&format!("rekeying {session} (new quota key, history kept)"));
    match oc::rekey_session(&session) {
        Ok(r) => {
            emit(&format!(
                "rekeyed {} -> {}{} ({} messages kept)",
                r.old,
                r.new,
                if r.fork_cleared {
                    " (fork link cleared)"
                } else {
                    ""
                },
                r.messages
            ));
            push_feed(format!("rekeyed {} -> {}", r.old, r.new));
            emit("reopen the session list and pick the same title under the new id");
        }
        Err(e) => {
            emit(&format!("rekey failed: {e}"));
            push_feed(format!("rekey failed: {}", trunc(&e, 200)));
        }
    }
}

fn action_probe() {
    if let Err(e) = ensure_backend() {
        emit(&format!("backend failed: {e}"));
        push_stamp("probe", false, "", "", "backend down");
        return;
    }
    let cfg = config::load();
    emit(&format!("probing {}", cfg.model));
    let ip = oc::current_ip(&cfg);
    let ipstr = ip.as_ref().map(|(i, _)| i.clone()).unwrap_or_default();
    let trace_loc = ip.as_ref().map(|(_, l)| l.clone()).unwrap_or_default();
    let p = oc::probe(&cfg, &cfg.model);
    let loc = loc_for(&cfg, &trace_loc);
    match p {
        oc::Probe::Ok => {
            emit("probe: pong - free quota answers");
            push_stamp("probe", true, &loc, &ipstr, "pong");
        }
        oc::Probe::Limit => {
            emit("probe: LIMIT - this exit is flagged");
            push_stamp("probe", false, &loc, &ipstr, "flagged exit");
        }
        oc::Probe::Failed(t) => {
            emit(&format!("probe failed: {t}"));
            push_stamp("probe", false, &loc, &ipstr, "probe error");
        }
    }
}

fn action_rotate() {
    let cfg = config::load();
    if cfg.mode == "TOR" {
        if let Err(e) = ensure_backend() {
            emit(&format!("backend failed: {e}"));
            return;
        }
    }
    let cfg = config::load();
    match oc::rotate_ip(&cfg) {
        Ok(m) => {
            emit(&m);
            let cfg2 = config::load();
            let ip = oc::current_ip(&cfg2);
            let ipstr = ip.as_ref().map(|(i, _)| i.clone()).unwrap_or_default();
            let trace_loc = ip.as_ref().map(|(_, l)| l.clone()).unwrap_or_default();
            let loc = loc_for(&cfg2, &trace_loc);
            push_stamp("rotate", true, &loc, &ipstr, "new exit");
        }
        Err(e) => {
            emit(&format!("rotation failed: {e}"));
            push_stamp("rotate", false, "", "", "rotation failed");
        }
    }
}

fn action_start() {
    match ensure_backend() {
        Ok(()) => emit("backend ready"),
        Err(e) => emit(&format!("backend failed: {e}")),
    }
}

fn action_stop() {
    match tor::stop() {
        Ok(()) => {
            emit("tor stopped");
            bump();
        }
        Err(e) => emit(&format!("stop failed: {e}")),
    }
}

fn action_proxy_auto() {
    let mut cfg = config::load();
    emit("fetching free proxies…");
    match proxy::pick_auto(&cfg.custom) {
        Some((url, _)) => {
            cfg.proxy = url.clone();
            cfg.mode = "PROXY".into();
            match config::save(&cfg) {
                Ok(()) => emit(&format!("proxy picked: {url}")),
                Err(e) => emit(&format!("save failed: {e}")),
            }
        }
        None => emit("no working free proxy found"),
    }
}

fn action_auth_backup() {
    match authswap::backup() {
        Ok(m) => emit(&m),
        Err(e) => emit(&e),
    }
}

fn action_auth_restore() {
    match authswap::restore() {
        Ok(m) => emit(&m),
        Err(e) => emit(&e),
    }
}

// --- launcher ---------------------------------------------------------------

fn open_window(url: &str) -> Option<std::process::Child> {
    let browser = ["chromium", "chromium-browser", "google-chrome", "brave", "microsoft-edge"]
        .iter()
        .find_map(|n| shell::which(n))?;
    let profile = config::state_dir().join("gui-profile");
    let _ = std::fs::create_dir_all(&profile);
    let mut cmd = std::process::Command::new(&browser);
    cmd.arg(format!("--app={url}"))
        .arg("--user-data-dir")
        .arg(&profile)
        .arg("--window-size=1320,920")
        .arg("--class=ocinf")
        .arg("--no-first-run")
        .arg("--no-default-browser-check")
        .arg("--disable-features=Translate")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    cmd.spawn().ok()
}

pub fn run(port: Option<u16>, open: bool) -> i32 {
    let listener = match port {
        Some(p) => TcpListener::bind((Ipv4Addr::LOCALHOST, p)),
        None => TcpListener::bind((Ipv4Addr::LOCALHOST, 19100)),
    }
    .or_else(|_| TcpListener::bind((Ipv4Addr::LOCALHOST, 0)));
    let listener = match listener {
        Ok(l) => l,
        Err(e) => {
            eprintln!("[ocinf] gui: cannot bind: {e}");
            return 1;
        }
    };
    let port = listener.local_addr().map(|a| a.port()).unwrap_or(0);
    std::thread::spawn(move || {
        for s in listener.incoming() {
            if let Ok(s) = s {
                std::thread::spawn(move || handle(s));
            }
        }
    });
    std::thread::spawn(|| loop {
        refresh_now();
        shell::sleep_ms(7000);
    });
    let url = format!("http://127.0.0.1:{port}/");
    println!("[ocinf] gui on {url}");
    if !open {
        println!("[ocinf] serving; Ctrl+C to stop");
        loop {
            shell::sleep_ms(60_000);
        }
    }
    match open_window(&url) {
        Some(mut child) => {
            println!("[ocinf] close the window to stop");
            let _ = child.wait();
            0
        }
        None => {
            println!("[ocinf] no chromium-family browser found; open {url} yourself (Ctrl+C to stop)");
            loop {
                shell::sleep_ms(60_000);
            }
        }
    }
}
