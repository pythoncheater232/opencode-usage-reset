//! Tor lifecycle: torrc generation, spawn, control-port protocol, circuit rotation.
//! Ports/paths mirror the original tool: SocksPort 19050, ControlPort 19051,
//! CookieAuthentication 0, bridge on 18118.

use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use crate::config::state_dir;
use crate::shell::{curl, sleep_ms, which, Out};

pub const SOCKS_PORT: u16 = 19050;
pub const CTRL_PORT: u16 = 19051;
pub const BRIDGE_PORT: u16 = 18118;
pub const TRACE_URL: &str = "https://www.cloudflare.com/cdn-cgi/trace";

pub fn tor_dir() -> PathBuf {
    state_dir().join("tor")
}
pub fn torrc_path() -> PathBuf {
    tor_dir().join("torrc")
}
pub fn data_dir() -> PathBuf {
    tor_dir().join("data")
}
pub fn pid_path() -> PathBuf {
    tor_dir().join("tor.pid")
}

pub fn tor_bin() -> Option<PathBuf> {
    which("tor").or_else(|| {
        let p = PathBuf::from("/usr/bin/tor");
        p.is_file().then_some(p)
    })
}

/// Cloudflare trace through the SOCKS port; returns (ip, loc, warp) if a circuit is up.
pub fn trace_socks() -> Option<(String, String, bool)> {
    let o = curl(
        &[
            "-s",
            "-m",
            "8",
            "--socks5-hostname",
            &format!("127.0.0.1:{SOCKS_PORT}"),
            TRACE_URL,
        ],
        Duration::from_secs(10),
    );
    parse_trace(&o)
}

pub fn parse_trace(o: &Out) -> Option<(String, String, bool)> {
    if !o.ok {
        return None;
    }
    let mut ip = String::new();
    let mut loc = String::new();
    let mut warp = false;
    for line in o.stdout.lines() {
        if let Some(v) = line.strip_prefix("ip=") {
            ip = v.trim().to_string();
        } else if let Some(v) = line.strip_prefix("loc=") {
            loc = v.trim().to_string();
        } else if line.trim() == "warp=on" {
            warp = true;
        }
    }
    if ip.is_empty() {
        None
    } else {
        Some((ip, loc, warp))
    }
}

pub fn running() -> bool {
    TcpStream::connect(("127.0.0.1", CTRL_PORT)).is_ok()
}

pub fn write_torrc(country: &str, bridges: Option<&[String]>) -> std::io::Result<PathBuf> {
    fs::create_dir_all(tor_dir())?;
    fs::create_dir_all(data_dir())?;
    let mut lines = vec![
        format!("SocksPort 127.0.0.1:{SOCKS_PORT}"),
        format!("ControlPort 127.0.0.1:{CTRL_PORT}"),
        "CookieAuthentication 0".to_string(),
        format!("DataDirectory {}", data_dir().display()),
    ];
    for (key, path) in [
        ("GeoIPFile", "/usr/share/tor/geoip"),
        ("GeoIPv6File", "/usr/share/tor/geoip6"),
    ] {
        if Path::new(path).exists() {
            lines.push(format!("{key} {path}"));
        }
    }
    if !country.is_empty() {
        lines.push(format!("ExitNodes {{{}}}", country.to_lowercase()));
        lines.push("StrictNodes 1".to_string());
    }
    if let Some(bs) = bridges {
        if !bs.is_empty() {
            lines.push("UseBridges 1".to_string());
            for b in bs {
                lines.push(format!("Bridge {b}"));
            }
        }
    }
    let path = torrc_path();
    fs::write(&path, format!("{}\n", lines.join("\n")))?;
    Ok(path)
}

/// Fetch fresh obfs4 bridges from BridgeDB. Requires an obfs4proxy client plugin.
pub fn fetch_bridges() -> Result<Vec<String>, String> {
    let plugin = which("obfs4proxy")
        .or_else(|| {
            ["/usr/lib/tor/obfs4proxy", "/usr/bin/obfs4proxy"]
                .iter()
                .map(PathBuf::from)
                .find(|p| p.is_file())
        })
        .ok_or_else(|| {
            "obfs4proxy not installed (needed for bridges). Direct connection will be used; \
             install obfs4proxy if Tor is blocked on your network."
                .to_string()
        })?;
    let o = curl(
        &[
            "-s",
            "-m",
            "15",
            "https://bridges.torproject.org/bridges?transport=obfs4&address_types=ipv4",
        ],
        Duration::from_secs(20),
    );
    if !o.ok {
        return Err(format!("BridgeDB request failed: {}", o.tail(2)));
    }
    // Response is a JSON array of bridge line strings; extract quoted items.
    let mut bridges = Vec::new();
    let mut cur = String::new();
    let mut in_str = false;
    for c in o.stdout.chars() {
        if in_str {
            if c == '"' {
                in_str = false;
                if cur.starts_with("obfs4 ") {
                    bridges.push(cur.clone());
                }
                cur.clear();
                continue;
            }
            cur.push(c);
        } else if c == '"' {
            in_str = true;
        }
    }
    if bridges.is_empty() {
        return Err("BridgeDB returned no obfs4 bridges".into());
    }
    let _ = plugin; // tor finds the plugin next to the binary or via obfs4proxy in PATH
    Ok(bridges)
}

// --- tor control protocol (plain TCP, line based) ---

fn ctrl_connect() -> Result<TcpStream, String> {
    let mut s = TcpStream::connect(("127.0.0.1", CTRL_PORT)).map_err(|e| e.to_string())?;
    s.set_read_timeout(Some(Duration::from_secs(15))).ok();
    s.set_write_timeout(Some(Duration::from_secs(15))).ok();
    let mut acc = Vec::new();
    write_line(&mut s, "AUTHENTICATE")?;
    read_reply(&mut s, &mut acc)?;
    if acc.last().map(|l| !l.starts_with("250")).unwrap_or(true) {
        return Err(format!("control AUTHENTICATE failed: {:?}", acc));
    }
    Ok(s)
}

fn write_line(s: &mut TcpStream, cmd: &str) -> Result<(), String> {
    s.write_all(format!("{cmd}\r\n").as_bytes())
        .map_err(|e| e.to_string())
}

fn read_reply(s: &mut TcpStream, acc: &mut Vec<String>) -> Result<(), String> {
    let mut line: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        let n = s.read(&mut chunk).map_err(|e| e.to_string())?;
        if n == 0 {
            return Err("control connection closed".into());
        }
        for &b in &chunk[..n] {
            if b == b'\r' {
                continue;
            }
            if b == b'\n' {
                let l = String::from_utf8_lossy(&line).to_string();
                line.clear();
                let done = l.starts_with("250 ")
                    || l.starts_with("510 ")
                    || l.starts_with("552 ")
                    || l.starts_with("551 ");
                acc.push(l);
                if done {
                    return Ok(());
                }
            } else {
                line.push(b);
            }
        }
    }
}

/// Send raw control commands; returns all reply lines.
pub fn ctrl(cmds: &[String]) -> Result<Vec<String>, String> {
    let mut s = ctrl_connect()?;
    let mut acc = Vec::new();
    for c in cmds {
        write_line(&mut s, c)?;
        read_reply(&mut s, &mut acc)?;
    }
    Ok(acc)
}

pub fn start(country: &str, bridges: bool) -> Result<String, String> {
    if running() {
        return Ok("tor already running".into());
    }
    let bin = tor_bin().ok_or_else(|| "tor not found. Install with: sudo pacman -S tor".to_string())?;
    let use_bridges = if bridges {
        match fetch_bridges() {
            Ok(b) => {
                eprintln!("[ocinf] using {} fresh obfs4 bridges", b.len());
                Some(b)
            }
            Err(e) => {
                eprintln!("[ocinf] bridge fetch failed: {e}");
                None
            }
        }
    } else {
        None
    };
    let rc = write_torrc(country, use_bridges.as_deref()).map_err(|e| e.to_string())?;
    let mut cmd = Command::new(&bin);
    cmd.arg("-f")
        .arg(&rc)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }
    let child = cmd.spawn().map_err(|e| format!("spawn tor: {e}"))?;
    let pid = child.id();
    fs::write(pid_path(), pid.to_string()).ok();
    match wait_ready(Duration::from_secs(150)) {
        Ok(ip) => Ok(format!("tor started, circuit IP {ip}")),
        Err(e) => {
            let _ = Command::new("kill").args(["-TERM", &pid.to_string()]).status();
            Err(format!("tor failed to bootstrap: {e} (try `ocinf start --bridges`)"))
        }
    }
}

pub fn wait_ready(max: Duration) -> Result<String, String> {
    let t = Instant::now();
    while t.elapsed() < max {
        if running() {
            if let Some((ip, _, _)) = trace_socks() {
                return Ok(ip);
            }
        }
        sleep_ms(500);
    }
    Err(format!("no circuit after {}s", max.as_secs()))
}

/// Rotate the exit circuit. country: "" = any exit, "XX" = pin to that country.
/// Returns the new IP. Mirrors the original: SETCONF + SIGNAL NEWNYM, then poll
/// cloudflare trace until the IP changes.
pub fn rotate(country: &str) -> Result<String, String> {
    if !running() {
        return Err("tor is not running (ocinf start)".into());
    }
    let old = trace_socks().map(|(ip, _, _)| ip);
    let setconf = if country.is_empty() {
        "SETCONF ExitNodes StrictNodes".to_string()
    } else {
        format!("SETCONF ExitNodes={{{}}} StrictNodes=1", country.to_lowercase())
    };
    let replies = ctrl(&[setconf, "SIGNAL NEWNYM".to_string()])?;
    let oks = replies.iter().filter(|l| l.starts_with("250")).count();
    if oks < 2 {
        return Err(format!("tor refused the new circuit request: {replies:?}"));
    }
    crate::bridge::close_all(); // force clients onto fresh circuits
    let t = Instant::now();
    while t.elapsed() < Duration::from_secs(30) {
        sleep_ms(700);
        if let Some((ip, _, _)) = trace_socks() {
            if old.as_deref() != Some(ip.as_str()) {
                return Ok(ip);
            }
        }
    }
    Err("tor did not produce a new circuit IP within 30s".into())
}

pub fn stop() -> Result<(), String> {
    let rc = torrc_path();
    if let Ok(pid) = fs::read_to_string(pid_path()) {
        let _ = Command::new("kill")
            .args(["-TERM", pid.trim()])
            .status();
    }
    let _ = Command::new("pkill")
        .args(["-f", &format!("tor -f {}", rc.display())])
        .status();
    fs::remove_file(pid_path()).ok();
    Ok(())
}