//! Cloudflare WARP driver - faithful port of the original's warp-cli flow.
//! The WARP client's own proxy mode listens on 127.0.0.1:40000; rotation =
//! disconnect -> registration delete -> registration new -> reconnect, which
//! yields a fresh anonymous WARP identity (and thus fresh egress).

use std::path::PathBuf;
use std::time::Duration;

use crate::shell::{run, sleep_ms, which, Out};
use crate::tor::{parse_trace, TRACE_URL};

pub const WARP_PROXY: &str = "http://127.0.0.1:40000";
pub const WARP_PROXY_PORT: &str = "40000";

pub fn find() -> Option<PathBuf> {
    if let Some(p) = which("warp-cli") {
        return Some(p);
    }
    for p in [
        "/usr/bin/warp-cli",
        "/usr/local/bin/warp-cli",
        "/opt/cloudflare-warp/bin/warp-cli",
    ] {
        let pb = PathBuf::from(p);
        if pb.is_file() {
            return Some(pb);
        }
    }
    None
}

pub fn not_installed_msg() -> String {
    "warp-cli not found. Install Cloudflare WARP (one-time, needs your sudo password):\n\
     \n\
     \x20   yay -S cloudflare-warp\n\
     \n\
     Then:  ocinf mode warp && ocinf start\n\
     TOR mode works right now with zero setup (tor is already installed)."
        .to_string()
}

fn cli(exe: &PathBuf, args: &[&str]) -> Out {
    let mut full: Vec<&str> = vec!["--accept-tos"];
    full.extend_from_slice(args);
    run(
        exe.to_str().unwrap_or("warp-cli"),
        &full,
        Duration::from_secs(30),
        &[],
    )
}

/// Trace through the WARP proxy; requires warp=on (like the original's Kv()).
pub fn trace_via_proxy() -> Option<(String, String, bool)> {
    let o = crate::shell::curl(
        &["-s", "-m", "6", "-x", WARP_PROXY, TRACE_URL],
        Duration::from_secs(8),
    );
    let t = parse_trace(&o)?;
    if t.2 {
        Some(t)
    } else {
        None
    }
}

/// Port of Jv(): make sure WARP is connected in proxy mode and answer with the IP.
pub fn ensure() -> Result<(String, String), String> {
    let exe = find().ok_or_else(not_installed_msg)?;
    // Wait for the warp service to answer status.
    let mut up = false;
    for _ in 0..20 {
        if cli(&exe, &["status"]).ok {
            up = true;
            break;
        }
        sleep_ms(1000);
    }
    if !up {
        return Err(
            "warp-cli status failed. Is the warp service running? Try: systemctl --user start warp-svc \
             or: sudo systemctl start warp-svc"
                .to_string(),
        );
    }
    if !cli(&exe, &["registration", "show"]).ok {
        let r = cli(&exe, &["registration", "new"]);
        if !r.ok {
            sleep_ms(2000);
            let r2 = cli(&exe, &["registration", "new"]);
            if !r2.ok {
                return Err(
                    "Could not create a WARP registration. Try: warp-cli registration delete / new"
                        .to_string(),
                );
            }
        }
    }
    let _ = cli(&exe, &["mode", "proxy"]);
    let _ = cli(&exe, &["proxy", "port", WARP_PROXY_PORT]);
    let mut r = cli(&exe, &["connect"]);
    if !r.ok {
        let txt = r.text().to_lowercase();
        if txt.contains("registration") || txt.contains("not registered") {
            let i = cli(&exe, &["registration", "new"]);
            if i.ok {
                r = cli(&exe, &["connect"]);
            } else {
                return Err("Could not create a WARP registration.".to_string());
            }
        }
    }
    if !r.ok {
        return Err(format!("warp-cli connect failed: {}", r.tail(3)));
    }
    for _ in 0..75 {
        if let Some((ip, loc, _)) = trace_via_proxy() {
            return Ok((ip, loc));
        }
        sleep_ms(400);
    }
    Err("WARP does not answer on 127.0.0.1:40000.".to_string())
}

/// Port of Xv()+Yv(): rotate to a new WARP registration; if country is set,
/// retry up to 8 times until loc= matches.
pub fn rotate(country: &str) -> Result<(String, String, u32), String> {
    let exe = find().ok_or_else(not_installed_msg)?;
    let tries = if country.is_empty() { 1 } else { 8 };
    let mut last_err = String::new();
    for attempt in 1..=tries {
        let _ = cli(&exe, &["disconnect"]);
        let _ = cli(&exe, &["registration", "delete"]);
        for _ in 0..15 {
            if !cli(&exe, &["registration", "show"]).ok {
                break;
            }
            sleep_ms(300);
        }
        let mut n = cli(&exe, &["registration", "new"]);
        if !n.ok {
            sleep_ms(2000);
            n = cli(&exe, &["registration", "new"]);
            if !n.ok {
                last_err = "Could not create a WARP registration.".into();
                continue;
            }
        }
        match ensure() {
            Ok((ip, loc)) => {
                if country.is_empty() || loc.to_uppercase() == country {
                    return Ok((ip, loc, attempt));
                }
                last_err = format!("exit is {loc}, wanted {country}");
            }
            Err(e) => last_err = e,
        }
    }
    Err(format!(
        "No {country} exit after {tries} tries ({last_err})"
    ))
}