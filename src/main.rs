//! ocinf - native Linux port of randomguy's opencode-infinite usage-reset tool.
//! Rotates the source IP (Tor / Cloudflare WARP / free proxies) so opencode's
//! gateway sees a fresh identity, then proves the free-tier model answers again.

mod authswap;
mod bridge;
mod config;
mod gui;
mod oc;
mod proxy;
mod shell;
mod socks;
mod tor;
mod warp;

use std::io::Write;
use std::process::ExitCode;

use config::Config;

const USAGE: &str = "\
ocinf - opencode usage reset, native Linux (port of randomguy's opencode-infinite)

USAGE
  ocinf                     interactive menu (the 'button')
  ocinf status              mode, backend state, current IP through the proxy
  ocinf mode <M> [flags]    M = WARP | TOR | PROXY | NONE
      --country CC          pin exit country (tor ExitNodes / warp loc retries)
      --auto                auto-rotate on limit errors
      --model M             free model for probes (default opencode/deepseek-v4.1-flash-free)
  ocinf start [--bridges]   start tor (or verify WARP) for the current mode
  ocinf stop                stop tor we started
  ocinf reset [--auth] [--retries N] [--session ID]   THE BUTTON: rotate IP until the free model answers
      --auth                also backup+delete ~/.local/share/opencode/auth.json
      --retries N           rotations to try before giving up (default 5)
      --session ID          also rekey that session (new quota key, full history kept)
  ocinf probe [--model M]   pong-test the free model through the current proxy
  ocinf run [--auto] [--] [opencode args...]   opencode through the proxy (--auto rekeys+rotates on limit)
  ocinf exec [--auto] [--] [args...] interactive opencode (TUI); --auto rekeys+rotates+continues on limit
  ocinf rekey <session>     mint a new id for a session in the DB (fresh quota key, history kept)
      --rollback <new-id>   undo a rekey (back to the old id and fork lineage)
  ocinf clone <session>     copy a session's context into a fresh session (export, re-id, import)
  ocinf proxy auto|set URL|list    manage PROXY-mode proxies
  ocinf auth status|backup|restore             auth.json swap
  ocinf gui [--port N] [--no-open]   amber terminal dashboard: exit IP, fix session, live log
  ocinf warp hint           how to install warp-cli on Arch
";

fn main() -> ExitCode {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let code = match argv.first().map(|s| s.as_str()) {
        None => menu(),
        Some("-h") | Some("--help") | Some("help") => {
            print!("{USAGE}");
            0
        }
        Some("status") => cmd_status(),
        Some("mode") => cmd_mode(&argv[1..]),
        Some("start") => cmd_start(&argv[1..]),
        Some("stop") => cmd_stop(),
        Some("reset") => cmd_reset(&argv[1..]),
        Some("probe") => cmd_probe(&argv[1..]),
        Some("run") => cmd_run(&argv[1..]),
        Some("exec") => cmd_exec(&argv[1..]),
        Some("rekey") => cmd_rekey(&argv[1..]),
        Some("clone") => cmd_clone(&argv[1..]),
        Some("proxy") => cmd_proxy(&argv[1..]),
        Some("auth") => cmd_auth(&argv[1..]),
        Some("warp") => cmd_warp(&argv[1..]),
        Some("gui") => cmd_gui(&argv[1..]),
        Some(other) => {
            eprintln!("unknown command: {other}\n");
            eprint!("{USAGE}");
            2
        }
    };
    ExitCode::from(code as u8)
}

// --- helpers ---

fn parse_flags(args: &[String]) -> (String, String, Option<bool>, Option<String>, Vec<String>) {
    // returns (mode, country, auto, model, positional)
    let mut mode = String::new();
    let mut country = String::new();
    let mut auto: Option<bool> = None;
    let mut model: Option<String> = None;
    let mut pos = Vec::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--country" => {
                i += 1;
                if i < args.len() {
                    country = args[i].to_uppercase();
                }
            }
            "--auto" => auto = Some(true),
            "--no-auto" => auto = Some(false),
            "--model" => {
                i += 1;
                if i < args.len() {
                    model = Some(args[i].clone());
                }
            }
            a if a.starts_with('-') => {}
            _ => pos.push(args[i].clone()),
        }
        i += 1;
    }
    if !pos.is_empty() {
        mode = pos.remove(0);
    }
    (mode, country, auto, model, pos)
}

fn ensure_backend(cfg: &mut Config, bridges: bool) -> Result<String, String> {
    match cfg.mode.as_str() {
        "TOR" => {
            if !tor::running() {
                print!("[ocinf] starting tor...");
                std::io::stdout().flush().ok();
                let msg = tor::start(&cfg.country, bridges)?;
                println!("\r{msg}          ");
            }
            oc::ensure_bridge();
            Ok("tor ready".into())
        }
        "WARP" => warp::ensure().map(|(ip, loc)| format!("warp ready: {ip} ({loc})")),
        "PROXY" => {
            if cfg.proxy.trim().is_empty() {
                let (url, _) = proxy::pick_auto(&cfg.custom)
                    .ok_or_else(|| "no working free proxy found; try `ocinf proxy auto`".to_string())?;
                cfg.proxy = url.clone();
                let _ = config::save(cfg);
            }
            Ok(format!("proxy {}", cfg.proxy))
        }
        _ => Ok("direct connection (NONE)".into()),
    }
}

// --- commands ---

fn cmd_status() -> i32 {
    let cfg = config::load();
    println!("mode:     {}", cfg.mode);
    println!("country:  {}", if cfg.country.is_empty() { "-" } else { &cfg.country });
    println!("auto:     {}", cfg.auto);
    println!("model:    {}", cfg.model);
    match cfg.mode.as_str() {
        "TOR" => {
            println!("tor:      {}", if tor::running() { "running" } else { "NOT running (ocinf start)" });
            let bridge_up = std::net::TcpStream::connect(("127.0.0.1", tor::BRIDGE_PORT)).is_ok();
            println!("bridge:   {} (127.0.0.1:{})", if bridge_up { "up" } else { "down (starts with ocinf run/reset)" }, tor::BRIDGE_PORT);
        }
        "WARP" => {
            match warp::find() {
                Some(p) => println!("warp-cli: {}", p.display()),
                None => println!("warp-cli: NOT FOUND - {}", warp::not_installed_msg().lines().next().unwrap_or("")),
            }
        }
        "PROXY" => println!("proxy:    {}", if cfg.proxy.is_empty() { "(none picked)" } else { &cfg.proxy }),
        _ => println!("proxy:    (direct)"),
    }
    print!("current IP through path: ");
    std::io::stdout().flush().ok();
    match oc::current_ip(&cfg) {
        Some((ip, loc)) => println!("{ip} ({loc})"),
        None => println!("unreachable / not connected"),
    }
    let (has_auth, backups) = authswap::status();
    println!("auth.json: {}", if has_auth { "present" } else { "absent" });
    if !backups.is_empty() {
        println!("auth backups: {}", backups.join(", "));
    }
    0
}

fn cmd_mode(args: &[String]) -> i32 {
    let (mode, country, auto, model, _) = parse_flags(args);
    let mut cfg = config::load();
    if !mode.is_empty() {
        let m = mode.to_uppercase();
        if !["WARP", "TOR", "PROXY", "NONE"].contains(&m.as_str()) {
            eprintln!("mode must be WARP, TOR, PROXY or NONE");
            return 2;
        }
        if m == "WARP" && warp::find().is_none() {
            eprintln!("warning: {}", warp::not_installed_msg());
        }
        cfg.mode = m;
    }
    if args.iter().any(|a| a == "--country") {
        if country.is_empty() {
            cfg.country = String::new(); // clear the pin
        } else if country.len() == 2 && country.chars().all(|c| c.is_ascii_alphabetic()) {
            cfg.country = country;
        } else {
            eprintln!("--country must be a two-letter code like US or DE (pass \"\" to clear)");
            return 2;
        }
    }
    if let Some(a) = auto {
        cfg.auto = a;
    }
    if let Some(m) = model {
        cfg.model = m;
    }
    if let Err(e) = config::save(&cfg) {
        eprintln!("save config failed: {e}");
        return 1;
    }
    println!("mode={} country={} auto={} model={}", cfg.mode, cfg.country, cfg.auto, cfg.model);
    0
}

fn cmd_start(args: &[String]) -> i32 {
    let mut cfg = config::load();
    let bridges = args.iter().any(|a| a == "--bridges");
    match ensure_backend(&mut cfg, bridges) {
        Ok(msg) => {
            println!("[ocinf] {msg}");
            0
        }
        Err(e) => {
            eprintln!("[ocinf] start failed: {e}");
            1
        }
    }
}

fn cmd_stop() -> i32 {
    match tor::stop() {
        Ok(()) => {
            println!("[ocinf] tor stopped");
            0
        }
        Err(e) => {
            eprintln!("[ocinf] stop: {e}");
            1
        }
    }
}

fn cmd_reset(args: &[String]) -> i32 {
    let mut cfg = config::load();
    if let Some(i) = args.iter().position(|a| a == "--country") {
        if let Some(c) = args.get(i + 1) {
            let c = c.to_uppercase();
            if c.len() == 2 {
                cfg.country = c;
            }
        }
    }
    let do_auth = args.iter().any(|a| a == "--auth");
    let rekey_target = args
        .iter()
        .position(|a| a == "--session")
        .and_then(|i| args.get(i + 1))
        .cloned();

    println!("[ocinf] mode={}, model={}", cfg.mode, cfg.model);
    let backend = match ensure_backend(&mut cfg, false) {
        Ok(m) => {
            println!("[ocinf] backend: {m}");
            true
        }
        Err(e) => {
            eprintln!("[ocinf] backend failed: {e}");
            false
        }
    };
    if !backend {
        return 1;
    }

    if do_auth {
        match authswap::backup() {
            Ok(msg) => println!("[ocinf] auth swap: {msg}"),
            Err(e) => println!("[ocinf] auth swap skipped: {e}"),
        }
    }

    // Rotate until the free model answers. Some Tor exits are already flagged by
    // the gateway, so one rotation is not enough for a 100% guarantee; retry up
    // to `--retries N` times (default 5 -> ~99%+ success with a ~40% flag rate).
    let retries: usize = args
        .iter()
        .position(|a| a == "--retries")
        .and_then(|i| args.get(i + 1))
        .and_then(|s| s.parse().ok())
        .unwrap_or(5);
    let retries = retries.max(1);

    let mut old = oc::current_ip(&cfg);
    println!(
        "[ocinf] IP before: {}",
        old.as_ref().map(|(ip, loc)| format!("{ip} ({loc})")).unwrap_or_else(|| "unknown".into())
    );

    let mut probe = oc::Probe::Failed("not run".into());
    let mut changed = false;
    let mut new_ip = None;
    let mut attempt = 0usize;
    for attempt_i in 1..=retries {
        attempt = attempt_i;
        match oc::rotate_ip(&cfg) {
            Ok(msg) => println!("[ocinf] attempt {attempt}/{retries}: {msg}"),
            Err(e) => eprintln!("[ocinf] attempt {attempt}/{retries}: rotation failed: {e}"),
        }
        let ip = oc::current_ip(&cfg);
        changed = match (&old, &ip) {
            (Some(a), Some(b)) => a.0 != b.0,
            _ => false,
        };
        println!(
            "[ocinf] IP now: {}",
            ip.as_ref().map(|(ip2, loc)| format!("{ip2} ({loc})")).unwrap_or_else(|| "unknown".into())
        );
        println!("[ocinf] probing free model {}...", cfg.model);
        probe = oc::probe(&cfg, &cfg.model);
        match &probe {
            oc::Probe::Ok => println!("[ocinf] probe: pong - free quota answers on this IP"),
            oc::Probe::Limit => println!("[ocinf] probe: LIMIT - this exit is flagged, rotating again..."),
            oc::Probe::Failed(t) => println!("[ocinf] probe: failed: {t}"),
        }
        if probe == oc::Probe::Ok {
            new_ip = ip;
            break;
        }
        old = ip.clone();
        new_ip = ip;
        shell::sleep_ms(1500);
    }

    println!();
    if probe == oc::Probe::Ok {
        let ipstr = new_ip.map(|(ip, _)| ip).unwrap_or_default();
        if changed {
            println!("USAGE RESET OK - new IP {ipstr}, free model {} answers.", cfg.model);
        } else {
            println!("USAGE RESET OK - IP unchanged but free model {} answers (quota window refreshed).", cfg.model);
        }
        if let Some(src) = rekey_target {
            match oc::rekey_session(&src) {
                Ok(r) => {
                    println!(
                        "SESSION REKEYED {} -> {}{} ({} messages kept).",
                        r.old,
                        r.new,
                        if r.fork_cleared {
                            " (fork link cleared)"
                        } else {
                            ""
                        },
                        r.messages
                    );
                    println!("Reopen the session list and pick the same title under its new id.");
                }
                Err(e) => {
                    eprintln!("[ocinf] session rekey failed: {e}");
                    return 1;
                }
            }
        }
        0
    } else {
        println!(
            "USAGE RESET FAILED after {attempt}/{retries} attempts - last probe: {probe:?}"
        );
        1
    }
}

fn cmd_probe(args: &[String]) -> i32 {
    let mut cfg = config::load();
    let (_, _, _, model, _) = parse_flags(args);
    if let Some(m) = model {
        cfg.model = m;
    }
    if cfg.mode == "TOR" && !tor::running() {
        eprintln!("[ocinf] tor not running; starting...");
        if let Err(e) = ensure_backend(&mut cfg, false) {
            eprintln!("[ocinf] {e}");
            return 1;
        }
    }
    if cfg.mode == "TOR" {
        oc::ensure_bridge();
    }
    match oc::probe(&cfg, &cfg.model) {
        oc::Probe::Ok => {
            println!("pong - {} answers through {}", cfg.model, cfg.mode);
            0
        }
        oc::Probe::Limit => {
            println!("LIMIT - {} hit the free usage limit through {}", cfg.model, cfg.mode);
            1
        }
        oc::Probe::Failed(t) => {
            println!("FAILED: {t}");
            2
        }
    }
}

fn cmd_run(args: &[String]) -> i32 {
    let mut cfg = config::load();
    let auto = cfg.auto || args.iter().any(|a| a == "--auto");
    let sep = args.iter().position(|a| a == "--");
    let (flags, opencode_args): (Vec<String>, Vec<String>) = match sep {
        Some(i) => (args[..i].to_vec(), args[i + 1..].to_vec()),
        None => (args.to_vec(), Vec::new()),
    };
    let (_, _, _, model, _extra) = parse_flags(&flags);
    if let Some(m) = model {
        cfg.model = m;
    }
    let mut args = opencode_args;
    if args.is_empty() {
        args = vec!["-m".into(), cfg.model.clone(), "Reply with exactly the word: pong".into()];
    }
    if !auto {
        println!("[ocinf] note: run with --auto to rotate the IP automatically on limit errors");
    }
    oc::run_cmd(&mut cfg, &args, auto)
}

fn cmd_exec(args: &[String]) -> i32 {
    let mut cfg = config::load();
    if cfg.mode == "TOR" {
        if let Err(e) = ensure_backend(&mut cfg, false) {
            eprintln!("[ocinf] {e}");
            return 1;
        }
    }
    let auto = args.iter().any(|a| a == "--auto");
    let sep = args.iter().position(|a| a == "--");
    let mut oargs: Vec<String> = match sep {
        Some(i) => args[i + 1..].to_vec(),
        None => args.iter().filter(|a| a.as_str() != "--auto").cloned().collect(),
    };
    if oargs.is_empty() {
        // bare TUI through the private server so proxy env applies
        oargs = vec!["--standalone".into()];
    }
    let mut attempt = 0u32;
    loop {
        let env = oc::env_for(&cfg);
        let mut cmd = std::process::Command::new("opencode");
        cmd.args(&oargs).envs(crate::shell::env_pairs(&env));
        let code = match cmd.status() {
            Ok(st) => st.code().unwrap_or(1),
            Err(e) => {
                eprintln!("[ocinf] failed to spawn opencode: {e}");
                return 127;
            }
        };
        if !auto {
            return code;
        }
        // probe the current path; if limited, rotate and continue the session
        let probe = oc::probe(&cfg, &cfg.model);
        match probe {
            oc::Probe::Ok => return code,
            oc::Probe::Limit => {
                attempt += 1;
                if attempt >= 8 {
                    eprintln!("[ocinf] auto-continue gave up after {attempt} attempts");
                    return code;
                }
                // fresh quota key for the session that just hit the limit
                if let Some(id) = oc::latest_session_id() {
                    match oc::rekey_session(&id) {
                        Ok(r) => eprintln!(
                            "[ocinf] session rekeyed {} -> {}{}",
                            r.old,
                            r.new,
                            if r.fork_cleared {
                                " (fork link cleared)"
                            } else {
                                ""
                            }
                        ),
                        Err(e) => eprintln!("[ocinf] session rekey skipped: {e}"),
                    }
                }
                eprintln!("[ocinf] usage limit hit - rotating IP (attempt {attempt}/8)...");
                match oc::rotate_ip(&mut cfg) {
                    Ok(msg) => eprintln!("[ocinf] {msg}"),
                    Err(e) => {
                        eprintln!("[ocinf] rotation failed: {e}");
                        return code;
                    }
                }
                // continue the same session on the new exit
                if !oargs.iter().any(|a| a == "--continue" || a == "-c") {
                    oargs.push("--continue".to_string());
                    eprintln!("[ocinf] continuing session context on the new exit");
                }
                std::thread::sleep(std::time::Duration::from_secs(3));
            }
            oc::Probe::Failed(t) => {
                eprintln!("[ocinf] probe failed: {t}");
                return code;
            }
        }
    }
}

fn cmd_rekey(args: &[String]) -> i32 {
    if let Some(i) = args.iter().position(|a| a == "--rollback") {
        let Some(id) = args.get(i + 1) else {
            eprintln!("usage: ocinf rekey --rollback <new-session-id>");
            return 2;
        };
        return match oc::rollback_rekey(id) {
            Ok(msg) => {
                println!("{msg}");
                0
            }
            Err(e) => {
                eprintln!("rekey rollback failed: {e}");
                1
            }
        };
    }
    let Some(src) = args.iter().find(|a| !a.starts_with('-')) else {
        eprintln!("usage: ocinf rekey <session-id> [--rollback <new-session-id>]");
        return 2;
    };
    match oc::rekey_session(src) {
        Ok(r) => {
            println!("{}", r.new);
            eprintln!(
                "[ocinf] rekeyed {} -> {}{} ({} messages kept)",
                r.old,
                r.new,
                if r.fork_cleared {
                    " (fork link cleared)"
                } else {
                    ""
                },
                r.messages
            );
            eprintln!("[ocinf] reopen the session list and pick it under the new id; undo with `ocinf rekey --rollback {}`", r.new);
            0
        }
        Err(e) => {
            eprintln!("rekey failed: {e}");
            1
        }
    }
}

fn cmd_clone(args: &[String]) -> i32 {
    let src = match args.iter().find(|a| !a.starts_with('-')) {
        Some(s) => s.clone(),
        None => {
            eprintln!("usage: ocinf clone <session-id>");
            return 2;
        }
    };
    match oc::clone_session(&src) {
        Ok(new_id) => {
            println!("{new_id}");
            0
        }
        Err(e) => {
            eprintln!("clone failed: {e}");
            1
        }
    }
}

fn cmd_proxy(args: &[String]) -> i32 {
    let mut cfg = config::load();
    match args.first().map(|s| s.as_str()) {
        Some("set") => match args.get(1).and_then(|u| proxy::validate(u)) {
            Some(u) => {
                cfg.proxy = u.clone();
                cfg.mode = "PROXY".into();
                let _ = config::save(&cfg);
                println!("proxy set to {u} (mode=PROXY)");
                0
            }
            None => {
                eprintln!("usage: ocinf proxy set http://host:port");
                2
            }
        },
        Some("auto") => {
            print!("[ocinf] fetching free proxies...");
            std::io::stdout().flush().ok();
            match proxy::pick_auto(&cfg.custom) {
                Some((url, msg)) => {
                    cfg.proxy = url.clone();
                    cfg.mode = "PROXY".into();
                    let _ = config::save(&cfg);
                    println!("\r[ocinf] picked {url} ({msg})");
                    0
                }
                None => {
                    println!("\r[ocinf] no working proxy found; try again or `ocinf proxy set URL`");
                    1
                }
            }
        }
        Some("list") => {
            let list = proxy::fetch_free();
            for p in &list {
                println!("{p}");
            }
            println!("({} free proxies fetched, shuffled)", list.len());
            0
        }
        _ => {
            println!("current: {}", if cfg.proxy.is_empty() { "(none)" } else { &cfg.proxy });
            let cj = cfg.custom.join(", ");
            println!("custom:  {}", if cfg.custom.is_empty() { "(none)" } else { cj.as_str() });
            println!("usage: ocinf proxy auto | set URL | list");
            0
        }
    }
}

fn cmd_auth(args: &[String]) -> i32 {
    match args.first().map(|s| s.as_str()) {
        Some("backup") => match authswap::backup() {
            Ok(m) => {
                println!("[ocinf] {m}");
                0
            }
            Err(e) => {
                println!("[ocinf] {e}");
                1
            }
        },
        Some("restore") => match authswap::restore() {
            Ok(m) => {
                println!("[ocinf] {m}");
                0
            }
            Err(e) => {
                eprintln!("[ocinf] {e}");
                1
            }
        },
        _ => {
            let (has, backups) = authswap::status();
            println!("auth.json: {}", if has { "present" } else { "absent" });
            let bj = backups.join(", ");
            println!("backups:   {}", if backups.is_empty() { "(none)" } else { bj.as_str() });
            println!("path:      {}", authswap::auth_path().display());
            0
        }
    }
}

fn cmd_gui(args: &[String]) -> i32 {
    let mut port = None;
    let mut open = true;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--port" => {
                i += 1;
                if i < args.len() {
                    port = args[i].parse().ok();
                }
            }
            "--no-open" => open = false,
            _ => {}
        }
        i += 1;
    }
    gui::run(port, open)
}

fn cmd_warp(args: &[String]) -> i32 {
    if args.first().map(|s| s.as_str()) == Some("hint") || warp::find().is_none() {
        println!("{}", warp::not_installed_msg());
        return if warp::find().is_some() { 0 } else { 1 };
    }
    match warp::ensure() {
        Ok((ip, loc)) => {
            println!("[ocinf] WARP active: {ip} ({loc})");
            0
        }
        Err(e) => {
            eprintln!("[ocinf] {e}");
            1
        }
    }
}

// --- interactive menu ---

fn menu() -> i32 {
    let mut cfg = config::load();
    if cfg.mode == "TOR" && tor::running() {
        oc::ensure_bridge();
    }
    println!("ocinf - opencode usage reset (native Linux port of randomguy's opencode-infinite)");
    println!("commands: status | reset [--auth] [--session ID] | rekey <session> | probe | run [args]");
    println!("          mode <WARP|TOR|PROXY|NONE> [--country CC] | start | stop | proxy auto | auth backup|restore | help | quit");
    loop {
        print!("\nocinf({})> ", cfg.mode);
        std::io::stdout().flush().ok();
        let mut line = String::new();
        match std::io::stdin().read_line(&mut line) {
            Ok(0) => break,
            Ok(_) => {}
            Err(_) => break,
        }
        let mut parts: Vec<String> = line.split_whitespace().map(|s| s.to_string()).collect();
        if parts.is_empty() {
            continue;
        }
        let cmd = parts.remove(0);
        let code = match cmd.as_str() {
            "q" | "quit" | "exit" => break,
            "h" | "help" | "?" => {
                print!("{USAGE}");
                0
            }
            "s" | "status" => cmd_status(),
            "r" | "reset" => {
                let args: Vec<String> = parts.clone();
                cmd_reset(&args)
            }
            "p" | "probe" => {
                let args: Vec<String> = parts.clone();
                cmd_probe(&args)
            }
            "rekey" => {
                let args: Vec<String> = parts.clone();
                cmd_rekey(&args)
            }
            "run" => {
                let mut a: Vec<String> = Vec::new();
                if parts.first().map(|p| p == "--auto").unwrap_or(false) {
                    a.push("--auto".into());
                    parts.remove(0);
                }
                if !parts.is_empty() {
                    a.push("--".into());
                    a.extend(parts);
                }
                cmd_run(&a)
            }
            "m" | "mode" => {
                let args: Vec<String> = parts.clone();
                cmd_mode(&args);
                cfg = config::load();
                0
            }
            "st" | "start" => cmd_start(&[]),
            "sp" | "stop" => cmd_stop(),
            "auth" => cmd_auth(&parts),
            "proxy" => cmd_proxy(&parts),
            "g" | "gui" => {
                gui::run(None, true);
                cfg = config::load();
                0
            }
            other => {
                eprintln!("unknown: {other} (try help)");
                2
            }
        };
        let _ = code;
    }
    println!("bye");
    0
}

