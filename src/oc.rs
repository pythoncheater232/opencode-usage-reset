//! opencode integration: proxy env injection, free-model probe (port of ky()),
//! and `run` with auto-rotation on limit errors.

use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};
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
    /// `n` uniform base62 chars.
    fn base62(&mut self, n: usize) -> String {
        const ALPHA: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
        let mut s = String::with_capacity(n);
        while s.len() < n {
            let b = self.byte();
            if b >= 248 {
                continue;
            }
            s.push(ALPHA[(b % 62) as usize] as char);
        }
        s
    }
    /// Session/message ids as opencode mints them: 12 lowercase hex digits
    /// derived from the creation time (low 12 bits 0xffe for `ses_`, 0x001 for
    /// `msg_`) followed by 14 base62 chars. Other prefixes keep prefix + 26
    /// base62 chars.
    fn token(&mut self, prefix: &str, now_ms: u64) -> String {
        const M36: u64 = (1u64 << 36) - 1;
        let t = now_ms & M36;
        let hexpart = match prefix {
            "ses_" => {
                let inv = (1u64 << 36).wrapping_sub(t) & M36;
                (inv << 12) | 0xffe
            }
            "msg_" => (t << 12) | 0x001,
            _ => return format!("{prefix}{}", self.base62(26)),
        };
        format!("{prefix}{hexpart:012x}{}", self.base62(14))
    }
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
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
    let base_ms = now_ms();
    for (i, t) in toks.iter().enumerate() {
        let cut = t.find('_').map(|i| i + 1).unwrap_or(0);
        let prefix = &t[..cut];
        let fresh = rng.token(prefix, base_ms + i as u64);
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

// --- session rekey -----------------------------------------------------------
//
// opencode sends free-model traffic with the session id in the
// x-opencode-session / x-session-affinity headers (a fork session sends its
// parent's id). The gateway keeps a per-key usage budget next to the per-IP
// one and answers 429 once either is spent. Rekeying a session in place moves
// it to a fresh key while keeping the full history: opencode re-reads the
// session row from SQLite on every run.

pub struct Rekey {
    pub old: String,
    pub new: String,
    pub title: String,
    pub fork_cleared: bool,
    pub messages: u64,
}

pub fn db_path() -> PathBuf {
    let base = std::env::var("XDG_DATA_HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|_| config::home().join(".local").join("share"));
    base.join("opencode").join("opencode.db")
}

fn valid_sid(s: &str) -> bool {
    s.starts_with("ses_")
        && (8..=96).contains(&s.len())
        && s[4..].chars().all(|c| c.is_ascii_alphanumeric())
}

fn sql_lit(s: &str) -> String {
    format!("'{}'", s.replace('\'', "''"))
}

fn sql_ident(s: &str) -> String {
    format!("\"{}\"", s.replace('"', "\"\""))
}

fn sqlite(db: &Path, sql: &str) -> crate::shell::Out {
    let db_s = db.to_string_lossy().to_string();
    crate::shell::run(
        "sqlite3",
        &["-bail", "-batch", "-cmd", ".timeout 15000", db_s.as_str(), sql],
        Duration::from_secs(60),
        &[],
    )
}

fn sqlite_rows(db: &Path, sql: &str) -> Result<Vec<String>, String> {
    let o = sqlite(db, sql);
    if !o.ok {
        return Err(format!("sqlite3: {}", out_tail(&o.text())));
    }
    Ok(o.stdout
        .lines()
        .map(|l| l.trim().to_string())
        .filter(|l| !l.is_empty())
        .collect())
}

fn scalar(db: &Path, sql: &str) -> Result<i64, String> {
    Ok(sqlite_rows(db, sql)?
        .first()
        .and_then(|s| s.parse::<i64>().ok())
        .unwrap_or(0))
}

/// Count rows whose value equals `id` in a table; 0 when the table or column
/// does not exist (old DB schemas lack some of them).
fn count_in(db: &Path, table: &str, col: &str, id: &str) -> i64 {
    let sql = format!(
        "SELECT count(*) FROM {} WHERE {} = {};",
        sql_ident(table),
        sql_ident(col),
        sql_lit(id)
    );
    scalar(db, &sql).unwrap_or(0)
}

/// UPDATE statements that replace every exact occurrence of `from` with `to`
/// across every table and column in the DB (session_v2.id, session_message.
/// session_id, event_sequence.aggregate_id, instruction_state, legacy tables,
/// ...).
fn swap_statements(db: &Path, from: &str, to: &str) -> Result<Vec<String>, String> {
    let tables = sqlite_rows(
        db,
        "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name;",
    )?;
    let mut out = Vec::new();
    for t in &tables {
        let info = sqlite_rows(db, &format!("PRAGMA table_info({});", sql_ident(t)))?;
        for line in info {
            let Some(col) = line.split('|').nth(1) else {
                continue;
            };
            if col.is_empty() {
                continue;
            }
            out.push(format!(
                "UPDATE {} SET {} = {} WHERE {} = {};",
                sql_ident(t),
                sql_ident(col),
                sql_lit(to),
                sql_ident(col),
                sql_lit(from)
            ));
        }
    }
    Ok(out)
}

/// Run one transaction: `pre`, then the full id swap, then `post`. sqlite3
/// `-bail` stops at the first error and leaving the script before COMMIT rolls
/// the transaction back, so the DB is either fully rewritten or untouched.
fn apply_swap(db: &Path, from: &str, to: &str, pre: &[String], post: &[String]) -> Result<(), String> {
    let body = swap_statements(db, from, to)?;
    let mut script = String::from("BEGIN IMMEDIATE;\n");
    for s in pre.iter().chain(body.iter()).chain(post.iter()) {
        script.push_str(s);
        script.push('\n');
    }
    script.push_str("COMMIT;\n");
    let o = sqlite(db, &script);
    if o.ok {
        Ok(())
    } else {
        Err(format!(
            "database update failed (rolled back): {}",
            out_tail(&o.text())
        ))
    }
}

fn fork_restore_sql(where_id: &str, sid_hex: &str, bnd_hex: &str) -> String {
    if sid_hex.is_empty() {
        return String::new();
    }
    let boundary = if bnd_hex.is_empty() {
        "NULL".to_string()
    } else {
        format!("CAST(X'{}' AS TEXT)", bnd_hex)
    };
    format!(
        "UPDATE session_v2 SET fork_session_id = CAST(X'{}' AS TEXT), fork_boundary = {} WHERE id = {};",
        sid_hex,
        boundary,
        sql_lit(where_id)
    )
}

fn manifest_path() -> PathBuf {
    config::state_dir().join("rekeys.jsonl")
}

fn jfield(line: &str, key: &str) -> Option<String> {
    let pat = format!("\"{key}\":\"");
    let i = line.find(&pat)? + pat.len();
    let rest = &line[i..];
    let end = rest.find('"')?;
    Some(rest[..end].to_string())
}

/// Mint a new real-shape session id, rewrite every reference to `old` in the
/// opencode DB, and clear the fork link so the gateway header uses the new id.
/// Returns the new id. Reversible with `rollback_rekey`.
pub fn rekey_session(old: &str) -> Result<Rekey, String> {
    let old = old.trim();
    if !valid_sid(old) {
        return Err("not a session id (expected ses_...)".into());
    }
    let db = db_path();
    if !db.is_file() {
        return Err(format!("opencode database not found at {}", db.display()));
    }
    if crate::shell::which("sqlite3").is_none() {
        return Err("sqlite3 binary not found in PATH".into());
    }
    let v2 = count_in(&db, "session_v2", "id", old);
    let legacy = count_in(&db, "session", "id", old);
    if v2 + legacy == 0 {
        return Err(format!("session {old} not found in {}", db.display()));
    }

    // fork lineage: keep it for rollback, then clear it so the header carries
    // the new id instead of the (possibly limited) parent id
    let fork_row = sqlite_rows(
        &db,
        &format!(
            "SELECT hex(coalesce(fork_session_id,'')), hex(coalesce(fork_boundary,'')) FROM session_v2 WHERE id = {};",
            sql_lit(old)
        ),
    )
    .unwrap_or_default()
    .into_iter()
    .next()
    .unwrap_or_default();
    let mut fp = fork_row.split('|');
    let sid_hex = fp.next().unwrap_or("").to_string();
    let bnd_hex = fp.next().unwrap_or("").to_string();
    let fork_cleared = !sid_hex.is_empty();
    let title = sqlite_rows(
        &db,
        &format!(
            "SELECT coalesce(title,'') FROM session_v2 WHERE id = {};",
            sql_lit(old)
        ),
    )
    .unwrap_or_default()
    .into_iter()
    .next()
    .unwrap_or_default();

    let msgs_before = count_in(&db, "session_message", "session_id", old);

    let mut rng = IdRng::new();
    let mut new_id = String::new();
    for _ in 0..8 {
        let cand = rng.token("ses_", now_ms());
        let used = count_in(&db, "session_v2", "id", &cand)
            + count_in(&db, "session", "id", &cand)
            + count_in(&db, "event_sequence", "aggregate_id", &cand);
        if used == 0 {
            new_id = cand;
            break;
        }
        sleep_ms(2);
    }
    if new_id.is_empty() {
        return Err("could not mint a free session id".into());
    }

    let pre = if fork_cleared {
        vec![format!(
            "UPDATE session_v2 SET fork_session_id = NULL, fork_boundary = NULL WHERE id = {};",
            sql_lit(old)
        )]
    } else {
        Vec::new()
    };
    apply_swap(&db, old, &new_id, &pre, &[])?;

    let new_rows =
        count_in(&db, "session_v2", "id", &new_id) + count_in(&db, "session", "id", &new_id);
    let old_rows = count_in(&db, "session_v2", "id", old) + count_in(&db, "session", "id", old);
    let msgs_after = count_in(&db, "session_message", "session_id", &new_id);
    if new_rows == 0 || old_rows != 0 || msgs_after != msgs_before {
        // put everything back the way it was
        let restore = fork_restore_sql(old, &sid_hex, &bnd_hex);
        let post: Vec<String> = if restore.is_empty() {
            Vec::new()
        } else {
            vec![restore]
        };
        let _ = apply_swap(&db, &new_id, old, &[], &post);
        return Err(format!(
            "rekey verification failed and was undone: new_rows={new_rows} old_rows={old_rows} messages {msgs_before}->{msgs_after}"
        ));
    }

    // rollback manifest (one JSON object per line)
    let mp = manifest_path();
    if let Some(dir) = mp.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    let line = format!(
        "{{\"time\":{},\"old\":\"{}\",\"new\":\"{}\",\"fork_session_id_hex\":\"{}\",\"fork_boundary_hex\":\"{}\",\"messages\":{}}}\n",
        now_ms(),
        old,
        new_id,
        sid_hex,
        bnd_hex,
        msgs_after
    );
    if let Ok(mut f) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&mp)
    {
        let _ = f.write_all(line.as_bytes());
    }

    Ok(Rekey {
        old: old.to_string(),
        new: new_id,
        title,
        fork_cleared,
        messages: msgs_after.max(0) as u64,
    })
}

/// Undo a rekey: move the session back to its old id and restore its fork
/// lineage from the manifest.
pub fn rollback_rekey(new_id: &str) -> Result<String, String> {
    let new_id = new_id.trim();
    if !valid_sid(new_id) {
        return Err("not a session id (expected ses_...)".into());
    }
    let db = db_path();
    if !db.is_file() {
        return Err(format!("opencode database not found at {}", db.display()));
    }
    if crate::shell::which("sqlite3").is_none() {
        return Err("sqlite3 binary not found in PATH".into());
    }
    let mp = manifest_path();
    let text = std::fs::read_to_string(&mp)
        .map_err(|e| format!("no rekey manifest {}: {e}", mp.display()))?;
    let needle = format!("\"new\":\"{new_id}\"");
    let Some(rec) = text.lines().rev().find(|l| l.contains(&needle)) else {
        return Err(format!("no rekey record for {new_id} in {}", mp.display()));
    };
    let old = jfield(rec, "old").ok_or("manifest record has no old id")?;
    if !valid_sid(&old) {
        return Err("manifest old id is invalid".into());
    }
    if count_in(&db, "session_v2", "id", &old) + count_in(&db, "session", "id", &old) > 0 {
        return Err(format!("cannot roll back: session {old} already exists"));
    }
    if count_in(&db, "session_v2", "id", new_id) + count_in(&db, "session", "id", new_id) == 0 {
        return Err(format!("session {new_id} not found in the database"));
    }
    let sid_hex = jfield(rec, "fork_session_id_hex").unwrap_or_default();
    let bnd_hex = jfield(rec, "fork_boundary_hex").unwrap_or_default();
    let restore = fork_restore_sql(&old, &sid_hex, &bnd_hex);
    let post: Vec<String> = if restore.is_empty() {
        Vec::new()
    } else {
        vec![restore]
    };
    apply_swap(&db, new_id, &old, &[], &post)?;
    if count_in(&db, "session_v2", "id", &old) + count_in(&db, "session", "id", &old) == 0 {
        return Err("rollback verification failed".into());
    }
    Ok(format!("restored {new_id} -> {old}"))
}

/// Most recently updated non-archived session (what `opencode --continue`
/// picks).
pub fn latest_session_id() -> Option<String> {
    let db = db_path();
    sqlite_rows(
        &db,
        "SELECT id FROM session_v2 WHERE time_archived IS NULL ORDER BY time_updated DESC LIMIT 1;",
    )
    .ok()?
    .into_iter()
    .next()
}

/// Newest session created at or after `ms` (the one a failed fresh run made).
pub fn newest_session_since(ms: u64) -> Option<String> {
    let db = db_path();
    let sql = format!(
        "SELECT id FROM session_v2 WHERE time_created >= {} ORDER BY time_created DESC LIMIT 1;",
        ms.saturating_sub(1500)
    );
    sqlite_rows(&db, &sql).ok()?.into_iter().next()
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

    // Pin `--continue` to an explicit session id: opencode picks the latest
    // session anyway, and knowing the id lets us rekey it after a limit.
    if args.iter().any(|a| a == "--continue" || a == "-c") && session_arg(&args).is_none() {
        if let Some(id) = latest_session_id() {
            args.retain(|a| a != "--continue" && a != "-c");
            args.push("--session".to_string());
            args.push(id);
        }
    }
    let mut target: Option<String> = session_arg(&args).map(|i| args[i].clone());

    let mut attempt = 0u32;
    loop {
        attempt += 1;
        let started_ms = now_ms();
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

        // A limit can be the exit IP or the session key the gateway derives
        // from the session id (and fork parent). Give the session a fresh key
        // first when we can tell which session just failed.
        let failed = target
            .clone()
            .or_else(|| newest_session_since(started_ms));
        match failed.as_deref().map(rekey_session) {
            Some(Ok(r)) => {
                eprintln!(
                    "[ocinf] session rekeyed {} -> {}{}",
                    r.old,
                    r.new,
                    if r.fork_cleared {
                        " (fork link cleared)"
                    } else {
                        ""
                    }
                );
                match session_arg(&args) {
                    Some(i) => args[i] = r.new.clone(),
                    None => {
                        args.retain(|a| a != "--continue" && a != "-c");
                        args.push("--session".to_string());
                        args.push(r.new.clone());
                    }
                }
                target = Some(r.new.clone());
            }
            Some(Err(e)) => eprintln!("[ocinf] session rekey skipped: {e}"),
            None => {}
        }

        eprintln!("[ocinf] free-limit hit - rotating IP (attempt {attempt}/8)...");
        match rotate_ip(cfg) {
            Ok(msg) => eprintln!("[ocinf] {msg}"),
            Err(e) => {
                eprintln!("[ocinf] rotation failed: {e}");
                return code;
            }
        }
        sleep_ms(3000);
    }
}

/// Index of the value following `--session`/`-s` in opencode args.
fn session_arg(args: &[String]) -> Option<usize> {
    for i in 0..args.len().saturating_sub(1) {
        if args[i] == "--session" || args[i] == "-s" {
            return Some(i + 1);
        }
    }
    None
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