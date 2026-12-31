//! Flat JSON config, hand-rolled (no dependencies).
//! Shape mirrors the original tool's infinite.json:
//! { "mode": "TOR", "country": "", "auto": false, "proxy": "", "custom": [], "model": "..." }

use std::fs;
use std::path::PathBuf;

#[derive(Clone, Debug)]
pub struct Config {
    pub mode: String,          // WARP | TOR | PROXY | NONE
    pub country: String,       // "" or two-letter exit country
    pub auto: bool,            // auto-rotate on limit errors
    pub proxy: String,         // chosen proxy URL (PROXY mode)
    pub custom: Vec<String>,   // user proxy list (tried before the free list)
    pub model: String,         // free model used by probe/reset/run
}

impl Default for Config {
    fn default() -> Self {
        Config {
            mode: "TOR".into(),
            country: String::new(),
            auto: false,
            proxy: String::new(),
            custom: Vec::new(),
            model: "opencode/deepseek-v4.1-flash-free".into(),
        }
    }
}

pub fn home() -> PathBuf {
    PathBuf::from(std::env::var("HOME").unwrap_or_else(|_| "/root".into()))
}

pub fn config_path() -> PathBuf {
    let base = std::env::var("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|_| home().join(".config"));
    base.join("opencode-infinite").join("config.json")
}

pub fn state_dir() -> PathBuf {
    let base = std::env::var("XDG_STATE_HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|_| home().join(".local").join("state"));
    base.join("opencode-infinite")
}

// --- minimal flat-JSON readers ---

pub(crate) fn jint(s: &str, key: &str) -> Option<i64> {
    let v = find_value(s, key)?;
    let end = v
        .find(|c: char| !(c.is_ascii_digit() || c == '-'))
        .unwrap_or(v.len());
    v[..end].parse().ok()
}

fn find_value<'a>(s: &'a str, key: &str) -> Option<&'a str> {
    let pat = format!("\"{}\"", key);
    let i = s.find(&pat)? + pat.len();
    let rest = s[i..].trim_start();
    let rest = rest.strip_prefix(':')?.trim_start();
    Some(rest)
}

pub(crate) fn jstr(s: &str, key: &str) -> Option<String> {
    let v = find_value(s, key)?;
    if !v.starts_with('"') {
        return None;
    }
    let mut out = String::new();
    let mut it = v[1..].chars();
    while let Some(c) = it.next() {
        if c == '\\' {
            if let Some(e) = it.next() {
                match e {
                    'n' => out.push('\n'),
                    other => out.push(other),
                }
            }
        } else if c == '"' {
            break;
        } else {
            out.push(c);
        }
    }
    Some(out)
}

pub(crate) fn jbool(s: &str, key: &str) -> Option<bool> {
    // flat JSON only; unused keys fall through to None
    jbool_impl(s, key)
}

fn jbool_impl(s: &str, key: &str) -> Option<bool> {
    let v = find_value(s, key)?;
    if v.starts_with("true") {
        Some(true)
    } else if v.starts_with("false") {
        Some(false)
    } else {
        None
    }
}

fn jarr(s: &str, key: &str) -> Vec<String> {
    let Some(v) = find_value(s, key) else {
        return Vec::new();
    };
    if !v.starts_with('[') {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut depth = 0i32;
    let mut cur = String::new();
    let mut in_str = false;
    for c in v.chars() {
        if in_str {
            if c == '"' {
                in_str = false;
                out.push(cur.clone());
                cur.clear();
            } else {
                cur.push(c);
            }
            continue;
        }
        match c {
            '"' => in_str = true,
            '[' => depth += 1,
            ']' => {
                // depth 1 = closing the array we started on; stop before the
                // rest of the file gets mistaken for elements.
                if depth <= 1 {
                    break;
                }
                depth -= 1;
            }
            _ => {}
        }
    }
    out
}

pub fn load() -> Config {
    let Ok(text) = fs::read_to_string(config_path()) else {
        return Config::default();
    };
    let mut cfg = Config::default();
    if let Some(m) = jstr(&text, "mode") {
        let m = m.to_uppercase();
        if ["WARP", "TOR", "PROXY", "NONE"].contains(&m.as_str()) {
            cfg.mode = m;
        }
    }
    if let Some(c) = jstr(&text, "country") {
        let c = c.to_uppercase();
        if c.len() == 2 && c.chars().all(|x| x.is_ascii_alphabetic()) {
            cfg.country = c;
        }
    }
    cfg.auto = jbool(&text, "auto").unwrap_or(false);
    cfg.proxy = jstr(&text, "proxy").unwrap_or_default();
    cfg.custom = jarr(&text, "custom");
    if let Some(m) = jstr(&text, "model") {
        if !m.is_empty() {
            cfg.model = m;
        }
    }
    cfg
}

pub fn save(cfg: &Config) -> std::io::Result<()> {
    let path = config_path();
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let customs: Vec<String> = cfg.custom.iter().map(|c| format!("\"{}\"", c)).collect();
    let text = format!(
        "{{\n  \"mode\": \"{}\",\n  \"country\": \"{}\",\n  \"auto\": {},\n  \"proxy\": \"{}\",\n  \"custom\": [{}],\n  \"model\": \"{}\"\n}}\n",
        cfg.mode,
        cfg.country,
        cfg.auto,
        cfg.proxy,
        customs.join(", "),
        cfg.model
    );
    fs::write(path, text)
}