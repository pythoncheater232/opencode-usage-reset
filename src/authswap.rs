//! auth.json swap (port of $v()/ey()): backup + delete the live opencode auth
//! so the next session starts anonymous, restore on demand. Keeps 5 backups.
//! Note: opencode v2 may store credentials elsewhere (db); we only touch the
//! legacy auth.json path and say so when it is absent.

use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::config::{home, state_dir};

pub fn auth_path() -> PathBuf {
    home().join(".local").join("share").join("opencode").join("auth.json")
}

pub fn backup_root() -> PathBuf {
    state_dir().join("backup").join("auth")
}

fn backups() -> Vec<PathBuf> {
    let Ok(rd) = fs::read_dir(backup_root()) else {
        return Vec::new();
    };
    let mut v: Vec<PathBuf> = rd
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| p.is_dir())
        .collect();
    v.sort();
    v
}

pub fn status() -> (bool, Vec<String>) {
    (
        auth_path().exists(),
        backups()
            .into_iter()
            .map(|p| p.file_name().unwrap_or_default().to_string_lossy().to_string())
            .collect(),
    )
}

pub fn backup() -> Result<String, String> {
    let src = auth_path();
    if !src.exists() {
        return Err(
            "no ~/.local/share/opencode/auth.json to swap. opencode v2 may keep credentials in its \
             database; the free-tier probe works anonymously, so a swap is usually not needed."
                .to_string(),
        );
    }
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let dir = backup_root().join(ts.to_string());
    fs::create_dir_all(&dir).map_err(|e| format!("create backup dir: {e}"))?;
    let dst = dir.join("auth.json");
    fs::copy(&src, &dst).map_err(|e| format!("copy auth.json: {e}"))?;
    // verify byte-for-byte before removing the live copy (original did this too)
    let a = fs::read(&src).map_err(|e| e.to_string())?;
    let b = fs::read(&dst).map_err(|e| e.to_string())?;
    if a != b {
        let _ = fs::remove_file(&dst);
        return Err("the auth.json backup does not match; it was not removed.".into());
    }
    fs::remove_file(&src).map_err(|e| format!("remove live auth.json: {e}"))?;
    // prune: keep the 5 newest
    let mut list = backups();
    while list.len() > 5 {
        let old = list.remove(0);
        let _ = fs::remove_dir_all(old);
    }
    Ok(format!(
        "backed up auth.json to {} and removed the live copy (kept {} backups)",
        dir.display(),
        list.len()
    ))
}

pub fn restore() -> Result<String, String> {
    if auth_path().exists() {
        return Err("a session already exists; nothing restored.".into());
    }
    let list = backups();
    let Some(latest) = list.last() else {
        return Err("no backups found".into());
    };
    let src = latest.join("auth.json");
    if !src.exists() {
        return Err(format!("{} has no auth.json", latest.display()));
    }
    fs::create_dir_all(auth_path().parent().unwrap()).map_err(|e| e.to_string())?;
    fs::copy(&src, auth_path()).map_err(|e| format!("restore: {e}"))?;
    Ok(format!("restored auth.json from {}", latest.display()))
}