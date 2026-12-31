//! PROXY mode: user-supplied list first, then free proxies from proxyscrape
//! (same source as the original), tested against https://opencode.ai.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::shell::curl;

const LIST_URL: &str = "https://api.proxyscrape.com/v4/free-proxy-list/get?request=display_proxies&protocol=http&proxy_format=protocolipport&format=text";

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        // xorshift64*
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545F4914F6CDD1D)
    }
    fn below(&mut self, n: usize) -> usize {
        if n == 0 {
            0
        } else {
            (self.next() % n as u64) as usize
        }
    }
}

fn rng() -> Rng {
    let seed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0x9E3779B97F4A7C15);
    Rng(seed | 1)
}

pub fn validate(url: &str) -> Option<String> {
    let t = url.trim();
    if (t.starts_with("http://") || t.starts_with("https://")) && t.matches('.').count() >= 1 {
        Some(t.trim_end_matches('/').to_string())
    } else {
        None
    }
}

/// Fetch + shuffle + trim the free list (original: take 60, shuffled).
pub fn fetch_free() -> Vec<String> {
    let o = curl(&["-s", "-m", "15", LIST_URL], Duration::from_secs(20));
    if !o.ok {
        return Vec::new();
    }
    let mut list: Vec<String> = o
        .stdout
        .split(|c: char| c.is_whitespace() || c == ',')
        .map(|s| s.trim().trim_start_matches("http://").to_string())
        .filter(|s| is_ip_port(s))
        .collect();
    list.dedup();
    let mut r = rng();
    for i in (1..list.len()).rev() {
        let j = r.below(i + 1);
        list.swap(i, j);
    }
    list.truncate(60);
    list
}

fn is_ip_port(s: &str) -> bool {
    let Some((h, p)) = s.rsplit_once(':') else {
        return false;
    };
    if p.is_empty() || !p.chars().all(|c| c.is_ascii_digit()) {
        return false;
    }
    let octs: Vec<&str> = h.split('.').collect();
    octs.len() == 4 && octs.iter().all(|o| !o.is_empty() && o.chars().all(|c| c.is_ascii_digit()))
}

/// Test one proxy like the original: `curl -x P https://opencode.ai` -> 2xx/3xx.
pub fn test(url: &str) -> bool {
    let o = curl(
        &[
            "-s",
            "-m",
            "6",
            "-o",
            "/dev/null",
            "-w",
            "%{http_code}",
            "-x",
            url,
            "https://opencode.ai",
        ],
        Duration::from_secs(8),
    );
    let code = o.stdout.trim().to_string();
    code.len() == 3 && code.starts_with(|c: char| c == '2' || c == '3')
}

/// Pick the first working proxy, testing in batches of 20 (original behavior).
pub fn pick_auto(custom: &[String]) -> Option<(String, String)> {
    // custom list first
    let mut candidates: Vec<String> = custom.iter().filter_map(|c| validate(c)).collect();
    candidates.extend(fetch_free());
    if candidates.is_empty() {
        return None;
    }
    for batch in candidates.chunks(20) {
        let mut handles = Vec::new();
        for c in batch {
            let cu = c.clone();
            handles.push(std::thread::spawn(move || {
                let ok = test(&cu);
                (cu, ok)
            }));
        }
        for h in handles {
            if let Ok((url, true)) = h.join() {
                let msg = format!("proxy {url}");
                return Some((url, msg));
            }
        }
    }
    None
}