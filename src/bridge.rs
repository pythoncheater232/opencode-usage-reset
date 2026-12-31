//! Local HTTP proxy on 127.0.0.1:18118 that forwards everything through tor's
//! SOCKS port. This is what opencode sees as HTTPS_PROXY (Bun's fetch honors
//! http(s) proxy env vars, not socks5:// URLs - same reason the original tool
//! hand-rolled this bridge).
//!
//! Client sockets are tracked as dup'd fds so a circuit rotation can
//! shutdown(2) them, forcing clients to reconnect through the fresh circuit.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::io::AsRawFd;
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use crate::socks;
use crate::tor::{BRIDGE_PORT, SOCKS_PORT};

unsafe extern "C" {
    fn dup(fd: i32) -> i32;
    fn close(fd: i32) -> i32;
    fn shutdown(fd: i32, how: i32) -> i32;
}
const SHUT_RDWR: i32 = 2;

fn conns() -> &'static Mutex<Vec<i32>> {
    static C: OnceLock<Mutex<Vec<i32>>> = OnceLock::new();
    C.get_or_init(|| Mutex::new(Vec::new()))
}

fn track(client: &TcpStream) -> i32 {
    let fd = unsafe { dup(client.as_raw_fd()) };
    if fd >= 0 {
        if let Ok(mut v) = conns().lock() {
            v.push(fd);
        }
    }
    fd
}

/// Remove and close one tracked fd once its connection finishes (prevents fd
/// growth in long sessions). No-op if close_all() already reaped it.
fn untrack(fd: i32) {
    if fd < 0 {
        return;
    }
    let removed = conns()
        .lock()
        .map(|mut v| {
            if let Some(i) = v.iter().position(|&x| x == fd) {
                v.remove(i);
                true
            } else {
                false
            }
        })
        .unwrap_or(false);
    if removed {
        unsafe {
            close(fd);
        }
    }
}

/// Drop all tracked client connections (call after rotation).
pub fn close_all() {
    if let Ok(mut v) = conns().lock() {
        for fd in v.drain(..) {
            unsafe {
                shutdown(fd, SHUT_RDWR);
                close(fd);
            }
        }
    }
}

pub fn spawn_bridge() {
    std::thread::spawn(|| {
        let listener = match TcpListener::bind(("127.0.0.1", BRIDGE_PORT)) {
            Ok(l) => l,
            Err(e) => {
                eprintln!("[ocinf] bridge bind on {BRIDGE_PORT} failed: {e}");
                return;
            }
        };
        for stream in listener.incoming() {
            match stream {
                Ok(c) => {
                    std::thread::spawn(move || handle(c));
                }
                Err(_) => break,
            }
        }
    });
}

fn handle(mut client: TcpStream) {
    client
        .set_read_timeout(Some(Duration::from_secs(15)))
        .ok();
    let mut head: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        if head.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
        if head.len() > 65536 {
            return;
        }
        match client.read(&mut chunk) {
            Ok(0) => return,
            Ok(n) => head.extend_from_slice(&chunk[..n]),
            Err(_) => return,
        }
    }
    let head_str = String::from_utf8_lossy(&head).to_string();
    let mut lines = head_str.split("\r\n");
    let Some(req_line) = lines.next() else { return };
    let mut parts = req_line.split(' ');
    let (method, target) = match (parts.next(), parts.next()) {
        (Some(m), Some(t)) => (m.to_uppercase(), t.to_string()),
        _ => return,
    };

    if method == "CONNECT" {
        let (host, port) = match split_host_port(&target, 443) {
            Some(hp) => hp,
            None => {
                let _ = client.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n");
                return;
            }
        };
        let up = match socks::connect(&host, port, "127.0.0.1", SOCKS_PORT) {
            Ok(u) => u,
            Err(e) => {
                let _ = client
                    .write_all(format!("HTTP/1.1 502 Bad Gateway\r\n\r\nsocks: {e}").as_bytes());
                return;
            }
        };
        if client
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .is_err()
        {
            return;
        }
        let fd = track(&client);
        pump(client, up);
        untrack(fd);
    } else if let Some(rest) = target.strip_prefix("http://") {
        let (hostport, path) = match rest.split_once('/') {
            Some((h, p)) => (h, format!("/{p}")),
            None => (rest, "/".to_string()),
        };
        let (host, port) = match split_host_port(hostport, 80) {
            Some(hp) => hp,
            None => return,
        };
        let mut up = match socks::connect(&host, port, "127.0.0.1", SOCKS_PORT) {
            Ok(u) => u,
            Err(_) => return,
        };
        let head_idx = head
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .map(|i| i + 4)
            .unwrap_or(head.len());
        let mut new_head: Vec<u8> = Vec::new();
        let mut first = true;
        for line in head_str.split("\r\n") {
            if line.is_empty() {
                continue;
            }
            if first {
                first = false;
                new_head
                    .extend_from_slice(format!("{method} {path} HTTP/1.1\r\n").as_bytes());
            } else {
                new_head.extend_from_slice(line.as_bytes());
                new_head.extend_from_slice(b"\r\n");
            }
        }
        new_head.extend_from_slice(b"\r\n");
        if up.write_all(&new_head).is_err() {
            return;
        }
        if head.len() > head_idx && up.write_all(&head[head_idx..]).is_err() {
            return;
        }
        let fd = track(&client);
        pump(client, up);
        untrack(fd);
    } else {
        let _ = client.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n");
    }
}

fn split_host_port(target: &str, default_port: u16) -> Option<(String, u16)> {
    let t = target.rsplit('@').next().unwrap_or(target);
    if t.starts_with('[') {
        // IPv6 literal, optionally [::1]:port
        let (h, rest) = t.split_once(']')?;
        let hh = h.trim_start_matches('[');
        if rest.is_empty() {
            return Some((hh.to_string(), default_port));
        }
        let p = rest.strip_prefix(':')?;
        return Some((hh.to_string(), p.parse().ok()?));
    }
    if let Some((h, p)) = t.rsplit_once(':') {
        if !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()) {
            return Some((h.to_string(), p.parse().ok()?));
        }
        return None;
    }
    Some((t.to_string(), default_port))
}

fn pump(mut a: TcpStream, mut b: TcpStream) {
    let _ = a.set_read_timeout(None);
    let _ = b.set_read_timeout(None);
    let a2 = a.try_clone().ok();
    let b2 = b.try_clone().ok();
    // spawned direction: upstream -> client
    let t1 = std::thread::spawn(move || {
        if let (Some(mut x), Some(mut y)) = (b2, a2) {
            let _ = std::io::copy(&mut x, &mut y);
        }
    });
    // main direction: client -> upstream
    let _ = std::io::copy(&mut a, &mut b);
    // unblock the other direction when one side is done
    let _ = a.shutdown(std::net::Shutdown::Write);
    let _ = b.shutdown(std::net::Shutdown::Write);
    let _ = t1.join();
}