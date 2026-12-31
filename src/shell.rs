//! Process/curl helpers. All outbound HTTPS goes through curl (like the original
//! tool), which keeps the binary dependency-free (no TLS stack).

use std::io::Read;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

pub struct Out {
    pub ok: bool,
    #[allow(dead_code)]
    pub code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
}

impl Out {
    pub fn text(&self) -> String {
        format!("{}{}", self.stdout, self.stderr)
    }
    pub fn tail(&self, n: usize) -> String {
        let t = self.text();
        let lines: Vec<&str> = t.lines().collect();
        let start = lines.len().saturating_sub(n);
        lines[start..].join("\n")
    }
}

/// Borrowed (&str, &str) pairs - what Command::envs wants.
pub fn env_pairs(env: &[(String, String)]) -> Vec<(&str, &str)> {
    env.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect()
}

pub fn run(
    program: &str,
    args: &[&str],
    timeout: Duration,
    env_extra: &[(String, String)],
) -> Out {
    run_with(program, args, timeout, env_extra, None)
}

/// Like `run`, but with an explicit working directory (opencode scopes
/// `session list` / `--session` to the project of the cwd).
pub fn run_with(
    program: &str,
    args: &[&str],
    timeout: Duration,
    env_extra: &[(String, String)],
    cwd: Option<&std::path::Path>,
) -> Out {
    let mut cmd = Command::new(program);
    cmd.args(args)
        .envs(env_pairs(env_extra))
        .stdin(Stdio::null());
    if let Some(d) = cwd {
        cmd.current_dir(d);
    }
    let mut child = match cmd.stdout(Stdio::piped()).stderr(Stdio::piped()).spawn() {
        Ok(c) => c,
        Err(e) => {
            return Out {
                ok: false,
                code: None,
                stdout: String::new(),
                stderr: format!("spawn error: {e}"),
            }
        }
    };
    let start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(st)) => {
                let mut so = String::new();
                let mut se = String::new();
                if let Some(mut p) = child.stdout.take() {
                    let _ = p.read_to_string(&mut so);
                }
                if let Some(mut p) = child.stderr.take() {
                    let _ = p.read_to_string(&mut se);
                }
                return Out {
                    ok: st.success(),
                    code: st.code(),
                    stdout: so,
                    stderr: se,
                };
            }
            Ok(None) => {
                if start.elapsed() > timeout {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Out {
                        ok: false,
                        code: None,
                        stdout: String::new(),
                        stderr: format!("timeout after {}s", timeout.as_secs()),
                    };
                }
                std::thread::sleep(Duration::from_millis(40));
            }
            Err(e) => {
                return Out {
                    ok: false,
                    code: None,
                    stdout: String::new(),
                    stderr: format!("wait error: {e}"),
                };
            }
        }
    }
}

pub fn curl(args: &[&str], timeout: Duration) -> Out {
    run("curl", args, timeout, &[])
}

pub fn which(prog: &str) -> Option<PathBuf> {
    let path = std::env::var("PATH").unwrap_or_default();
    for dir in path.split(':') {
        if dir.is_empty() {
            continue;
        }
        let p = PathBuf::from(dir).join(prog);
        if p.is_file() {
            return Some(p);
        }
    }
    None
}

pub fn sleep_ms(ms: u64) {
    std::thread::sleep(Duration::from_millis(ms));
}