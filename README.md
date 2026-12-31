# ocinf — how to run it

![ocinf dashboard — amber terminal GUI](docs/screenshot.png)

A small Linux tool that resets your opencode free-tier usage.

opencode gives a free daily quota per network identity (roughly: per IP). When
the free model says you hit the limit, this tool sends your traffic out
through a different exit IP — Tor by default — and then sends a tiny test
message to the free model. If the model answers "pong", you're back in
business and can keep using opencode for free.

It is a native Linux port of randomguy's "opencode-infinite" Windows tool. No
Wine, no browser extension, no accounts.

---

## What you need

- Linux x86_64 (Arch or any glibc distro)
- `opencode` v2.3.2 or newer installed and on your PATH
- `tor` for the default TOR mode (`sudo pacman -S tor`, `sudo apt install tor`,
  ...)
- `curl` (almost certainly already installed)
- Internet access
- Optional: Chromium / Chrome / Brave / Edge, only if you want the GUI window

## 1. Get it running (30 seconds)

Clone the repo, open a terminal in it, and build:

```sh
cargo build --release
install -Dm755 target/release/ocinf ~/.local/bin/ocinf
```

That copies the binary to `~/.local/bin/ocinf` (make sure `~/.local/bin` is
in your PATH). You can also run it straight from the build folder as
`./target/release/ocinf`. Either way, `ocinf` is the one command you use.
Check it can see your setup:

```sh
ocinf status
```

Expected output (IP will differ):

```
mode:     TOR
country:  -
auto:     false
model:    opencode/deepseek-v4.1-flash-free
tor:      running
bridge:   down (starts with ocinf run/reset) (127.0.0.1:18118)
current IP through path: 185.220.101.22 (T1)
auth.json: absent
```

`tor: running` means the tool's Tor is up. `current IP` is the address
opencode will appear to come from.

## 2. The two ways to use it

### A. With the button (GUI)

```sh
ocinf gui
```

An amber terminal-style dashboard window opens (no browser tabs, no terminal
needed after that). It shows:

- the current exit IP in huge glowing type, with its country and the live
  path it travels through (Warp, Tor, proxy or direct)
- a **Fix this session** card: search and pick an existing session, press
  **Fix this session** — one click rotates the exit and rekeys the session.
  **Rekey only** keeps the current exit. **Fresh exit IP**, **Probe** and
  **Rotate once** sit in the header row.
- an **auto-fix & continue** checkbox: tick it and the dashboard fixes the
  picked session once (fresh exit + new key), then keeps sending "Continue."
  to that same session; whenever the free limit comes back it rekeys the
  session, rotates the exit and carries on — untick to stop
- a live log band ("wire") at the bottom, plus a status bar
- a **Mode** ladder (Tor / Warp / Proxy / Direct) with a plain-language
  explainer for each, a **Settings** panel (country pin, model, tries,
  auth-swap toggle, backend/proxy/auth buttons), and **Stamps**: the history
  of exit attempts with IP, country and verdict

Press **Fix this session** (or **Fresh exit IP** to only rotate). The tool
rotates the exit, sends "pong" to the free model, repeats (up to 5 exits by
default) until one answers, then rekeys the session. Reopen opencode and
pick the same title under the new id.

**Auto-fix & continue** does the same fix and then keeps the session moving
by itself: it runs "Continue." on it repeatedly, and when the free limit
returns it rekeys the session (new id, history kept), rotates to a working
exit and continues the same conversation under the new key. The session id
changes each time it re-fixes, so reopen opencode under the latest id
(hover the status line or check the session list) if you want to watch it
from the TUI. Untick the box to stop; the current session id stays valid.

Closing the window stops the dashboard. `ocinf gui --port 19111` picks the
port, `--no-open` just prints the URL for your own browser.

### B. From the terminal

```sh
ocinf reset
```

One command does the same thing as the button:

```
[ocinf] mode=TOR, model=opencode/deepseek-v4.1-flash-free
[ocinf] backend: tor ready
[ocinf] IP before: 185.220.101.22 (T1)
[ocinf] attempt 1/5: new tor exit IP: 192.42.116.44
[ocinf] IP now: 192.42.116.44 (T1)
[ocinf] probing free model opencode/deepseek-v4.1-flash-free...
[ocinf] probe: pong - free quota answers on this IP

USAGE RESET OK - new IP 192.42.116.44, free model opencode/deepseek-v4.1-flash-free answers.
```

Flags:

- `ocinf reset --country DE` — force a German exit IP
- `ocinf reset --retries 10` — try more exits before giving up (default 5)
- `ocinf reset --auth` — also back up and hide `auth.json` first (see Notes)
- `ocinf reset --session ses_...` — after a working exit is found, give that
  session a new quota key (see the next section)

Why an old session can stay blocked: the gateway counts free usage against
two things at once, the exit IP and a session key it takes from the session id
in the request headers (a forked session sends its parent's id). An old,
heavily used session keeps its own key even after the IP rotates, so it keeps
answering 429. `ocinf rekey <session>` rewrites that session's id in the
opencode database (same history, same title, new key) and clears the fork
link, so the next run is treated as fresh.

If the last line says `USAGE RESET FAILED`, no working exit was found; run
it again or try `--retries 10`.

## 3. Running opencode through the tool

The reset proves the free model answers through the new IP. To make your
own opencode traffic use the same path:

```sh
ocinf run --auto -- -m opencode/deepseek-v4.1-flash-free "hello"
```

- `ocinf run` starts opencode with `HTTPS_PROXY` pointed at the tool's local
  bridge (which goes out through Tor/WARP/your proxy)
- `--auto` watches opencode's output for "free usage limit" errors, rekeys
  the session (new quota key), rotates the IP, and retries — up to 8 times
- everything after `--` is passed straight to opencode; with nothing after
  `--` it sends a simple "pong" prompt

To continue an existing session in the TUI, or from the terminal:

```sh
ocinf rekey ses_...                    # new quota key, full history kept
ocinf run --auto -- --session ses_... "continue"
ocinf reset --session ses_...          # fresh exit + rekey in one go
```

The rekey prints the new id; reopen the session list and pick the same title
under the new id. Undo a rekey with `ocinf rekey --rollback <new-id>`. The GUI
has a "rekey only (keep exit)" link under **Fix this session** with the same
effect.

For the interactive opencode TUI instead:

```sh
ocinf exec
```

`ocinf exec` launches `opencode --standalone` with the proxy environment
set, so your whole session goes through the rotated path. With `--auto`, a
limit rekeys the latest session, rotates the IP and reopens the TUI
continuing that session.

## 4. All commands, in plain words

| Command | What it does |
| --- | --- |
| `ocinf` | interactive menu (type `reset`, `probe`, `run`, `status`, `help`, `quit`) |
| `ocinf gui` | amber terminal-style dashboard: exit IP hero, Fix this session card (pick session, one click = fresh exit + new key), auto-fix & continue checkbox, mode ladder, stamps, live log |
| `ocinf reset [--session ID]` | rotate IP, test the free model, repeat until it answers; optionally rekey a session |
| `ocinf rekey <session>` | new session id in the opencode DB (fresh quota key, same history); `--rollback <new-id>` undoes it |
| `ocinf probe` | just test the free model through the current path ("pong" = OK) |
| `ocinf status` | show mode, Tor state, current IP, auth state |
| `ocinf mode tor\|warp\|proxy\|none [--country CC] [--auto] [--model M]` | choose the egress method |
| `ocinf start` | start Tor (or verify WARP / pick a proxy) without resetting |
| `ocinf stop` | stop the Tor this tool started |
| `ocinf run [--auto] -- [opencode args]` | run opencode through the proxy |
| `ocinf exec [-- args]` | open the interactive opencode TUI through the proxy |
| `ocinf proxy auto\|set URL\|list` | manage free proxies for PROXY mode |
| `ocinf auth backup\|restore\|status` | move `auth.json` out of the way and back |
| `ocinf warp hint` | show install help for Cloudflare WARP |

## 5. Modes (how the IP is changed)

- **TOR** (default, zero setup) — starts a private Tor on ports 19050/19051
  and a tiny local HTTP bridge on 18118 that opencode uses as its proxy.
- **WARP** — uses Cloudflare WARP's own proxy mode on `127.0.0.1:40000`.
  Needs `warp-cli` installed (Linux: `yay -S cloudflare-warp`, then make sure
  the warp service is running). Rotation deletes and recreates the WARP
  registration for a fresh identity.
- **PROXY** — tries your own proxy list first, then free public proxies from
  proxyscrape, testing each against opencode.ai. Free proxies are hit and
  miss; Tor is more reliable.
- **NONE** — no proxy, probe only.

Switching is `ocinf mode tor` / `ocinf mode warp` / `ocinf mode proxy` /
`ocinf mode none`.

## 6. If something goes wrong

| Symptom | Fix |
| --- | --- |
| `tor not found` | install tor (`sudo pacman -S tor` / `sudo apt install tor`) |
| `tor failed to bootstrap` on a locked-down network | install `obfs4proxy` and run `ocinf start --bridges`, then `ocinf reset` |
| `LIMIT - this exit is flagged` | normal; `reset` rotates again automatically. More retries: `--retries 10` |
| `current IP through path: unreachable` | Tor is still starting, or blocked. Run `ocinf start` and wait, check `ocinf status` |
| `warp-cli not found` / `warp-cli status failed` | install Cloudflare WARP, start its service (`sudo systemctl start warp-svc`), or stay on TOR |
| `no working free proxy found` | free proxies are flaky; try again or use TOR instead |
| GUI says no browser found | install Chromium/Chrome, or open the printed `http://127.0.0.1:19100/` in any browser |
| `opencode` probe fails with "spawn error" | opencode isn't on your PATH; install it or fix PATH |
| `auth.json` swap says "no auth.json" | opencode v2 keeps credentials elsewhere; the free probe works anonymously, so skip `--auth` |

## 7. Where it stores things (no admin needed)

- Config: `~/.config/opencode-infinite/config.json`
- State, Tor data, backups, GUI profile: `~/.local/state/opencode-infinite/`
- `auth.json` backups: `~/.local/state/opencode-infinite/backup/auth/` (keeps 5)
- Nothing is written outside your home folder. The dashboard binds
  `127.0.0.1` only.

## 8. Build it yourself

The folder includes the full Rust source.

```sh
cargo build --release
install -Dm755 target/release/ocinf ~/.local/bin/ocinf
```

No dependencies — plain standard-library Rust.

## 9. How it works internally

1. `src/tor.rs` writes a torrc into the state folder, starts `tor`, and
   talks the Tor control protocol (`AUTHENTICATE` → `SETCONF ExitNodes` →
   `SIGNAL NEWNYM`) to force a brand new exit circuit, then polls the
   Cloudflare trace until the IP actually changes.
2. `src/bridge.rs` is a small HTTP proxy on port 18118 that tunnels through
   Tor's SOCKS port (`src/socks.rs`), because opencode's HTTP stack speaks
   HTTP proxies, not SOCKS.
3. `src/oc.rs` runs `opencode run --standalone --archived -m <free model>`
   with `HTTP(S)_PROXY` pointing at the bridge and `NO_PROXY` for localhost.
   It scans output for limit phrases; on a hit it rekeys the session and
   rotates the IP, then retries. Rekeying (`oc.rs` `rekey_session`) mints a
   real-shape `ses_` id, rewrites every exact match of the old id across all
   tables/columns of `~/.local/share/opencode/opencode.db` in one transaction
   (session row, messages, event_sequence, instruction_state, legacy tables),
   clears the fork link (`fork_session_id`/`fork_boundary`) so the gateway
   header carries the new id, verifies the row/message counts, and appends a
   record to `~/.local/state/opencode-infinite/rekeys.jsonl` for `--rollback`.
4. `src/warp.rs` drives `warp-cli` (proxy mode, registration swap).
5. `src/proxy.rs` fetches and tests free proxies.
6. `src/authswap.rs` backs up and removes `auth.json` (keeps 5 backups).
7. `src/config.rs` is the config file reader/writer.
8. `src/gui.rs` serves the single embedded page (`src/gui.html`) on 127.0.0.1,
   streams state and log lines over SSE, and opens it in a Chromium
   `--app` window. Exit country comes from `ifconfig.co/json` because
   Cloudflare's trace reports `T1` for every Tor exit.

## 10. Design

The dashboard uses an amber CRT terminal look (“phosphor”): scanlines, a
vignette, a glowing exit IP as the hero, and bracketed `[ fix this session ]`
controls. The screenshot at the top of this README is the concept mockup
that the shipped GUI follows.

Five directions were explored before picking it — open
[`docs/design/index.html`](docs/design/index.html) to browse all of them
(phosphor, swiss signal, blueprint, liquid chrome, riso press); each card
links to its standalone HTML mockup and screenshot.

## Notes

- TOR mode needs no setup beyond having tor installed; `reset` starts it
  automatically.
- `--auth` only touches the legacy `auth.json` path; if it is absent the
  swap is skipped and the reset still works.
- The installed copy is `~/.local/bin/ocinf`; rebuild after editing source.
