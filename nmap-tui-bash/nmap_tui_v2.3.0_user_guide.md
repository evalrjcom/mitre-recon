# nmap_tui_v2.3.0 — User Guide

`nmap_tui_v2.3.0.sh` is a keyboard-driven terminal front end for nmap. Only scan networks you own or are authorised to test.

## Run

```
bash nmap_tui_v2.3.0.sh            # needs a real terminal and nmap
bash nmap_tui_v2.3.0.sh --version
bash nmap_tui_v2.3.0.sh --help
```

Needs bash 4.4+, nmap, a UTF-8 terminal of at least 80x24, and standard tools (`stty awk sed wc sort tr tail head date mktemp`).

| Variable | Effect |
|---|---|
| `NMAP_TUI_OUTDIR` | where saves, reports, CSV, history and auto-saves go (default `.`) |
| `NMAP_TUI_MAX_LINES` | output lines kept per scan (default 200000) |
| `NMAP_TUI_SCOPE` | authorised-targets file; anything outside it is refused |
| `NMAP_TUI_AUTOSAVE` | `1` = also write nmap `-oA` files |
| `NO_COLOR` | any value = monochrome |

## Screen layout

Top bar: location, scope, user, nmap version. Second row: where you are (Target → Profile → Review → Scan → Results). Bottom: messages and the keys that work on this screen. Press `?` on menu, profile, review, history or results screens for all keys.

## Workflow

1. **Menu:** New scan.
2. **Target:** host, CIDR, range, hostname, several separated by spaces, or `-iL /path/file`. Recent targets: ↑↓, or type `#1`–`#3`. Esc goes back.
3. **Profile:** ↑↓ and Enter, or `1`–`9`; `0` = Custom flags. The detail panel shows the exact flags, network footprint and rough duration. Quotes work in Custom (`--script "default and safe"`).
4. **Review:** exact command and pre-flight checks. `Enter` runs. `A` auto-save, `T` unprivileged fallback, `B` back.
   - 4096 or more addresses, or Custom flags that add targets, need `Y`.
5. **Scan:** live output and nmap's progress estimate (per scan phase, so it can restart). `C` cancels and keeps partial output.
6. **Results:** switch views with `Tab`, ← →, or `1` `2` `3`.
   - **Summary:** hosts up and their ports.
   - **Raw output:** full nmap text, long lines wrapped.
   - **Changes:** ports and hosts new or gone since the last successful scan with the same target and flags.
   - `/` find, `.` next, `,` previous. `S` text, `R` Markdown report, `E` CSV. `N` new scan, `Q` menu.

## History

Newest first. ↑↓ to select, Enter re-runs through the Review screen. The panel shows the command and what was open. The last 200 entries are loaded.

## Scope file

One entry per line, `#` comments:

```
10.0.0.0/24
scanme.nmap.org
*.lab.example.com
```

- Targets must be inside an IPv4 address/CIDR, or match a hostname or `*.domain`. Ranges such as `1.1.1.1-50` and IPv6 are refused.
- With a scope file, only built-in profiles (and their `T` fallbacks) run, including from history.
- A `-iL` file is copied privately (first 1 MiB); the copy is checked and scanned.
- A missing or unreadable scope file stops startup; an empty one allows nothing.

The scope file is a guard against mistakes, not a sandbox: you can still run nmap directly. Built-in NSE scripts may contact other hosts.

## Files written

Mode 0600, never overwritten:

- `nmap_<time>_<target>.txt` — saved output
- `…_report.md` — open ports per host
- `…_ports.csv` — host, port, state, service, version
- `….{nmap,gnmap,xml}` — auto-save
- `.nmap_tui_history` — history
