# Zenmap TUI v3 — User Guide

A pure-bash, Zenmap-style terminal interface for `nmap`. No `dialog`, no `tput`, no ncurses — only ANSI escape codes. File: `zenmap-tui_v3.sh`.

## Requirements

- `bash` **4.4+** (checked at startup)
- `nmap`, `stty`, `mktemp`
- A real terminal (the UI talks to `/dev/tty`)

If `nmap` (or another required tool) is missing, v3 detects your package manager (`apt-get`, `dnf`, `yum`, `pacman`, `brew`, `pkg`, `apk`, `zypper`) and shows the **full** install command(s) before asking `[y]es / [n]o / [s]kip`. It uses `sudo` only when you are not root. On `apt-get` it runs `apt-get update` first.

## Launching

```bash
chmod +x zenmap-tui_v3.sh
./zenmap-tui_v3.sh                       # defaults
./zenmap-tui_v3.sh -t 10.0.0.0/24 -p quick
./zenmap-tui_v3.sh -V                    # version
```

| Option | Meaning |
|---|---|
| `-t TARGET` or `TARGET...` | Initial target (validated, see below) |
| `-p PROFILE` | `quick regular intense ping udp os` |
| `-h` / `-V` | Help / version |

| Environment | Meaning |
|---|---|
| `ZENMAP_THEME=dark\|light\|mono` | Colour theme (default `dark`) |
| `NO_COLOR=1` | Same as the mono theme |
| `ZENMAP_ASCII=1` | ASCII glyphs instead of box-drawing characters |
| `ZENMAP_OUT=DIR` | Directory for exports (default: current directory) |
| `SCAN_TIMEOUT=SECONDS` | Automatically stop a scan after N seconds (default: off) |

The terminal is restored exactly as it was on exit, including on `Ctrl+C`, `SIGTERM`, or a closed terminal. Exit codes: `0` normal, `130` Ctrl+C, `143` SIGTERM, `129` hangup, `1` startup problem.

## Screen layout

1. **Header** — name, version and a status badge (`READY`, `SCANNING`, `DONE`, `STOPPED`, `FAILED`).
2. **Context line** — current target, profile and privilege level.
3. **Progress line** — while scanning, a progress bar for the current nmap phase; afterwards, totals. "settings changed" means the shown results came from a different target or profile.
4. **Hosts panel** — state dot, name and open-port count; `▸` marks the selection.
5. **Main panel** — five tabs, a scrollbar, and a position read-out on the bottom border.
6. **Message line and key bar** — the key bar changes with what you are doing.

Minimum size is 64×16.

## Keybindings

| Key | Action |
|---|---|
| `S` / `X` | Start / stop a scan |
| `T` | Target dialog (←/→, Home/End, Backspace, Del, `Ctrl+U`, Enter, Esc) |
| `P` | Profile dialog (↑/↓ + Enter, or `1`–`6`) |
| `E` / `C` | Export / clear results |
| `/` | Search the Output tab or filter the Ports tab (Enter keeps, Esc clears) |
| `O` | Ports tab: show open ports only |
| `Tab` / `→`, `←` / `Shift+Tab`, `1`–`5` | Change tab |
| `↑` `↓` `PgUp` `PgDn` `Home` `End` | Scroll (`End` resumes live follow) |
| `J` / `K` (or `]` / `[`) | Next / previous host |
| `?` / `H` | Help dialog |
| `Ctrl+L` | Redraw |
| `Q` | Quit (asks first while scanning) |
| `Ctrl+C` | Stop and exit immediately |

## Tabs

1. **Output** — live, colour-coded nmap output; a welcome screen before the first scan.
2. **Ports** — ports of the selected host, with a fixed column header.
3. **Details** — address, hostname, state, latency, MAC, OS guess, open services.
4. **Topology** — hosts grouped by /24, or "other" for IPv6 and names.
5. **Info** — the target, profile and exact command **that produced the results**, timings, exit code and totals.

## Profiles

| Profile | nmap flags | Notes |
|---|---|---|
| Quick Scan | `-T4 -F` | Top 100 ports |
| Regular | `-sV -T4` | Default; service/version detection |
| Intense Scan | `-T4 -A -v` | Needs root for parts of it |
| Ping Scan | `-sn` | Host discovery only |
| UDP Scan | `-sU -T4` | Needs root |
| OS Detection | `-O` | Needs root |

If you are not root and pick a profile that normally needs it, v3 warns when the scan starts; nmap's own error appears in the Output tab and the header shows `FAILED rc=N`.

## Targets

Accepted: IPs, ranges, CIDR, hostnames, IPv6, separated by spaces (max 32 tokens, 256 chars), e.g. `192.168.1.0/24`, `10.0.0.1-50 scanme.nmap.org`, `2001:db8::/64`.
Allowed characters: letters, digits, `. _ : / , * -` and space. A token may **not** start with `-`, so nothing you type can be interpreted as an nmap option.

## Progress

v3 adds `--stats-every 2s` to the nmap command to drive the progress bar. The percentage is per scan phase, so it restarts when nmap moves to the next phase.

## Exports

`E` writes two private (mode 600) files, refusing to overwrite existing ones:
- `.txt` — the sanitised nmap output
- `.csv` — `host,hostname,host_state,port,proto,port_state,service,version`; every field is quoted and values beginning with `= + - @` are prefixed with `'` so spreadsheets don't execute them.

## Security notes

- nmap output is sanitised before display: control bytes (including ESC) become `?`, so a hostile service banner cannot inject terminal escape sequences.
- Scan data lives in a private temp directory removed on exit.
- `Ctrl+Z` is ignored on purpose (suspending would leave the terminal in UI mode).
