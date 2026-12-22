# Zenmap TUI v3 — Developer Guide

Single file, `zenmap-tui_v3.sh`, ~1070 lines. Sections in order: header/changelog → profiles + target validation → preflight → tty setup/state/cleanup → layout → parser/ingest → scan control → rendering → input → actions → main loop.

## Design constraints (do not violate)

1. **No `eval`, ever.** nmap and the installer run from argv arrays.
2. **No `$(...)` in draw paths.** Use `printf -v`, parameter expansion and the pre-built `$SP` / `$RULE` strings. One frame is built into `$F` and written once to fd 3.
3. **All UI I/O goes to fd 3** (`/dev/tty`). stdout/stderr are never used while the UI is up.
4. **Never `set -e`.** `(( ))` returns 1 legitimately. `set -u` is on; every array the code expands is either never empty or guarded.
5. **Untrusted text is sanitised once**, in `ingest_line` (`[^[:print:]]` → `?`). After that it is safe to print and to store.
6. **Keep `ISIG` on.** Do not use `stty raw` (it killed Ctrl+C and turned Enter into `\r` in v1).

## Data flow

```
nmap (child, stdout+stderr → $TMPD/raw.N, stdin /dev/null)
        │  fd 5 reads the file incrementally (tail-like; CARRY holds a partial last line)
        ▼
ingest() → ingest_line() → OUT_LINES[] + parse_line()
                              ├─ H_*  parallel arrays (host), HIDX[ip]→index
                              └─ P_*  parallel arrays (port rows), P_HOST[]→host index
```

Everything is in one shell process, so there is no cross-process state: no flag files, no `awk`, no field delimiter that scan data could corrupt. Records are parallel bash arrays; caps: `MAX_OUT` 50 000 lines, `MAX_HOSTS` 4 096, `MAX_PORTS` 40 000.

### Parser rules (`parse_line`)

| nmap line | Handling |
|---|---|
| `Nmap scan report for NAME (IP)` / `IP` / `IP [host down]` | `add_host`; sets current host `CI` |
| `Host is up (0.0021s latency).` | latency |
| `PORT/PROTO STATE SERVICE VERSION` | `re_port`; state accepts `open\|filtered` etc.; only `open` counts toward `N_OPEN` |
| `MAC Address:`, `OS details:`, `Running:`, `Aggressive OS guesses:`, `Service Info: … OS:` | host OS / MAC |
| `… Timing: About N% done` | `PHASE` and `PROGRESS`; not stored in output |
| `Note: Host seems down` | counted only (nmap prints no report line before it, so no host is guessed) |
| `Nmap done:` | `SUMMARY`, resets `CI` |

## Scan lifecycle

`start_scan` launches `nmap` as a direct background child (`stdbuf -oL -eL` if available) with `3<&- 5<&-` so it inherits neither the tty nor the read fd. `tick_scan` runs every loop pass: update elapsed, `ingest`, apply `SCAN_TIMEOUT`, escalate TERM→KILL 3 s after a stop request, and detect exit via `kill -0`. On exit it drains the file, flushes `CARRY`, calls `wait` (exit code, and the pid is cleared so it can never be signalled afterwards) and sets `SCAN_STATE` to `done`/`stopped`/`failed`.

## Signals and cleanup

- `INT`/`TERM`/`HUP` only set `QUIT=1` and `EXIT_RC` (130/143/129); the loop exits at a safe point and the single `EXIT` trap runs `cleanup` (idempotent: kill scan, restore the *saved* `stty -g` state, leave alt screen, show cursor, `rm -rf $TMPD`).
- `WINCH` only sets `GOT_WINCH`; `recalc_layout` runs at the top of the loop.
- `TSTP` is ignored.

## Input

`read_key` does one `read -rsn1 -t 0.25 -u 3` per loop pass. rc>128 → `TICK` (also drives the live clock and output), rc 1 → `EOF` → quit. Newline arrives as an empty string → `ENTER`; `\r` also maps to `ENTER`. `ESC` is followed by short timed reads to assemble CSI/SS3 sequences; a lone `ESC` is `ESC`. Modes: `main`, `profile`, `prompt`, `help`, `search`, `confirm`; each has a `handle_*_key`.

## Rendering

Rows: 1 header, 2 context, 3 progress/totals, 4 panel top + tab strip, 5..ROWS-3 body (`BH = ROWS-7`), ROWS-2 bottom border, ROWS-1 message, ROWS key bar. Widths: `LW` (hosts panel, with borders), `RW = COLS-LW`, `TW = RW-4` text cells.

- `fit TEXT N` clips and pads to exactly N cells; use it instead of `printf %-Ns`, which pads bytes, not characters.
- `render` = full frame; `render_header` = rows 1–3 only (spinner and clock). Both wrap output in `?2026h/l`.
- Data arriving while a dialog is open repaints only the header. Keep it that way or dialogs flicker.
- `build_pane` caches rows under `CKEY`. **Anything a pane depends on must be in that key.** `DATA_VER` is bumped by `ingest` and `reset_results`.
- Output and search rows are read straight from `OUT_LINES` / `FOUT`; `update_filter` only examines new lines.

Theme colours are semantic tokens (`T_OK`, `T_SEL`, …) set in `setup_theme` for 256-colour, 16-colour, light and mono. Never hard-code an escape in a draw function.

## Extending

- **New profile:** add to `PROFILE_KEYS`, `PROFILE_LABEL`, `PROFILE_DESC`, `get_profile_argv` (and `PROFILE_ROOT` if it needs root).
- **New tab:** add to `TAB_NAMES`, write `build_*_pane`, add it to `build_pane`, update the modulo-5 arithmetic and the `1-5` patterns.
- **New parsed field:** add a parallel `H_*` array, initialise it in `add_host` and `reset_results`, fill it in `parse_line`.
- **New dialog:** add a mode, fill `ML_T`/`ML_C` in `draw_dialogs`, add its keys to `draw_footer` and `handle_key`.

## Testing

Use a fake `nmap` on `PATH` (prints realistic reports slowly) and drive the script in a pty with a terminal emulator (`pyte`). Scenarios worth keeping: invalid/injection target, scan → done without a keypress, stop, quit dialog, Ctrl+C (rc 130 + no leftover temp dir/process), SIGTERM (143), terminal hangup (129), more than 3000 lines at exit, `SCAN_TIMEOUT=08`, positional target, dialog stability during a scan, resize below 60×14 and back, crash (`rc=1`), hostile banner containing `ESC[2J`, `open|filtered`, IPv6 and `[host down]`, 120 hosts (sidebar follows selection), CSV formula guard, tty settings identical before/after.

## Versioning convention

Bump together on every release: the filename, the `VERSION` / `SCRIPT_NAME` constants, the header comment, and the names/titles of both guides (`zenmap-tui_vN_user_guide.md`, `zenmap-tui_vN_developer_guide.md`).
