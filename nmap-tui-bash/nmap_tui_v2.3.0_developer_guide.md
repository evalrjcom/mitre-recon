# nmap_tui_v2.3.0 — Developer Guide

## Layout of `nmap_tui_v2.3.0.sh`

UI kit (colours, `fit`/`pad`, `card`, `app_bar`, `stepper`, `keybar`, `toast`) → state → `read_key` → validation and scope → argv, sanitise, files, history → core helpers (`split_args`, `token_count`, `parse_results`, `line_edit`) → `pager` → screens → signals → `main`.

Phases: 0 menu · 1 target · 2 profile · 13 review · 3 scan · 4 results · 10 history · 11 guide · 12 about. Each screen draws itself, handles its keys and sets `PHASE`. Scans start only from 13.

## Invariants

- No `set -e`. Bash 4.4+. Never `eval`.
- **`printf -v` helpers must use prefixed locals** (`fit`, `pad`, `cidr_range`). A local with the caller's variable name silently swallows the result.
- The tty stays raw. All text input goes through `line_edit` (rc 0 Enter, 1 Esc, 2 resize).
- Drawing is absolute positioning with autowrap off. Pad with `pad`, not `printf %-Ns` (byte-based).
- Scan output is sanitised (C0, DEL, C1 stripped) before it reaches the screen, including the live tail.
- With scope on, flags must pass `flags_allowed_in_scope`, both on history re-run and at launch. `-iL` is snapshotted before the final check.
- History is untrusted: TSV `ts note target flags ports`, every field validated. 4-field v2.2.0 lines still load.
- `--stats-every 2s` is added at run time only; its lines are removed from stored output.
- Exports go through `write_unique` (noclobber, umask 077). CSV fields are quoted and formula prefixes neutralised.
- `pager` callbacks: `PG_BUILD` rebuilds `PG_LINES` for the current tab and width; `PG_HOOK` handles extra keys.

## Release checklist

Copy to the new versioned filename; bump `SCRIPT_VERSION`, header and changelog; rename and retitle both guides; archive the previous set.

## Testing

- `bash -n`; `LC_ALL=C.UTF-8 shellcheck -S style` (clean).
- 84 pty checks with pexpect + pyte, mostly against a stub `nmap`: layouts 80x24 and 132x40, editor, views, exports, change detection, quoted flags, scope (including tampered history and CRLF files), large-scan guard, cancel, Ctrl+C, suspend/resume, `NO_COLOR`, undersized or closed terminal.
- One manual run against real nmap 7.94 on 127.0.0.1.
- Not tested: macOS, BusyBox userland, non-root real scans, real IPv6 targets.

## Known limits

- The address count is an estimate: hostnames count as one, and bare hostnames typed into Custom flags are not counted.
- Summary, Changes and CSV parse nmap's normal output, so `-oX -` or similar stdout formats leave them empty.
