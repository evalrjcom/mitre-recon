#!/usr/bin/env bash
# =============================================================================
#  nmap_tui_v2.3.0.sh — Ethical Hacker's Network Mapping TUI
#  Pure bash: ANSI escape codes + stty/awk/sed/wc. No dialog / tput / Python.
#
#  Usage:  bash nmap_tui_v2.3.0.sh [--help | --version]
#  Env:    NMAP_TUI_OUTDIR     directory for saved scans      (default: .)
#          NMAP_TUI_MAX_LINES  max output lines kept per scan (default: 200000)
#          NMAP_TUI_SCOPE      file of authorised targets (CIDR / host / *.domain);
#                              when set, out-of-scope targets are refused
#          NMAP_TUI_AUTOSAVE   1 = also write nmap -oA (.nmap/.gnmap/.xml) per scan
#          NO_COLOR            any value = monochrome UI
#
#  CHANGELOG
#    2.3.0  Audit pass 4 + professional UI/UX redesign.
#           - SEC  history re-run could scan out-of-scope targets carried in flags
#           - SEC  -iL file is snapshotted so scope check and scan see one version
#           - FIX  large-scan guard missed -iL contents, name/CIDR, octet lists
#           - FIX  CRLF target files refused under scope; CR now whitespace
#           - FIX  NMAP_TUI_MAX_LINES with a leading zero raised an arithmetic error
#           - FIX  100% CPU loop if the terminal closed on the "too small" screen
#           - FIX  long output lines clipped; quoted flags split apart
#           - FIX  Ctrl+Z at a prompt resumed with no echo (new line editor)
#           - UX   app bar, step indicator, cards, key bar, toasts, help (?),
#                  live output + progress, Summary/Raw/Changes tabs, scrollbar
#           - NEW  change detection, CSV export, recent targets, NO_COLOR
#    2.2.0  Audit pass 3 + the suggested features from the v2.1.0 review.
#           - NEW  confirm screen: exact command preview, address count, large-
#                  scan guard (>= 4096 addresses needs an explicit Y)
#           - NEW  scope allow-list (NMAP_TUI_SCOPE), fail-closed; Custom flags are
#                  disabled while it is active (they can smuggle in targets)
#           - NEW  non-root fallback (T): -sS -> -sT, drops -O; refuses UDP/FIN/etc.
#           - NEW  optional -oA auto-save with unpredictable, symlink-checked names
#           - NEW  persistent history (<outdir>/.nmap_tui_history, 0600) + re-run
#                  of the 9 newest scans with keys 1-9
#           - NEW  pager search ( / find, . next, , previous ) and Markdown
#                  report export (R) built from the open-port lines
#           - FIX  rejected-target reason was erased the instant it was drawn
#           - FIX  prompt rows erased the box's right border (EL); stale text on profile screen
#           - FIX  banner clipped/mis-centred at widths other than 90 columns
#           - FIX  umask 077 now process-wide (nmap -oN/-oA files from Custom
#                  flags were created world-readable)
#           - FIX  bash >= 4.4 required (empty-array expansion under `set -u`)
#           - FIX  dead code removed from main loop
#    2.1.0  Audit pass 2 (every item below was reproduced before being fixed).
#           - FIX  documented `-iL <file>` target was broken against real nmap
#           - SEC  hostile scan output could hijack the terminal (ESC injection)
#           - SEC  `-iL` validator accepted extra options (-oN/-oX file writes)
#           - SEC  saved-file creation followed pre-planted symlinks (TOCTOU)
#           - FIX  nmap inherited the TTY and stole keystrokes during a scan
#           - FIX  saved file contained raw ANSI codes after a non-zero exit
#           - FIX  Backspace / line editing broken in Target + Custom prompts
#           - FIX  layout broke at the advertised 80x24 minimum; guide clipped
#           - NEW  live resize, Ctrl+Z suspend/resume, cancel a scan with `C`
#           - PERF no per-keystroke forks in the render path; one-pass awk colour
#           - NEW  code deliverable is versioned in its filename (this file)
#    2.0.0  Security/correctness audit pass 1 (eval removal, trap fixes, ...).
#    1.0.0  Initial release.
#
#  Change tags used in comments (grep for "[v2.1.0"):
#    [v2.1.0 FIX] correctness   [v2.1.0 SEC] security   [v2.1.0 ROBUST] edge case
#    [v2.1.0 PERF] efficiency   [v2.1.0 UX]  usability  [v2.1.0 NEW]    feature
# =============================================================================

# ── Strict mode ──────────────────────────────────────────────────────────────
# Deliberately NOT `set -e`: a bare `(( x ))` whose *value* is 0 returns failure,
# which under errexit silently kills a TUI built on guard-and-act idioms.
# (Verified in the v2.0.0 audit.)  nounset + pipefail are kept.
set -uo pipefail
shopt -s extglob

SCRIPT_VERSION="2.3.0"
SCRIPT_FILE="nmap_tui_v${SCRIPT_VERSION}.sh"

# ── Guard: bash 4+ (associative arrays, mapfile) ──────────────────────────────
# [v2.2.0 FIX] 4.4+: before 4.4, expanding an EMPTY array under `set -u` aborts
# ("unbound variable"), which several code paths (no flags, no targets) hit.
if (( BASH_VERSINFO[0] < 4 || (BASH_VERSINFO[0] == 4 && BASH_VERSINFO[1] < 4) )); then
  echo "Requires bash 4.4+. On macOS: brew install bash" >&2; exit 1
fi

# ── CLI: handled before any terminal/nmap checks so they work in pipes/CI ────
usage(){
  printf '%s\n' \
    "${SCRIPT_FILE} v${SCRIPT_VERSION} — keyboard-driven TUI for nmap" \
    "" \
    "Usage: bash ${SCRIPT_FILE} [--help | --version]" \
    "" \
    "Environment:" \
    "  NMAP_TUI_OUTDIR     directory for saved scans (default: current dir)" \
    "  NMAP_TUI_MAX_LINES  max output lines kept per scan (default: 200000)" \
    "  NMAP_TUI_SCOPE      file of authorised targets (CIDR/host/*.domain); enforced if set" \
    "  NMAP_TUI_AUTOSAVE   1 = also save nmap -oA files for every scan" \
    "" \
    "Only scan networks you own or are explicitly authorised to test."
}
case "${1:-}" in
  -h|--help)    usage; exit 0;;
  -V|--version)
    printf '%s %s\n' "$SCRIPT_FILE" "$SCRIPT_VERSION"
    # [v2.1.0 NEW] self-check: a file named nmap_tui_vX.Y.Z.sh must carry X.Y.Z
    # internally, so a renamed/stale copy is caught instead of silently trusted.
    _base=${0##*/}
    if [[ $_base =~ ^nmap_tui_v([0-9]+\.[0-9]+\.[0-9]+)\.sh$ && ${BASH_REMATCH[1]} != "$SCRIPT_VERSION" ]]; then
      printf 'WARNING: file name says v%s but internal version is v%s\n' \
        "${BASH_REMATCH[1]}" "$SCRIPT_VERSION" >&2
      exit 2
    fi
    exit 0;;
  "") ;;
  *)  echo "Unknown option: $1" >&2; usage >&2; exit 2;;
esac

# ── Guard: nmap must be installed ─────────────────────────────────────────────
if ! command -v nmap &>/dev/null; then
  echo "nmap is not installed. Install it and re-run." >&2; exit 1
fi

# ── Guard: interactive terminal on both ends (else read loops spin) ──────────
if [[ ! -t 0 || ! -t 1 ]]; then
  echo "${SCRIPT_FILE} requires an interactive terminal (stdin and stdout must be a tty)." >&2
  exit 1
fi

# ── [v2.1.0 ROBUST] force a UTF-8 locale ─────────────────────────────────────
# Under LANG unset / LC_ALL=C, ${#str} counts BYTES, so every box title and
# padded column that contains a multi-byte glyph mis-aligned.
ensure_utf8(){
  local cur=${LC_ALL:-${LC_CTYPE:-${LANG:-}}} cand
  case $cur in *[Uu][Tt][Ff]-8*|*[Uu][Tt][Ff]8*) return 0;; esac
  for cand in C.UTF-8 en_US.UTF-8 en_GB.UTF-8; do
    # shellcheck disable=SC2016  # single quotes intentional: expanded by the child bash
    if [[ $(LC_ALL=$cand "$BASH" -c 'printf %s "${#1}"' _ 'é' 2>/dev/null) == 1 ]]; then
      export LC_ALL=$cand
      return 0
    fi
  done
  return 0
}
ensure_utf8

# =============================================================================
# ANSI ESCAPE HELPERS + UI KIT            [v2.3.0 UX] rebuilt design system
# =============================================================================
# Frame: row 1 app bar · row 2 step indicator · body · ROWS-1 message · ROWS keys
ESC=$'\033'
CSI="${ESC}["
R="${CSI}0m"
B="${CSI}1m"
EL2="${CSI}2K"     # erase whole line

cur_hide()    { printf '%s?25l' "$CSI"; }
cur_show()    { printf '%s?25h' "$CSI"; }
cur_goto()    { printf '%s%s;%sH' "$CSI" "$1" "$2"; }     # row col
clear_screen(){ printf '%s0m%s2J%s1;1H' "$CSI" "$CSI" "$CSI"; }
# [v2.1.0 NEW] alternate screen; autowrap OFF so long lines clip, never scroll.
alt_on()  { printf '%s?1049h%s?7l' "$CSI" "$CSI"; }
alt_off() { printf '%s?7h%s?1049l' "$CSI" "$CSI"; }

# [v2.3.0 NEW] NO_COLOR (https://no-color.org): selection falls back to reverse.
mkfg(){ printf -v "$1" '%s38;5;%sm' "$CSI" "$2"; }
mkbg(){ printf -v "$1" '%s48;5;%sm' "$CSI" "$2"; }
# shellcheck disable=SC2034,SC2153  # assigned via printf -v
if [[ -n ${NO_COLOR:-} ]]; then
  F_BORDER="" F_ACC="" F_ACC2="" F_GOOD="" F_WARN="" F_DANGER="" F_MUTED="" F_TXT="" F_INK=""
  B_BAR="${CSI}7m" B_SEL="${CSI}7m" B_CHIP="${CSI}1m"
else
  mkfg F_BORDER 240; mkfg F_ACC 81;    mkfg F_ACC2 214; mkfg F_GOOD 78
  mkfg F_WARN 220;   mkfg F_DANGER 203; mkfg F_MUTED 245; mkfg F_TXT 253
  mkfg F_INK 231;    mkbg B_BAR 236;    mkbg B_SEL 25;    mkbg B_CHIP 239
fi

# strip_ansi STR VAR -> VAR = STR without SGR sequences (pure bash, no fork)
strip_ansi(){ local s=$1; printf -v "$2" '%s' "${s//$'\e'\[*([0-9;])m/}"; }
# fit VAR TEXT MAXW -> VAR = TEXT truncated to MAXW columns with an ellipsis
fit(){
  # locals are prefixed: printf -v writes to the nearest scope, so a local
  # named like the caller's VAR would swallow the result.
  local _fs=$2 _fw=$3
  if (( _fw < 1 )); then _fw=1; fi
  if (( ${#_fs} > _fw )); then _fs="${_fs:0:_fw-1}…"; fi
  printf -v "$1" '%s' "$_fs"
}
# pad VAR TEXT W -> fit AND right-pad to exactly W characters.
# [v2.3.0 FIX] replaces printf '%-Ns', which pads by BYTES and mis-aligned
# any column containing a multi-byte glyph.
pad(){
  local _ps _pp
  fit _ps "$2" "$3"
  printf -v _pp '%*s' $(( $3 - ${#_ps} > 0 ? $3 - ${#_ps} : 0 )) ''
  printf -v "$1" '%s%s' "$_ps" "$_pp"
}
repeat_char(){
  local n=$1 ch=$2 out=""
  if (( n <= 0 )); then return 0; fi
  printf -v out '%*s' "$n" ''
  printf '%s' "${out// /$ch}"
}
put(){ printf '%s%s;%sH%s%s' "$CSI" "$1" "$2" "$3" "$R"; }       # ROW COL TEXT
line_clear(){ printf '%s%s;1H%s%s' "$CSI" "$1" "$R" "$EL2"; }

# =============================================================================
# TERMINAL SIZE / STATE
# =============================================================================
ROWS=24
COLS=80
MIN_COLS=80
MIN_ROWS=24
NEED_REDRAW=0     # set by SIGWINCH / resume-from-suspend; consumed by read_key
FULL_CLEAR=1      # next screen draw must clear the whole screen first
TTY_ACTIVE=0
OLD_STTY=""
CLEANUP_DONE=0
TOAST=""          # one-shot message shown above the key bar
TOAST_C=""

get_size(){
  local sz r c
  # $(...) not `read < <(stty size)`: the latter is stale inside the WINCH trap.
  sz=$(stty size 2>/dev/null) || return 0
  r=${sz% *}; c=${sz#* }
  if [[ $r =~ ^[0-9]+$ && $c =~ ^[0-9]+$ ]] && (( r > 0 && c > 0 )); then
    ROWS=$r; COLS=$c
  fi
}

tty_raw() { stty -echo -icanon min 1 time 0 2>/dev/null || true; }
term_restore(){
  cur_show
  if [[ -n $OLD_STTY ]]; then stty "$OLD_STTY" 2>/dev/null || true; fi
  alt_off
}
tty_setup(){ tty_raw; alt_on; cur_hide; }

ensure_min_terminal_size(){
  get_size
  if (( COLS >= MIN_COLS && ROWS >= MIN_ROWS )); then return 0; fi
  local k rc
  while (( COLS < MIN_COLS || ROWS < MIN_ROWS )); do
    clear_screen
    put 1 1 "${F_WARN}${B}Terminal too small: ${COLS}x${ROWS}"
    put 2 1 "${F_MUTED}Need ${MIN_COLS}x${MIN_ROWS}. Resize, or press Q."
    k=""
    read -rs -n1 -t 0.3 k 2>/dev/null; rc=$?
    # [v2.3.0 FIX] EOF (terminal gone) returned instantly forever: 100% CPU spin.
    if (( rc > 0 && rc <= 128 )); then exit 129; fi
    if [[ $k == [qQ] ]]; then exit 0; fi
    get_size
  done
  NEED_REDRAW=0
  FULL_CLEAR=1
}

# =============================================================================
# FRAME, CARDS, KEY BAR
# =============================================================================
# app_bar CRUMB
app_bar(){
  local left=" ◆ NMAP-TUI ${SCRIPT_VERSION}  │  $1" right user="user" scope="scope off" gap
  if (( EUID == 0 )); then user="root"; fi
  if (( SCOPE_ON )); then scope="SCOPE ON"; fi
  right="$scope  ·  $user  ·  nmap ${NMAP_VERSION} "
  fit left "$left" $(( COLS - ${#right} - 1 ))
  gap=$(( COLS - ${#left} - ${#right} ))
  printf '%s1;1H%s%s%s%s%*s%s%s%s' "$CSI" "$B_BAR" "$F_INK" "$B" "$left" \
    "$gap" '' "$F_MUTED" "$right" "$R"
}

# stepper N  (1..5; 0 = blank row)
stepper(){
  local n=$1 i out=" " names=(Target Profile Review Scan Results)
  line_clear 2
  if (( n == 0 )); then return 0; fi
  for (( i=1; i<=5; i++ )); do
    if (( i < n )); then out+="${F_GOOD}✓ ${names[i-1]}${R}"
    elif (( i == n )); then out+="${F_ACC}${B}● ${names[i-1]}${R}"
    else out+="${F_MUTED}○ ${names[i-1]}${R}"; fi
    if (( i < 5 )); then out+="${F_BORDER}  ──  ${R}"; fi
  done
  put 2 2 "$out"
}

# begin_frame CRUMB STEP
begin_frame(){
  if (( FULL_CLEAR )); then clear_screen; FULL_CLEAR=0; fi
  app_bar "$1"; stepper "$2"
}

# card ROW COL H W [TITLE]  rounded panel; interior is blanked
card(){
  local row=$1 col=$2 h=$3 w=$4 title=${5-} r fill inner
  printf -v inner '%*s' $(( w - 2 )) ''
  fill=${inner// /─}
  if [[ -n $title ]]; then
    fit title "$title" $(( w - 8 ))
    put "$row" "$col" "${F_BORDER}╭─ ${F_ACC2}${B}${title}${R}${F_BORDER} ${fill:0:w-5-${#title}}╮"
  else
    put "$row" "$col" "${F_BORDER}╭${fill}╮"
  fi
  for (( r=row+1; r<row+h-1; r++ )); do
    put "$r" "$col" "${F_BORDER}│${R}${inner}${F_BORDER}│"
  done
  put $(( row + h - 1 )) "$col" "${F_BORDER}╰${fill}╯"
}

# keybar KEY LABEL [KEY LABEL ...]  draws the toast line and the bottom key bar.
# Pairs that don't fit are dropped whole (never a half-cut hint).
keybar(){
  local out="" used=1 need msg
  line_clear $(( ROWS - 1 ))
  if [[ -n $TOAST ]]; then
    fit msg "$TOAST" $(( COLS - 4 ))
    put $(( ROWS - 1 )) 2 "${TOAST_C}${B}${msg}"
  fi
  while (( $# >= 2 )); do
    need=$(( ${#1} + ${#2} + 5 ))
    if (( used + need > COLS )); then break; fi
    out+="${B_CHIP}${F_INK}${B} $1 ${R}${B_BAR}${F_MUTED} $2  "
    used=$(( used + need )); shift 2
  done
  printf '%s%s;1H%s%s %s%s' "$CSI" "$ROWS" "$B_BAR" "$EL2" "$out" "$R"
}
toast(){ TOAST=$2; case $1 in ok) TOAST_C=$F_GOOD;; warn) TOAST_C=$F_WARN;; err) TOAST_C=$F_DANGER;; *) TOAST_C=$F_ACC;; esac; }

# =============================================================================
# STATE
# =============================================================================
TARGET=""
TARGET_KIND="hosts"    # hosts | file
TARGET_FILE=""
SCAN_PROFILE=""
SCAN_RESULTS=""
SCAN_RC=0
SCAN_CANCELLED=0
SCAN_TRUNC=0
SCAN_CMD=""
SCAN_PID=""            # in-flight nmap PID (cleanup() kills it)
SCAN_TMPFILE=""        # in-flight temp file (cleanup() removes it)
declare -a SCAN_ARGV=()
PHASE=0                # 0 menu 1 target 2 profile 3 scanning 4 results 10 history 11 guide 12 about
REJECT_REASON=""
KEY=""
REPLY_LINE=""
SCAN_SNAPFILE=""; SCAN_STATE=""; SCAN_PREV=""; SCAN_PREV_STATE=""; LAST_CUSTOM=""; VIEW_FRESH=0
MENU_SEL=1
PROFILE_SEL=1
NMAP_VERSION="unknown"
MAX_LINES=${NMAP_TUI_MAX_LINES:-200000}
# [v2.3.0 FIX] force base 10 (08000 was "invalid octal") and bound the length.
if [[ ! $MAX_LINES =~ ^[0-9]{1,8}$ ]] || (( 10#$MAX_LINES < 100 )); then MAX_LINES=200000; fi
MAX_LINES=$(( 10#$MAX_LINES ))

# name|description (<=32 cols)|flags|needs-root
declare -A PROFILES
PROFILES[1]="Host Discovery|Ping sweep - find live hosts|-sn|n"
PROFILES[2]="Quick Scan|Top 100 ports, SYN|-sS -F --open|y"
PROFILES[3]="Comprehensive|Top 1000 ports + OS + versions|-sS -sV -O --open|y"
PROFILES[4]="Service Version|Banner-grab open ports|-sV --version-intensity 5|n"
PROFILES[5]="OS Fingerprint|Active OS detection|-O --osscan-guess|y"
PROFILES[6]="UDP Scan|Top 20 UDP ports (slow)|-sU --top-ports 20|y"
PROFILES[7]="Vuln Scripts|NSE vulnerability scripts|-sV --script vuln|n"
PROFILES[8]="Stealth Slow|IDS-evasive FIN scan, slow|-sF -T1|y"
PROFILES[9]="Full Port|All 65535 ports, SYN|-sS -p- --open -T4|y"
PROFILES[10]="Custom|Enter your own nmap flags|CUSTOM|n"
NPROFILES=${#PROFILES[@]}
# [v2.3.0 UX] shown in the profile detail pane
P_NOISE=("" "Low - ping/ARP probes only" "Moderate - 100 ports per host" "High - ports, versions and OS probes"
         "Moderate - talks to every open service" "Moderate - unusual TCP probes" "Low rate, ICMP errors visible"
         "Very high - runs intrusive test scripts" "Low and slow - often logged anyway" "High - every TCP port" "Depends on your flags")
P_TIME=("" "Seconds" "Under a minute per host" "Minutes per host" "Minutes per host" "Under a minute per host"
        "Minutes (UDP is rate limited)" "Many minutes" "Very long (-T1)" "Long" "Depends on your flags")

# [v2.1.0 FIX] history held as parallel arrays; v2.0.0 packed it into one
# '|'-delimited string, which a custom flag containing '|' would mis-split.
declare -a HIST_TS=() HIST_TGT=() HIST_CMD=() HIST_NOTE=() HIST_FLAGS=() HIST_PORTS=()

# [v2.2.0 NEW] feature state
OUTDIR=${NMAP_TUI_OUTDIR:-.}
HIST_FILE="$OUTDIR/.nmap_tui_history"
SCOPE_FILE=${NMAP_TUI_SCOPE:-}
SCOPE_ON=0
declare -a SCOPE_ENTRIES=()
AUTO_OA=0; if [[ ${NMAP_TUI_AUTOSAVE:-0} == 1 ]]; then AUTO_OA=1; fi
OA_BASE=""            # chosen -oA base for the scan in flight ("" => shown as <auto>)
SCAN_OA_NOTE=""
ADDR_COUNT=1
LARGE_ADDR=4096       # at or above this many addresses a scan needs an explicit Y

# =============================================================================
# INPUT
# =============================================================================
# read_key -> $KEY, one of: a literal single key, ENTER, ESC, RESIZE, or a
# normalised escape sequence ($'\x1b[A' etc).
#
# [v2.1.0 FIX/ROBUST]
#  * Polls with a 0.5 s timeout.  A trapped signal runs immediately during a
#    `read -t`, but is DEFERRED during a plain blocking read; polling is what
#    makes live resize and Ctrl+Z resume work.
#  * Checks read's status.  EOF returns 1 with an empty key, which v2.0.0 could
#    not tell apart from Enter (`read` also returns "" for the newline).
#  * Parses SS3 (ESC O A) arrow keys, which some terminals send.
read_key(){
  local k="" rc seq ch
  while true; do
    IFS= read -rs -n1 -t 0.5 k; rc=$?
    if (( rc == 0 )); then break; fi
    if (( rc > 128 )); then                    # timeout (or woken by a trap)
      if (( NEED_REDRAW )); then
        NEED_REDRAW=0; FULL_CLEAR=1; KEY="RESIZE"; return 0
      fi
      k=""; continue
    fi
    exit 129                                   # EOF / I-O error: terminal is gone
  done
  if [[ -z $k || $k == $'\r' ]]; then KEY="ENTER"; return 0; fi
  if [[ $k == $'\x1b' ]]; then
    seq=""
    while IFS= read -rs -n1 -t 0.05 ch; do
      seq+=$ch
      if (( ${#seq} == 1 )); then
        if [[ $ch != '[' && $ch != 'O' ]]; then break; fi   # Alt+<key>
        continue
      fi
      if [[ ${seq:0:1} == 'O' ]]; then break; fi            # SS3: ESC O <final>
      if [[ $ch == [A-Za-z~] ]]; then break; fi             # CSI final byte
      if (( ${#seq} >= 8 )); then break; fi                 # malformed: bail out
    done
    if [[ -z $seq ]]; then KEY="ESC"; return 0; fi
    if [[ ${seq:0:1} == 'O' ]]; then seq="[${seq:1}"; fi    # SS3 -> CSI
    KEY="${ESC}${seq}"
    return 0
  fi
  KEY=$k
}

# =============================================================================
# VALIDATION, ARGV, OUTPUT SANITISING, SAVING
# =============================================================================

# validate_target RAW -> 0/1.  On success sets TARGET, TARGET_KIND, TARGET_FILE.
# [v2.1.0 SEC] the `-iL` branch used to accept ANYTHING after the path except a
# few shell characters, i.e. `-iL f -oN ~/.bashrc` passed validation.  It now
# takes exactly ONE path token from a strict class, must not start with '-',
# and must be a readable regular file.  Every other token must not start with '-'.
validate_target_fmt(){
  local t=$1 path tok
  local -a toks
  REJECT_REASON=""
  t="${t#"${t%%[![:space:]]*}"}"
  t="${t%"${t##*[![:space:]]}"}"
  if [[ -z $t ]]; then REJECT_REASON="Target cannot be empty."; return 1; fi
  if (( ${#t} > 512 )); then REJECT_REASON="Target string is too long."; return 1; fi

  if [[ $t == -iL || $t == -iL[[:space:]]* ]]; then
    if [[ $t =~ ^-iL[[:space:]]+([A-Za-z0-9._/@:+,=-]+)$ ]]; then
      path=${BASH_REMATCH[1]}
      if [[ $path == -* ]]; then REJECT_REASON="File name can't start with '-'."; return 1; fi
      if [[ ! -f $path || ! -r $path ]]; then REJECT_REASON="Can't read file: $path"; return 1; fi
      TARGET=$t; TARGET_KIND="file"; TARGET_FILE=$path
      return 0
    fi
    REJECT_REASON="Use: -iL <file>  (one path; letters, digits and . _ / - only)"
    return 1
  fi
  if [[ $t == -* ]]; then
    REJECT_REASON="Target can't start with '-' (looks like a flag). Use Custom for that."
    return 1
  fi
  if [[ ! $t =~ ^[A-Za-z0-9.:/,_-]+([[:space:]]+[A-Za-z0-9.:/,_-]+)*$ ]]; then
    REJECT_REASON="Target contains characters that aren't allowed."
    return 1
  fi
  read -ra toks <<< "$t"
  for tok in "${toks[@]}"; do
    if [[ $tok == -* ]]; then REJECT_REASON="Target words can't start with '-'."; return 1; fi
  done
  TARGET=$t; TARGET_KIND="hosts"; TARGET_FILE=""
  return 0
}

# ── [v2.2.0 NEW] IPv4 helpers, scope allow-list, address counting ───────────
# ip2int IP VAR -> VAR = 32-bit value; rc 1 if not a dotted quad
ip2int(){
  local ip=$1
  if [[ ! $ip =~ ^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$ ]]; then return 1; fi
  local a=${BASH_REMATCH[1]} b=${BASH_REMATCH[2]} c=${BASH_REMATCH[3]} d=${BASH_REMATCH[4]}
  if (( 10#$a > 255 || 10#$b > 255 || 10#$c > 255 || 10#$d > 255 )); then return 1; fi
  printf -v "$2" '%d' $(( (10#$a << 24) | (10#$b << 16) | (10#$c << 8) | 10#$d ))
}
# cidr_range TOKEN LOVAR HIVAR -> inclusive integer range of a.b.c.d[/n]
# (callers must not pass variable names that clash with this function's locals)
cidr_range(){
  local _t=$1 _ip _n=32 _base _size
  _ip=${_t%%/*}
  if [[ $_t == */* ]]; then _n=${_t#*/}; fi
  if [[ ! $_n =~ ^[0-9]{1,2}$ ]] || (( 10#$_n > 32 )); then return 1; fi
  _n=$(( 10#$_n ))
  ip2int "$_ip" _base || return 1
  _size=$(( 1 << (32 - _n) ))
  _base=$(( _base & ~(_size - 1) & 0xFFFFFFFF ))
  printf -v "$2" '%d' "$_base"
  printf -v "$3" '%d' $(( _base + _size - 1 ))
}

# scope_load: fail CLOSED - an unreadable/empty scope file authorises nothing.
scope_load(){
  local line
  SCOPE_ENTRIES=(); SCOPE_ON=0
  if [[ -z $SCOPE_FILE ]]; then return 0; fi
  SCOPE_ON=1
  if [[ ! -f $SCOPE_FILE || ! -r $SCOPE_FILE ]]; then return 1; fi
  while IFS= read -r line || [[ -n $line ]]; do
    line=${line%%#*}; line=${line//[[:space:]]/}
    if [[ -n $line ]]; then SCOPE_ENTRIES+=("${line,,}"); fi
  done < "$SCOPE_FILE"
  return 0
}

# scope_check_token TOK -> rc 0 if inside scope. Only IPv4 addr/CIDR and plain
# hostnames can be proven; ranges, IPv6 and anything else are refused.
scope_check_token(){
  local tok=${1,,} e lo hi slo shi
  if cidr_range "$tok" lo hi; then
    for e in "${SCOPE_ENTRIES[@]}"; do
      if cidr_range "$e" slo shi && (( lo >= slo && hi <= shi )); then return 0; fi
    done
  elif [[ $tok =~ ^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$ && $tok == *[a-z]* ]]; then
    for e in "${SCOPE_ENTRIES[@]}"; do
      if [[ $e == "$tok" ]]; then return 0; fi
      if [[ $e == \*.* && $tok == *"${e#\*}" ]]; then return 0; fi
    done
  else
    REJECT_REASON="Can't verify '$1' against scope (ranges and IPv6 aren't supported while scope is on)."
    return 1
  fi
  REJECT_REASON="'$1' is outside the authorised scope (${SCOPE_FILE})."
  return 1
}

# scope_check_target: every host token (or every token inside an -iL file).
scope_check_target(){
  local tok line n=0
  local -a toks
  if (( ! SCOPE_ON )); then return 0; fi
  if [[ $TARGET_KIND == file ]]; then
    while IFS= read -r line || [[ -n $line ]]; do
      n=$(( n + 1 ))
      if (( n > 10000 )); then REJECT_REASON="Target file too large to verify against scope."; return 1; fi
      line=${line%%#*}; read -ra toks <<< "${line//$'\r'/ }"   # [v2.3.0 FIX] CRLF
      for tok in "${toks[@]}"; do
        scope_check_token "$tok" || return 1
      done
    done < "$TARGET_FILE"
    return 0
  fi
  read -ra toks <<< "$TARGET"
  for tok in "${toks[@]}"; do
    scope_check_token "$tok" || return 1
  done
  return 0
}

# validate_target RAW: format check, then scope check (clears TARGET on refusal)
validate_target(){
  if ! validate_target_fmt "$1"; then return 1; fi
  if ! scope_check_target; then TARGET=""; TARGET_FILE=""; return 1; fi
  return 0
}

# flags_need_root FLAGS -> rc 0 if any flag needs raw sockets
flags_need_root(){
  local t
  local -a fl
  read -ra fl <<< "$1"
  for t in "${fl[@]}"; do
    case $t in
      -sS|-sU|-sF|-sN|-sX|-sA|-sW|-sM|-sY|-sZ|-O|--osscan-guess|--osscan-limit) return 0;;
    esac
  done
  return 1
}
# nonroot_fallback: rewrite SCAN_PROFILE for an unprivileged run (SYN -> connect,
# drop OS detection). rc 1 when the scan type has no unprivileged equivalent.
nonroot_fallback(){
  local t
  local -a fl out=()
  if [[ $SCAN_PROFILE == *[\"\']* ]]; then return 1; fi    # don't rewrite quoted flags
  read -ra fl <<< "$SCAN_PROFILE"
  for t in "${fl[@]}"; do
    case $t in
      -sS) out+=(-sT);;
      -O|--osscan-guess|--osscan-limit) ;;
      -sU|-sF|-sN|-sX|-sA|-sW|-sM|-sY|-sZ) return 1;;
      *) out+=("$t");;
    esac
  done
  if (( ${#out[@]} == 0 )); then return 1; fi
  SCAN_PROFILE="${out[*]}"
  return 0
}

# pick_oa_base -> OA_BASE: unpredictable name in OUTDIR, none of the three
# output files may exist (nmap itself would follow a pre-planted symlink).
pick_oa_base(){
  local dir=$OUTDIR slug ts cand
  OA_BASE=""
  ( umask 077; mkdir -p -- "$dir" ) 2>/dev/null
  if [[ ! -d $dir || ! -w $dir ]]; then return 1; fi
  if [[ $dir == -* ]]; then dir="./$dir"; fi
  slug=$(sanitize_slug "$TARGET"); ts=$(date +%Y%m%d_%H%M%S)
  for _ in 1 2 3 4 5; do
    cand="$dir/nmap_${ts}_${slug}_${RANDOM}${RANDOM}"
    if [[ ! -e $cand.nmap && ! -L $cand.nmap && ! -e $cand.gnmap && ! -L $cand.gnmap \
       && ! -e $cand.xml && ! -L $cand.xml ]]; then OA_BASE=$cand; return 0; fi
  done
  return 1
}

# build_scan_argv -> SCAN_ARGV, SCAN_CMD.
# [v2.1.0 FIX] v2.0.0 always put `--` before the target words, which turned the
# documented `-iL file` form into two hostnames ("-iL", "<file>") — real nmap
# answers `Failed to resolve "-iL"`.  File targets are now passed as an option.
build_scan_argv(){
  local tok all6=1
  local -a flags=() targets=()
  split_args "$SCAN_PROFILE" || true          # [v2.3.0] quote-aware
  flags=("${ARGS[@]}")
  SCAN_ARGV=("${flags[@]}")
  # [v2.2.0 NEW] optional -oA; must precede `--`. "<auto>" is a preview placeholder.
  if (( AUTO_OA )); then SCAN_ARGV+=(-oA "${OA_BASE:-<auto>}"); fi
  if [[ $TARGET_KIND == file ]]; then
    SCAN_ARGV+=(-iL "$TARGET_FILE")
  else
    read -ra targets <<< "$TARGET"
    # [v2.1.0 ROBUST] IPv6 literals need -6, or nmap reports "Failed to resolve".
    for tok in "${targets[@]}"; do [[ $tok == *:* ]] || all6=0; done
    if (( all6 )) && [[ " ${flags[*]} " != *" -6 "* ]]; then SCAN_ARGV+=(-6); fi
    SCAN_ARGV+=(-- "${targets[@]}")
  fi
  local a; SCAN_CMD="nmap"
  for a in "${SCAN_ARGV[@]}"; do
    if [[ -z $a || $a == *[[:space:]]* ]]; then SCAN_CMD+=" \"$a\""; else SCAN_CMD+=" $a"; fi
  done
}

# sanitize_output FILE MAXLINES -> stdout.
# [v2.1.0 SEC] Scan output carries bytes controlled by the *remote* side
# (banners, DNS names, NSE script output).  Raw ESC sequences could clear or
# redraw the screen, set the title, or fake UI.  Strip every C0 control (incl.
# ESC, CR, DEL) and C1 controls (UTF-8 C2 80..9F) in the C locale; tabs -> 4
# spaces; `q` is the LAST sed command so the final kept line is sanitised too.
sanitize_stream(){ sanitize_output - "$MAX_LINES"; }
sanitize_output(){
  local tab c2 lo hi
  tab=$(printf '\t'); c2=$(printf '\302'); lo=$(printf '\200'); hi=$(printf '\237')
  LC_ALL=C sed -e "s/${tab}/    /g" \
               -e 's/[[:cntrl:]]//g' \
               -e "s/${c2}[${lo}-${hi}]//g" \
               -e "${2}q" "$1"
}

# colorize: stdin -> stdout, one awk pass (v2.0.0 used 9 chained sed expressions
# that also coloured "open" inside words and arbitrary banner text).
colorize(){
  awk -v G="${F_GOOD}${B}" -v D="$F_DANGER" -v Y="$F_WARN" -v H="${F_ACC}${B}" \
      -v T="${F_ACC2}${B}" -v Z="$R" '
    /^[0-9]+\/(tcp|udp|sctp)[ \t]/ {
      st = $2; c = Y
      if (st == "open") c = G; else if (st == "closed") c = D
      p = index($0, st)
      print substr($0, 1, p - 1) c st Z substr($0, p + length(st)); next
    }
    /^Nmap scan report for/        { print H $0 Z; next }
    /^Host is up/                  { print G $0 Z; next }
    /^Host seems down/             { print D $0 Z; next }
    /^(OS details|Service Info|Running|Aggressive OS guesses):/ { print T $0 Z; next }
    /VULNERABLE/                   { gsub(/VULNERABLE/, D "&" Z); print; next }
    { print }'
}

# sanitize_slug STR -> [A-Za-z0-9_] only, max 40 chars (filenames only)
sanitize_slug(){ local s=$1; s="${s//[^A-Za-z0-9]/_}"; printf '%s' "${s:0:40}"; }

# write_unique SUFFIX EXT BODY -> prints the file written (rc 0) or nothing (rc 1).
# [v2.1.0 SEC] v2.0.0 checked `[[ -e ]]` then wrote with `>`: a dangling symlink
# planted at the predictable name passed the check and the write followed it to
# an attacker-chosen path (and two instances could race).  Now the create itself
# is the atomic test: noclobber => O_EXCL, which refuses existing files AND
# symlinks; on collision the next suffix is tried.  Mode 0600, dir 0700 if new.
# [v2.1.0 NEW] collision suffix is _2, _3 (not _vN) so it can't be mistaken for
# the tool version in nmap_tui_vX.Y.Z.sh.
# [v2.2.0 REFACTOR] generalised so the .txt record and the .md report share it.
write_unique(){
  local suffix=$1 ext=$2 body=$3 dir=$OUTDIR slug ts base cand n=1
  ( umask 077; mkdir -p -- "$dir" ) 2>/dev/null
  if [[ ! -d $dir || ! -w $dir ]]; then return 1; fi
  slug=$(sanitize_slug "$TARGET")
  ts=$(date +%Y%m%d_%H%M%S)
  base="nmap_${ts}_${slug}${suffix}"
  while (( n <= 999 )); do
    if (( n == 1 )); then cand="$dir/${base}.${ext}"; else cand="$dir/${base}_${n}.${ext}"; fi
    if ( set -o noclobber; umask 077; printf '%s\n' "$body" > "$cand" ) 2>/dev/null; then
      printf '%s' "$cand"; return 0
    fi
    # Failed. A collision (file or symlink exists) => try next suffix; anything
    # else (permissions, disk full) => give up instead of looping.
    if [[ ! -e $cand && ! -L $cand ]]; then return 1; fi
    n=$(( n + 1 ))
  done
  return 1
}

save_results(){
  local header
  header=$(printf '# nmap-tui scan record\n# Saved: %s\n# Target: %s\n# Command: %s\n# nmap exit status: %s%s\n# Generated by: %s (v%s)\n# ----------------------------------------' \
    "$(date '+%Y-%m-%dT%H:%M:%S%z')" "$TARGET" "$SCAN_CMD" "$SCAN_RC" \
    "$( (( SCAN_CANCELLED )) && printf ' (cancelled by user)' )" "$SCRIPT_FILE" "$SCRIPT_VERSION")
  write_unique "" txt "${header}"$'\n\n'"${SCAN_RESULTS}"
}

# [v2.2.0 NEW] make_report -> Markdown on stdout: header + one table per host of
# its open ports.  Remote-controlled strings (host names, banners) are
# backslash-escaped so they can't inject Markdown/HTML into the report.
make_report(){
  # shellcheck disable=SC2016  # backticks are literal Markdown, not command substitution
  printf '# nmap scan report\n\n- **Target:** `%s`\n- **Command:** `%s`\n- **Date:** %s\n- **nmap exit status:** %s\n- **Generated by:** %s (v%s)\n' \
    "$TARGET" "$SCAN_CMD" "$(date '+%Y-%m-%d %H:%M:%S')" "$SCAN_RC" "$SCRIPT_FILE" "$SCRIPT_VERSION"
  printf '%s\n' "$SCAN_RESULTS" | awk '
    function esc(x) { gsub(/[|`<>\\]/, "\\\\&", x); return x }
    function endhost() { if (inhost && !rows) print "_No open ports reported._"; }
    /^Nmap scan report for/ { endhost(); print "\n## " esc(substr($0, 22)) "\n"; hdr = 0; rows = 0; inhost = 1; next }
    /^[0-9]+\/(tcp|udp|sctp)[ \t]+open/ {
      if (!hdr) { print "| Port | State | Service | Detail |"; print "|---|---|---|---|"; hdr = 1 }
      d = ""; for (i = 4; i <= NF; i++) d = d (i > 4 ? " " : "") $i
      print "| " $1 " | " esc($2) " | " esc($3) " | " esc(d) " |"; rows++; next }
    /^(OS details|Service Info|Running|Aggressive OS guesses):/ { print "\n**" esc($0) "**" }
    END { endhost() }'
}

# [v2.2.0 NEW] persistent history.  One TSV line per scan; fields are re-validated
# on load (a tampered file can't inject targets/flags); symlinks are refused;
# appends stop at 1 MiB so loading stays cheap.
hist_append(){      # ts note target flags state
  local f=$HIST_FILE sz
  if [[ -L $f ]]; then return 1; fi
  ( umask 077; mkdir -p -- "$OUTDIR" ) 2>/dev/null
  if [[ -f $f ]]; then
    sz=$(wc -c < "$f" 2>/dev/null); if (( ${sz:-0} > 1048576 )); then return 1; fi
  fi
  ( umask 077; printf '%s\t%s\t%s\t%s\t%s\n' "$1" "$2" "${3//[[:cntrl:]]/}" "${4//[[:cntrl:]]/ }" "${5:--}" >> "$f" ) 2>/dev/null
}
hist_load(){
  local f=$HIST_FILE ts note tgt flags ports cmd n start
  local sv_t=$TARGET sv_k=$TARGET_KIND sv_f=$TARGET_FILE
  local -a lines
  if [[ ! -f $f || -L $f || ! -r $f ]]; then return 0; fi
  mapfile -t lines < "$f"
  start=$(( ${#lines[@]} - 200 )); if (( start < 0 )); then start=0; fi
  for (( n=start; n<${#lines[@]}; n++ )); do
    ts="" note="" tgt="" flags="" ports=""
    IFS=$'\t' read -r ts note tgt flags ports <<< "${lines[n]}"
    if [[ ! $ts =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}\ [0-9:]{8}$ ]]; then continue; fi
    if [[ ! $note =~ ^(ok|cancelled|exit\ [0-9]+)$ ]]; then continue; fi
    if [[ ! $flags =~ ^[A-Za-z0-9\ ._,:/=@+%\"\'!*?-]*$ ]] || ! split_args "$flags"; then continue; fi
    ports=${ports:--}
    if [[ $ports != "*" && ! $ports =~ ^[A-Za-z0-9.:_,/-]+$ ]]; then ports=-; fi
    if ! validate_target "$tgt"; then continue; fi
    if [[ $TARGET_KIND == file ]]; then cmd="nmap $flags $TARGET"; else cmd="nmap $flags -- $TARGET"; fi
    HIST_TS+=("$ts"); HIST_TGT+=("$TARGET"); HIST_CMD+=("$cmd"); HIST_NOTE+=("$note"); HIST_FLAGS+=("$flags"); HIST_PORTS+=("$ports")
  done
  TARGET=$sv_t; TARGET_KIND=$sv_k; TARGET_FILE=$sv_f
  return 0
}

# =============================================================================
# ── [v2.3.0] argument splitting, scope-safe flags, counting ──────────────────
# split_args STRING -> ARGS array. Understands '...', "..." and backslash like a
# shell, but performs NO expansion and never uses eval. rc 1 = unbalanced quote.
# [v2.3.0 FIX] `read -ra` broke --script "default and safe" into pieces.
ARGS=()
split_args(){
  local s=$1 i c q="" cur="" have=0
  ARGS=()
  for (( i=0; i<${#s}; i++ )); do
    c=${s:i:1}
    if [[ -n $q ]]; then
      if [[ $c == "$q" ]]; then q=""; else cur+=$c; fi
    elif [[ $c == [\'\"] ]]; then q=$c; have=1
    elif [[ $c == \\ ]] && (( i + 1 < ${#s} )); then i=$(( i + 1 )); cur+=${s:i:1}; have=1
    elif [[ $c == [[:space:]] ]]; then
      if (( have )); then ARGS+=("$cur"); cur=""; have=0; fi
    else cur+=$c; have=1; fi
  done
  if [[ -n $q ]]; then return 1; fi
  if (( have )); then ARGS+=("$cur"); fi
  return 0
}

# flags_allowed_in_scope FLAGS: with a scope file active only the built-in
# profiles (or their unprivileged rewrites) may run.
flags_allowed_in_scope(){
  local want=$1 i name desc flags root save=$SCAN_PROFILE alt
  if (( ! SCOPE_ON )); then return 0; fi
  for (( i=1; i<=NPROFILES; i++ )); do
    IFS='|' read -r name desc flags root <<< "${PROFILES[$i]}"
    if [[ $flags == CUSTOM ]]; then continue; fi
    if [[ $want == "$flags" ]]; then return 0; fi
    SCAN_PROFILE=$flags
    if nonroot_fallback; then alt=$SCAN_PROFILE; SCAN_PROFILE=$save; if [[ $want == "$alt" ]]; then return 0; fi; fi
    SCAN_PROFILE=$save
  done
  REJECT_REASON="Scope is on: only built-in profiles can run (these flags are custom)."
  return 1
}

# flags_add_targets FLAGS -> rc 0 if Custom flags bring their own targets
flags_add_targets(){
  local t
  split_args "$1" || return 1
  for t in "${ARGS[@]}"; do
    case $t in
      -iR|-iL) return 0;;
      [0-9]*.[0-9*]*.*|*.*/[0-9]*) return 0;;
    esac
  done
  return 1
}

# token_count TOK -> TCOUNT addresses named by one nmap target token
# [v2.3.0 FIX] name/16, octet lists (10.0.0,1.1-9) and -iL contents were counted
# as 1, silently bypassing the large-scan guard.
TCOUNT=1
token_count(){
  local tok=$1 base p="" o item a b n prod=1
  local -a oct items
  TCOUNT=1
  base=${tok%%/*}; if [[ $tok == */* ]]; then p=${tok#*/}; fi
  if [[ $base == *:* ]]; then
    if [[ $p =~ ^[0-9]{1,3}$ ]] && (( 10#$p <= 112 )); then TCOUNT=1000000; fi
    return 0
  fi
  if [[ $p =~ ^[0-9]{1,2}$ ]] && (( 10#$p <= 32 )); then TCOUNT=$(( 1 << (32 - 10#$p) )); return 0; fi
  if [[ $base =~ ^[0-9*,-]+\.[0-9*,-]+\.[0-9*,-]+\.[0-9*,-]+$ ]]; then
    IFS=. read -ra oct <<< "$base"
    for o in "${oct[@]}"; do
      IFS=, read -ra items <<< "$o"; n=0
      for item in "${items[@]}"; do
        if [[ $item == '*' ]]; then n=$(( n + 256 ))
        elif [[ $item == *-* ]]; then
          a=${item%%-*}; b=${item#*-}; a=${a:-0}; b=${b:-255}
          if [[ $a =~ ^[0-9]{1,3}$ && $b =~ ^[0-9]{1,3}$ ]] && (( 10#$b >= 10#$a )); then n=$(( n + 10#$b - 10#$a + 1 )); else n=$(( n + 1 )); fi
        else n=$(( n + 1 )); fi
      done
      if (( n > 256 )); then n=256; fi
      prod=$(( prod * (n > 0 ? n : 1) ))
    done
    TCOUNT=$prod
  fi
}

addr_count(){
  local tok n=0 seen=0 line
  local -a toks
  if [[ $TARGET_KIND == file ]]; then
    while IFS= read -r line || [[ -n $line ]]; do
      seen=$(( seen + 1 )); line=${line%%#*}
      read -ra toks <<< "${line//$'\r'/ }"
      for tok in "${toks[@]}"; do token_count "$tok"; n=$(( n + TCOUNT )); done
      # stop early: beyond the guard threshold the exact figure doesn't matter
      if (( n >= LARGE_ADDR || seen >= 10000 )); then break; fi
    done < "$TARGET_FILE"
  else
    read -ra toks <<< "$TARGET"
    for tok in "${toks[@]}"; do token_count "$tok"; n=$(( n + TCOUNT )); done
  fi
  ADDR_COUNT=$n
}

# ── [v2.3.0 NEW] result parsing, change detection, CSV ───────────────────────
# parse_results -> TSV: H host | U host | P host port state service version
parse_results(){
  printf '%s\n' "$SCAN_RESULTS" | awk -v OFS='\t' '
    /^Nmap scan report for / { h = substr($0, 22); ip = $NF; gsub(/[()]/, "", ip); print "H", h, "-", "-", "-", "-"; next }
    /^Host is up/ { print "U", ip, "-", "-", "-", "-"; next }
    /^[0-9]+\/(tcp|udp|sctp)[ \t]/ {
      v = ""; for (i = 4; i <= NF; i++) v = v (i > 4 ? " " : "") $i
      print "P", ip, $1, $2, ($3 == "" ? "-" : $3), (v == "" ? " " : v) }'
}
# extract_state -> "host/port/proto,host/up,..." ("-" if none; "*" if too large)
extract_state(){
  local s
  s=$(parse_results | awk -F'\t' '
    { h = $2; gsub(/[^A-Za-z0-9.:_-]/, "", h) }
    $1 == "U" { print h "/up" }
    $1 == "P" && $4 == "open" { print h "/" $3 }' | LC_ALL=C sort -u | tr '\n' ',')
  s=${s%,}
  if (( ${#s} > 8000 )); then s="*"; fi
  printf '%s' "${s:--}"
}
# find_previous: newest earlier OK entry with identical target and flags
find_previous(){
  local i
  SCAN_PREV=""; SCAN_PREV_STATE=""
  for (( i=${#HIST_TS[@]}-1; i>=0; i-- )); do
    if [[ ${HIST_TGT[i]} == "$TARGET" && ${HIST_FLAGS[i]} == "$SCAN_PROFILE" \
          && ${HIST_NOTE[i]} == ok && ${HIST_PORTS[i]} != "*" ]]; then
      SCAN_PREV=${HIST_TS[i]}; SCAN_PREV_STATE=${HIST_PORTS[i]}; return 0
    fi
  done
}
# make_csv: [SEC] every field quoted; spreadsheet formula prefixes neutralised
# (service banners are attacker-controlled).
make_csv(){
  printf 'host,port,state,service,version\n'
  parse_results | awk -F'\t' '
    function q(x) { sub(/[ \t]+$/, "", x); if (x ~ /^[ \t]*[=+@-]/) x = "\047" x; gsub(/"/, "\"\"", x); return "\"" x "\"" }
    $1 == "P" { print q($2) "," q($3) "," q($4) "," q($5) "," q($6) }'
}

# hist_add TS NOTE: memory + disk
hist_add(){
  HIST_TS+=("$1"); HIST_TGT+=("$TARGET"); HIST_CMD+=("$SCAN_CMD"); HIST_NOTE+=("$2")
  HIST_FLAGS+=("$SCAN_PROFILE"); HIST_PORTS+=("$SCAN_STATE")
  hist_append "$1" "$2" "$TARGET" "$SCAN_PROFILE" "$SCAN_STATE" || toast warn "History not saved (check ${HIST_FILE})."
}

# ── [v2.3.0 NEW] built-in line editor ────────────────────────────────────────
# line_edit ROW COL LABEL WIDTH INITIAL -> REPLY_LINE
#   rc 0 Enter · 1 Esc (cancel) · 2 terminal resized (text preserved)
# Replaces the kernel's canonical mode: Esc cancels, arrows/Home/End/Delete work,
# long input scrolls inside the field instead of overwriting the frame, and
# Ctrl+Z/fg no longer left the prompt in raw no-echo mode.
EDIT_HISTORY=()
line_edit(){
  local row=$1 col=$2 label=$3 w=$4 buf=$5 cur start=0 room view hi=-1 x
  cur=${#buf}
  room=$(( w - ${#label} - 2 ))
  cur_show
  while true; do
    if (( cur < start )); then start=$cur; fi
    if (( cur - start >= room )); then start=$(( cur - room + 1 )); fi
    pad view "${buf:start:room}" "$room"
    put "$row" "$col" "${F_ACC}${B}${label}${R} ${F_TXT}${view}"
    x=$(( col + ${#label} + 1 + cur - start ))
    cur_goto "$row" "$x"
    read_key
    case $KEY in
      ENTER)   REPLY_LINE=$buf; cur_hide; return 0;;
      ESC)     REPLY_LINE=""; cur_hide; return 1;;
      RESIZE)  REPLY_LINE=$buf; cur_hide; return 2;;
      $'\x7f'|$'\b') if (( cur > 0 )); then buf=${buf:0:cur-1}${buf:cur}; cur=$(( cur - 1 )); fi;;
      "${ESC}[3~")   buf=${buf:0:cur}${buf:cur+1};;
      "${ESC}[D")    if (( cur > 0 )); then cur=$(( cur - 1 )); fi;;
      "${ESC}[C")    if (( cur < ${#buf} )); then cur=$(( cur + 1 )); fi;;
      "${ESC}[H"|"${ESC}[1~"|$'\x01') cur=0;;
      "${ESC}[F"|"${ESC}[4~"|$'\x05') cur=${#buf};;
      $'\x15') buf=""; cur=0;;
      "${ESC}[A"|"${ESC}[B")
        if (( ${#EDIT_HISTORY[@]} )); then
          if [[ $KEY == "${ESC}[A" ]]; then hi=$(( hi + 1 < ${#EDIT_HISTORY[@]} ? hi + 1 : hi ))
          else hi=$(( hi > 0 ? hi - 1 : 0 )); fi
          buf=${EDIT_HISTORY[hi]}; cur=${#buf}
        fi;;
      *) if (( ${#KEY} == 1 )) && [[ $KEY != [[:cntrl:]] ]] && (( ${#buf} < 512 )); then
           buf=${buf:0:cur}${KEY}${buf:cur}; cur=$(( cur + 1 ))
         fi;;
    esac
  done
}

# =============================================================================
# PAGER (results, guide)                  [v2.3.0 UX] tabs, wrapping, re-flow
# =============================================================================
PG_LINES=()
PG_PAT=""
PG_CRUMB=""
PG_STEP=0
PG_TABS=()      # tab names ("" = no tab strip)
PG_TAB=0
PG_BUILD=""     # function: rebuild PG_LINES for the current tab/width
PG_HOOK=""      # function(key): rc 0 = keep paging, rc 1 = leave
PG_KEYS=()

# [v2.3.0 FIX] lines wider than the terminal were silently CLIPPED (autowrap is
# off), hiding the end of version banners and script output.  Wrap them.
# Input: PG_LINES of PLAIN text.
wrap_lines(){
  local w=$(( COLS - 3 )) l out=()
  for l in "${PG_LINES[@]}"; do
    while (( ${#l} > w )); do out+=("${l:0:w}"); l="    ${l:w}"; done
    out+=("$l")
  done
  PG_LINES=("${out[@]}")
}

# pager_find DIR INCLUSIVE (uses pager()'s offset/total via dynamic scoping)
pager_find(){
  local dir=$1 incl=$2 i plain pat=${PG_PAT,,}
  if [[ -z $pat ]]; then toast warn "No search term yet - press /"; return 0; fi
  for (( i = offset + (1 - incl) * dir; i >= 0 && i < total; i += dir )); do
    strip_ansi "${PG_LINES[i]}" plain
    if [[ ${plain,,} == *"$pat"* ]]; then offset=$i; toast ok "'${PG_PAT}' found at line $(( i + 1 ))"; return 0; fi
  done
  toast warn "No more matches for '${PG_PAT}'"
}

pager(){
  local total offset=0 page_h top max_off i end buf rebuild=1 rc x t sb_h sb_y pos
  while true; do
    ensure_min_terminal_size
    if (( rebuild )); then
      "$PG_BUILD"; rebuild=0; FULL_CLEAR=1
    fi
    begin_frame "$PG_CRUMB" "$PG_STEP"
    total=${#PG_LINES[@]}
    top=3
    if (( ${#PG_TABS[@]} > 0 )); then
      line_clear 3; x=2
      for (( i=0; i<${#PG_TABS[@]}; i++ )); do
        t=" $(( i + 1 )) ${PG_TABS[i]} "
        if (( i == PG_TAB )); then put 3 "$x" "${B_SEL}${F_INK}${B}${t}"; else put 3 "$x" "${F_MUTED}${t}"; fi
        x=$(( x + ${#t} + 1 ))
      done
      put 4 1 "${F_BORDER}$(repeat_char "$COLS" '─')"
      top=5
    fi
    page_h=$(( ROWS - top - 1 ))
    max_off=$(( total - page_h )); if (( max_off < 0 )); then max_off=0; fi
    if (( offset > max_off )); then offset=$max_off; fi
    end=$(( offset + page_h )); if (( end > total )); then end=$total; fi

    buf=""   # one write per frame
    for (( i=0; i<page_h; i++ )); do
      printf -v pos '%s%s;1H' "$CSI" $(( top + i ))
      buf+="${pos}${R}${EL2}"
      if (( offset + i < total )); then buf+=" ${PG_LINES[offset+i]}${R}"; fi
    done
    if (( total > page_h )); then           # scrollbar
      sb_h=$(( page_h * page_h / total )); if (( sb_h < 1 )); then sb_h=1; fi
      sb_y=$(( max_off > 0 ? offset * (page_h - sb_h) / max_off : 0 ))
      for (( i=0; i<page_h; i++ )); do
        printf -v pos '%s%s;%sH' "$CSI" $(( top + i )) "$COLS"
        if (( i >= sb_y && i < sb_y + sb_h )); then buf+="${pos}${F_ACC}█${R}"
        else buf+="${pos}${F_BORDER}│${R}"; fi
      done
    fi
    printf '%s' "$buf"
    if [[ -z $TOAST ]]; then TOAST="Lines $(( total ? offset + 1 : 0 ))-${end} of ${total}"; TOAST_C=$F_MUTED; fi
    keybar "${PG_KEYS[@]}"
    TOAST=""

    read_key
    case $KEY in
      "${ESC}[A"|k)         if (( offset > 0 )); then offset=$(( offset - 1 )); fi;;
      "${ESC}[B"|j|ENTER)   if (( offset < max_off )); then offset=$(( offset + 1 )); fi;;
      "${ESC}[5~"|b)        offset=$(( offset - (page_h - 1) )); if (( offset < 0 )); then offset=0; fi;;
      "${ESC}[6~"|' '|f)    offset=$(( offset + (page_h - 1) )); if (( offset > max_off )); then offset=$max_off; fi;;
      "${ESC}[H"|"${ESC}[1~"|g)  offset=0;;
      "${ESC}[F"|"${ESC}[4~"|G)  offset=$max_off;;
      RESIZE)               rebuild=1;;
      $'\t'|"${ESC}[C")     if (( ${#PG_TABS[@]} )); then PG_TAB=$(( (PG_TAB + 1) % ${#PG_TABS[@]} )); offset=0; rebuild=1; fi;;
      "${ESC}[Z"|"${ESC}[D") if (( ${#PG_TABS[@]} )); then PG_TAB=$(( (PG_TAB + ${#PG_TABS[@]} - 1) % ${#PG_TABS[@]} )); offset=0; rebuild=1; fi;;
      [1-9])                if (( KEY <= ${#PG_TABS[@]} )); then PG_TAB=$(( KEY - 1 )); offset=0; rebuild=1; fi;;
      '/')                  line_clear $(( ROWS - 1 ))
                            if line_edit $(( ROWS - 1 )) 2 "Find" $(( COLS - 3 )) "" && [[ -n $REPLY_LINE ]]; then
                              PG_PAT=$REPLY_LINE; pager_find 1 1
                            fi;;
      '.')                  pager_find 1 0;;
      ',')                  pager_find -1 0;;
      '?')                  screen_help; FULL_CLEAR=1;;
      q|Q|ESC)              return 0;;
      *)
        if [[ -n $PG_HOOK ]]; then
          "$PG_HOOK" "$KEY"; rc=$?
          if (( rc != 0 )); then return 0; fi
        fi;;
    esac
  done
}

# =============================================================================
# OVERLAYS AND SCREENS
# =============================================================================
screen_help(){
  local i w=64 col rows=(
    "↑ ↓  j k|Move / scroll one line"
    "PgUp PgDn  Space b|Page"
    "Home End  g G|Jump to top / bottom"
    "Enter|Select or confirm"
    "Esc  b|Back one step"
    "q|Back to menu (quit from the menu)"
    "Tab  ← →  1-3|Switch result views"
    "/  .  ,|Find, next, previous"
    "s  r  e|Save text, Markdown report, CSV"
    "c|Cancel a running scan"
    "Ctrl+Z / fg|Suspend and resume"
    "Ctrl+C|Quit immediately"
  )
  col=$(( (COLS - w) / 2 + 1 ))
  clear_screen; app_bar "Keyboard help"
  card 3 "$col" $(( ${#rows[@]} + 4 )) "$w" "Keyboard shortcuts"
  for (( i=0; i<${#rows[@]}; i++ )); do
    local k; pad k "${rows[i]%%|*}" 22
    put $(( 5 + i )) $(( col + 3 )) "${F_ACC}${B}${k}${R}${F_TXT}${rows[i]#*|}"
  done
  TOAST=""; keybar "Any key" "close"
  read_key
  FULL_CLEAR=1
}

# ── Main menu ─────────────────────────────────────────────────────────────────
screen_menu(){
  local w=72 col i y label desc key out scope
  local -a items=(
    "1|New scan|Guided: target, profile, review, run"
    "2|History|Browse and re-run previous scans"
    "3|Methodology|Six-phase network mapping guide"
    "4|About & legal|Authorisation and environment"
    "q|Quit|Restore the terminal and exit"
  )
  col=$(( (COLS - w) / 2 + 1 ))
  begin_frame "Home" 0
  put 4 "$col" "${F_ACC2}${B}◆ Network Mapping Console"
  put 5 "$col" "${F_MUTED}A guided, safety-first front end for nmap. Authorised targets only."
  card 7 "$col" 12 "$w" "Main menu"
  for (( i=0; i<${#items[@]}; i++ )); do
    IFS='|' read -r key label desc <<< "${items[i]}"
    y=$(( 8 + i * 2 ))
    pad label "$label" 16; pad desc "$desc" 44
    if (( i + 1 == MENU_SEL )); then
      put "$y" $(( col + 2 )) "${B_SEL}${F_INK}${B} ▸ ${key}  ${label} ${desc} "
    else
      put "$y" $(( col + 2 )) "   ${F_ACC}${B}${key}${R}  ${F_TXT}${label} ${F_MUTED}${desc} "
    fi
  done
  if (( SCOPE_ON )); then scope="${F_GOOD}scope: ${SCOPE_FILE}"; else scope="${F_WARN}scope: not enforced"; fi
  fit out "Output: ${OUTDIR}   ·   ${#HIST_TS[@]} scans in history" "$w"
  put 20 "$col" "${F_MUTED}${out}"
  fit out "${scope#*m}" "$w"
  put 21 "$col" "${scope%%m*}m${out}"
  keybar "↑↓" "move" "Enter" "open" "?" "help" "q" "quit"
  TOAST=""
  read_key
  case $KEY in
    "${ESC}[A"|k) MENU_SEL=$(( MENU_SEL > 1 ? MENU_SEL - 1 : 5 ));;
    "${ESC}[B"|j) MENU_SEL=$(( MENU_SEL < 5 ? MENU_SEL + 1 : 1 ));;
    ENTER) case $MENU_SEL in 1) PHASE=1;; 2) PHASE=10;; 3) PHASE=11;; 4) PHASE=12;; 5) exit 0;; esac;;
    1) PHASE=1;; 2) PHASE=10;; 3) PHASE=11;; 4) PHASE=12;;
    '?') screen_help;;
    q|Q) exit 0;;
    RESIZE) FULL_CLEAR=1;;
  esac
}

# ── Step 1: target ────────────────────────────────────────────────────────────
screen_target(){
  local w=74 col i buf="" n t rc out
  local -a recent=()
  col=$(( (COLS - w) / 2 + 1 ))
  for (( i=${#HIST_TGT[@]}-1; i>=0 && ${#recent[@]}<3; i-- )); do
    t=${HIST_TGT[i]}
    if [[ " ${recent[*]/%/|} " != *" $t| "* ]]; then recent+=("$t"); fi
  done
  FULL_CLEAR=1
  while true; do
    ensure_min_terminal_size; col=$(( (COLS - w) / 2 + 1 ))
    begin_frame "New scan" 1
    card 3 "$col" 11 "$w" "What do you want to map?"
    local -a ex=("Single host|192.168.1.10" "Subnet (CIDR)|192.168.1.0/24" "Range / list|192.168.1.1-50   10.0.0.5 10.0.0.9"
                 "Hostname|scanme.nmap.org" "Target file|-iL /path/to/hosts.txt")
    for (( i=0; i<${#ex[@]}; i++ )); do
      pad t "${ex[i]%%|*}" 16
      put $(( 5 + i )) $(( col + 3 )) "${F_MUTED}${t}${F_TXT}${ex[i]#*|}"
    done
    put 11 $(( col + 3 )) "${F_WARN}⚠  Scan only networks you own or are authorised to test."
    card 14 "$col" 3 "$w" "Target"
    for (( i=0; i<3; i++ )); do
      line_clear $(( 18 + i ))
      if (( i < ${#recent[@]} )); then
        fit out "${recent[i]}" $(( w - 12 ))
        put $(( 18 + i )) $(( col + 2 )) "${F_ACC}#$(( i + 1 ))${R}  ${F_MUTED}${out}"
      fi
    done
    keybar "Enter" "continue" "Esc" "back" "↑↓" "recent" "Ctrl+U" "clear"
    TOAST=""
    EDIT_HISTORY=("${recent[@]}")
    line_edit 15 $(( col + 2 )) "›" $(( w - 4 )) "$buf"; rc=$?
    EDIT_HISTORY=()
    buf=$REPLY_LINE
    if (( rc == 2 )); then FULL_CLEAR=1; continue; fi        # resized: keep input
    if (( rc != 0 )) || [[ -z ${buf//[[:space:]]/} ]]; then TARGET=""; PHASE=0; return; fi
    if [[ $buf =~ ^#([1-3])$ ]]; then
      n=$(( BASH_REMATCH[1] - 1 )); if (( n < ${#recent[@]} )); then buf=${recent[n]}; fi
    fi
    if validate_target "$buf"; then PHASE=2; return; fi
    toast err "✗ $REJECT_REASON"
  done
}

# ── Step 2: profile ───────────────────────────────────────────────────────────
screen_profile(){
  local w=76 col i name desc flags root tag n2 d2 out
  col=$(( (COLS - w) / 2 + 1 ))
  begin_frame "New scan" 2
  fit out "$TARGET" $(( w - 24 ))
  card 3 "$col" $(( NPROFILES + 2 )) "$w" "Scan profile for ${out}"
  for (( i=1; i<=NPROFILES; i++ )); do
    IFS='|' read -r name desc flags root <<< "${PROFILES[$i]}"
    tag="    "; if [[ $root == y ]]; then tag="root"; fi
    pad n2 "$name" 18; pad d2 "$desc" 36
    if (( i == PROFILE_SEL )); then
      put $(( 3 + i )) $(( col + 2 )) "${B_SEL}${F_INK}${B} ▸ $(( i % 10 ))  ${n2} ${d2} ${tag}   "
    else
      put $(( 3 + i )) $(( col + 2 )) "   ${F_ACC}$(( i % 10 ))${R}  ${F_TXT}${n2} ${F_MUTED}${d2} ${F_WARN}${tag}   "
    fi
  done
  IFS='|' read -r name desc flags root <<< "${PROFILES[$PROFILE_SEL]}"
  if [[ $flags == CUSTOM ]]; then flags="you type them"; fi
  card 15 "$col" 6 "$w" "Details"
  fit out "$flags" $(( w - 16 ))
  put 16 $(( col + 3 )) "${F_MUTED}Flags      ${F_TXT}${B}${out}"
  put 17 $(( col + 3 )) "${F_MUTED}Footprint  ${F_TXT}${P_NOISE[$PROFILE_SEL]}"
  put 18 $(( col + 3 )) "${F_MUTED}Duration   ${F_TXT}${P_TIME[$PROFILE_SEL]}"
  if [[ $root == y ]] && (( EUID != 0 )); then
    put 19 $(( col + 3 )) "${F_WARN}Needs root. On the next step, T offers an unprivileged fallback."
  elif [[ $root == y ]]; then put 19 $(( col + 3 )) "${F_GOOD}Root available."
  else put 19 $(( col + 3 )) "${F_GOOD}Runs without root."; fi
  keybar "↑↓" "move" "Enter" "review" "0-9" "pick" "b" "back" "?" "help" "q" "menu"
  TOAST=""
  read_key
  case $KEY in
    "${ESC}[A"|k) PROFILE_SEL=$(( PROFILE_SEL > 1 ? PROFILE_SEL - 1 : NPROFILES ));;
    "${ESC}[B"|j) PROFILE_SEL=$(( PROFILE_SEL < NPROFILES ? PROFILE_SEL + 1 : 1 ));;
    ENTER)        launch_profile "$PROFILE_SEL" || true;;
    [1-9])        launch_profile "$KEY" || true;;
    0)            launch_profile 10 || true;;
    b|B|ESC)      PHASE=1;;
    q|Q)          PHASE=0;;
    '?')          screen_help;;
    RESIZE)       FULL_CLEAR=1;;
  esac
}

# launch_profile N -> set SCAN_PROFILE and move to Review, or stay.
launch_profile(){
  local n=$1 name desc flags root col rc buf=$LAST_CUSTOM
  IFS='|' read -r name desc flags root <<< "${PROFILES[$n]}"
  PROFILE_SEL=$n
  if [[ $flags != CUSTOM ]]; then SCAN_PROFILE=$flags; PHASE=13; return 0; fi
  if (( SCOPE_ON )); then
    toast err "Custom flags are off while a scope file is active (they can add targets)."
    return 1
  fi
  col=$(( (COLS - 76) / 2 + 1 ))
  card 15 "$col" 6 76 "Custom nmap flags"
  put 18 $(( col + 3 )) "${F_MUTED}Quotes work: --script \"default and safe\".  No shell expansion."
  TOAST=""; keybar "Enter" "review" "Esc" "cancel" "Ctrl+U" "clear"
  line_edit 16 $(( col + 2 )) "nmap" 72 "$buf"; rc=$?
  if (( rc != 0 )) || [[ -z ${REPLY_LINE//[[:space:]]/} ]]; then return 1; fi
  if ! split_args "$REPLY_LINE"; then toast err "Unbalanced quote in flags."; return 1; fi
  LAST_CUSTOM=$REPLY_LINE
  SCAN_PROFILE=$REPLY_LINE
  PHASE=13
}

# ── Step 3: review (the only place a scan can start) ──────────────────────────
screen_confirm(){
  local w=76 col need_y cmd off y out run
  FULL_CLEAR=1
  while true; do
    ensure_min_terminal_size; col=$(( (COLS - w) / 2 + 1 ))
    build_scan_argv; addr_count
    need_y=0; run=0
    begin_frame "New scan" 3
    card 3 "$col" 8 "$w" "Command"
    cmd=$SCAN_CMD; off=0; y=4
    while (( off < ${#cmd} && y < 9 )); do
      put "$y" $(( col + 3 )) "${F_TXT}${B}${cmd:off:w-6}"; off=$(( off + w - 6 )); y=$(( y + 1 ))
    done
    if (( off < ${#cmd} )); then put 9 $(( col + 3 )) "${F_WARN}… command longer than shown"; need_y=1
    else put 9 $(( col + 3 )) "${F_MUTED}Live progress also adds: --stats-every 2s"; fi
    card 11 "$col" 9 "$w" "Pre-flight checks"
    fit out "$TARGET" $(( w - 18 ))
    put 12 $(( col + 3 )) "${F_MUTED}Target      ${F_TXT}${out}"
    if (( ADDR_COUNT >= LARGE_ADDR )); then
      need_y=1; put 13 $(( col + 3 )) "${F_DANGER}${B}Addresses   ~${ADDR_COUNT}  LARGE SCAN - press Y to confirm"
    else put 13 $(( col + 3 )) "${F_MUTED}Addresses   ${F_TXT}~${ADDR_COUNT}"; fi
    if (( SCOPE_ON )); then fit out "✓ inside ${SCOPE_FILE}" $(( w - 18 )); put 14 $(( col + 3 )) "${F_MUTED}Scope       ${F_GOOD}${out}"
    else put 14 $(( col + 3 )) "${F_MUTED}Scope       ${F_WARN}not enforced (NMAP_TUI_SCOPE)"; fi
    if (( EUID == 0 )); then put 15 $(( col + 3 )) "${F_MUTED}Privilege   ${F_GOOD}root"
    elif flags_need_root "$SCAN_PROFILE"; then put 15 $(( col + 3 )) "${F_MUTED}Privilege   ${F_WARN}needs root - press T for fallback"
    else put 15 $(( col + 3 )) "${F_MUTED}Privilege   ${F_TXT}unprivileged is fine"; fi
    if (( AUTO_OA )); then fit out "on -> ${OUTDIR}" $(( w - 18 )); put 16 $(( col + 3 )) "${F_MUTED}Auto-save   ${F_GOOD}${out}"
    else put 16 $(( col + 3 )) "${F_MUTED}Auto-save   ${F_TXT}off (A toggles nmap -oA)"; fi
    if flags_add_targets "$SCAN_PROFILE"; then
      need_y=1; put 17 $(( col + 3 )) "${F_DANGER}${B}Flags add their own targets - not counted. Press Y."
    fi
    if (( need_y )); then keybar "Y" "run" "a" "auto-save" "t" "no-root" "b" "back" "q" "menu"
    else keybar "Enter" "run scan" "a" "auto-save" "t" "no-root" "b" "back" "?" "help" "q" "menu"; fi
    TOAST=""
    read_key
    case $KEY in
      ENTER)    if (( ! need_y )); then run=1; else toast warn "This scan needs an explicit Y."; fi;;
      y|Y)      run=1;;
      a|A)      AUTO_OA=$(( ! AUTO_OA ));;
      t|T)      if (( EUID == 0 )); then toast info "Already root - no fallback needed."
                elif nonroot_fallback; then toast ok "Rewritten for unprivileged use."
                else toast err "No unprivileged equivalent for this scan."; fi
                FULL_CLEAR=1;;
      b|B|ESC)  PHASE=2; return 0;;
      q|Q)      PHASE=0; return 0;;
      '?')      screen_help;;
      RESIZE)   FULL_CLEAR=1;;
    esac
    if (( run )); then
      # Re-verify at the moment of launch.
      if ! scope_check_target || ! flags_allowed_in_scope "$SCAN_PROFILE"; then
        toast err "✗ ${REJECT_REASON}"; PHASE=1; return 0
      fi
      PHASE=3; return 0
    fi
  done
}

# ── Step 4: scanning, with live output and progress ──────────────────────────
scan_draw(){
  local w=76 col=$1 out h
  begin_frame "Scanning" 4
  card 3 "$col" 7 "$w" "Running"
  fit out "$TARGET" $(( w - 14 )); put 4 $(( col + 3 )) "${F_MUTED}Target   ${F_TXT}${B}${out}"
  fit out "$SCAN_CMD" $(( w - 14 )); put 5 $(( col + 3 )) "${F_MUTED}Command  ${F_TXT}${out}"
  h=$(( ROWS - 11 ))
  card 10 "$col" "$h" "$w" "Live output"
  keybar "c" "cancel scan" "Ctrl+C" "quit"
}

# live_update COL FILE: newest output lines + the latest "About N% done"
live_update(){
  local col=$1 file=$2 i h w=76 line pct="" bar rest out
  local -a tl=()
  h=$(( ROWS - 13 ))
  mapfile -t tl < <(tail -n 40 "$file" 2>/dev/null | sanitize_stream)
  local -a show=()
  for line in "${tl[@]}"; do
    if [[ $line =~ About\ ([0-9]+)(\.[0-9]+)?%\ done ]]; then pct=${BASH_REMATCH[1]}
    elif [[ $line != Stats:* && -n $line ]]; then show+=("$line"); fi
  done
  local start=$(( ${#show[@]} - h )); if (( start < 0 )); then start=0; fi
  for (( i=0; i<h; i++ )); do
    pad out "${show[start+i]-}" $(( w - 6 ))
    put $(( 11 + i )) $(( col + 3 )) "${F_MUTED}${out}"
  done
  if [[ -n $pct ]] && (( 10#$pct <= 100 )); then
    bar=$(repeat_char $(( 10#$pct * 40 / 100 )) '█'); rest=$(repeat_char $(( 40 - 10#$pct * 40 / 100 )) '░')
    put 7 $(( col + 3 )) "${F_MUTED}Phase    ${F_ACC}${bar}${F_BORDER}${rest}${F_TXT} ${pct}%  "
  fi
}

screen_scanning(){
  local tmpout pid t0=$SECONDS el i=0 key rc nlines note col snap="" orig_file=$TARGET_FILE
  local spinner='⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏' oa_wanted=$AUTO_OA stats=1
  SCAN_RESULTS=""; SCAN_RC=0; SCAN_CANCELLED=0; SCAN_TRUNC=0; SCAN_OA_NOTE=""; OA_BASE=""; SCAN_PREV=""; SCAN_STATE=""

  # [v2.3.0 SEC] scope check and nmap must see the SAME bytes of an -iL file
  # (it could be swapped between check and run): check and scan a private copy.
  if [[ $TARGET_KIND == file ]] && (( SCOPE_ON )); then
    if ! snap=$(mktemp 2>/dev/null) || ! head -c 1048576 -- "$TARGET_FILE" >"$snap"; then
      toast err "Could not snapshot the target file."; PHASE=2; return
    fi
    SCAN_SNAPFILE=$snap; TARGET_FILE=$snap
    if ! scope_check_target; then
      rm -f "$snap"; SCAN_SNAPFILE=""; TARGET_FILE=$orig_file
      toast err "✗ ${REJECT_REASON}"; PHASE=1; return
    fi
  fi
  if (( AUTO_OA )); then
    # [v2.3.0 FIX] nmap aborts if Custom flags already choose an output file.
    if [[ " $SCAN_PROFILE" == *" -o"[NXGSA]* ]]; then AUTO_OA=0; SCAN_OA_NOTE="Auto-save skipped: your flags already write output files."
    elif ! pick_oa_base; then AUTO_OA=0; SCAN_OA_NOTE="Auto-save skipped: ${OUTDIR} is not writable."; fi
  fi
  build_scan_argv
  local -a argv=("${SCAN_ARGV[@]}")
  if [[ " $SCAN_PROFILE " == *" --stats-every"* ]]; then stats=0; else argv=(--stats-every 2s "${argv[@]}"); fi

  if ! tmpout=$(mktemp 2>/dev/null); then
    toast err "Could not create a temp file for scan output."; PHASE=2
    TARGET_FILE=$orig_file; AUTO_OA=$oa_wanted; return
  fi
  SCAN_TMPFILE=$tmpout
  FULL_CLEAR=1; col=$(( (COLS - 76) / 2 + 1 )); scan_draw "$col"

  # stdin </dev/null: nmap must not read the keyboard.
  nmap "${argv[@]}" >"$tmpout" 2>&1 </dev/null &
  pid=$!; SCAN_PID=$pid

  while kill -0 "$pid" 2>/dev/null; do
    el=$(( SECONDS - t0 ))
    printf -v note '%02d:%02d' $(( el / 60 )) $(( el % 60 ))
    put 6 $(( col + 3 )) "${F_ACC}${B}${spinner:i%10:1}${R}${F_TXT}  Elapsed ${note}   "
    if (( i % 5 == 0 )); then live_update "$col" "$tmpout"; fi
    i=$(( i + 1 ))
    key=""
    IFS= read -rs -n1 -t 0.1 key; rc=$?                  # frame delay + swallow keys
    if (( rc > 0 && rc <= 128 )); then exit 129; fi
    if [[ $key == [cC] ]]; then SCAN_CANCELLED=1; kill "$pid" 2>/dev/null; break; fi
    if (( NEED_REDRAW )); then
      NEED_REDRAW=0; ensure_min_terminal_size; FULL_CLEAR=1
      col=$(( (COLS - 76) / 2 + 1 )); scan_draw "$col"; i=0
    fi
  done
  wait "$pid" 2>/dev/null
  SCAN_RC=$?
  SCAN_PID=""

  if (( stats )); then     # drop only the progress chatter we asked for
    local clean
    if clean=$(mktemp 2>/dev/null); then
      LC_ALL=C sed -e '/^Stats: /d' -e '/ Timing: About [0-9.]*% done/d' "$tmpout" >"$clean"
      rm -f "$tmpout"; tmpout=$clean; SCAN_TMPFILE=$clean
    fi
  fi
  nlines=$(wc -l < "$tmpout" 2>/dev/null); nlines=$(( ${nlines:-0} + 0 ))
  if (( nlines > MAX_LINES )); then SCAN_TRUNC=1; fi
  SCAN_RESULTS=$(sanitize_output "$tmpout" "$MAX_LINES")
  rm -f "$tmpout"; SCAN_TMPFILE=""
  if [[ -n $snap ]]; then rm -f "$snap"; SCAN_SNAPFILE=""; TARGET_FILE=$orig_file; fi
  if [[ -n $OA_BASE ]] && [[ -e $OA_BASE.xml || -e $OA_BASE.nmap ]]; then
    SCAN_OA_NOTE="Raw nmap files: ${OA_BASE}.{nmap,gnmap,xml}"
  fi
  AUTO_OA=$oa_wanted; OA_BASE=""

  if (( SCAN_CANCELLED )); then note="cancelled"
  elif (( SCAN_RC != 0 )); then note="exit ${SCAN_RC}"
  else note="ok"; fi
  SCAN_STATE=$(extract_state)
  find_previous
  hist_add "$(date '+%Y-%m-%d %H:%M:%S')" "$note"
  VIEW_FRESH=1
  PHASE=4
}

# ── Step 5: results (Summary / Raw / Changes) ─────────────────────────────────
build_results(){
  local l kind host port state svc ver n_up=0 n_open=0 p s v
  local -a colored=()
  PG_LINES=()
  case $PG_TAB in
    0) local -a body=()
       local vw=$(( COLS - 41 ))
       while IFS=$'\t' read -r kind host port state svc ver; do
         case $kind in
           H) body+=("" "${F_ACC}${B}${host}${R}");;
           U) n_up=$(( n_up + 1 ));;
           P) if [[ $state == open ]]; then n_open=$(( n_open + 1 )); s=$F_GOOD
              elif [[ $state == closed ]]; then s=$F_DANGER; else s=$F_WARN; fi
              pad p "$port" 11; pad state "$state" 13; pad v "$svc" 12; fit ver "$ver" "$vw"
              body+=("  ${F_TXT}${p}${s}${state}${F_TXT}${v} ${F_MUTED}${ver}${R}");;
         esac
       done < <(parse_results)
       PG_LINES+=("${B}${F_GOOD}${n_up} host(s) up   ${n_open} open port(s)${R}")
       if (( SCAN_CANCELLED )); then PG_LINES+=("${F_WARN}${B}Scan cancelled - partial results.${R}")
       elif (( SCAN_RC != 0 )); then PG_LINES+=("${F_DANGER}${B}nmap exited with status ${SCAN_RC} - see Raw output (tab 2).${R}"); fi
       if [[ -n $SCAN_OA_NOTE ]]; then fit l "$SCAN_OA_NOTE" $(( COLS - 3 )); PG_LINES+=("${F_MUTED}${l}${R}"); fi
       if (( ${#body[@]} )); then PG_LINES+=("${body[@]}")
       else PG_LINES+=("" "${F_MUTED}No hosts reported. Raw output has the details.${R}"); fi;;
    1) if [[ -n $SCAN_RESULTS ]]; then
         mapfile -t PG_LINES <<< "$SCAN_RESULTS"
         wrap_lines
         mapfile -t colored < <(printf '%s\n' "${PG_LINES[@]}" | colorize)
         PG_LINES=("${colored[@]}")
       else PG_LINES=("(no output)"); fi
       if (( SCAN_TRUNC )); then PG_LINES=("${F_WARN}Output truncated at ${MAX_LINES} lines.${R}" "${PG_LINES[@]}"); fi;;
    2) build_changes;;
  esac
}

build_changes(){
  local e added=0 gone=0 same=0
  local -A old=() new=()
  if (( SCAN_CANCELLED || SCAN_RC != 0 )); then
    PG_LINES=("${F_WARN}Changes are only computed for scans that finished successfully.${R}"); return
  fi
  if [[ -z $SCAN_PREV ]]; then
    PG_LINES=("No earlier successful scan with the same target and flags."
              "" "${F_MUTED}Run this scan again later to see new and closed ports here.${R}"); return
  fi
  for e in ${SCAN_PREV_STATE//,/ }; do if [[ $e != - ]]; then old[$e]=1; fi; done
  for e in ${SCAN_STATE//,/ };      do if [[ $e != - ]]; then new[$e]=1; fi; done
  PG_LINES=("${F_MUTED}Compared with the scan of ${SCAN_PREV}${R}" "")
  for e in "${!new[@]}"; do
    if [[ -z ${old[$e]-} ]]; then PG_LINES+=("${F_GOOD}${B}+ new     ${R}${e}"); added=$(( added + 1 )); else same=$(( same + 1 )); fi
  done
  for e in "${!old[@]}"; do
    if [[ -z ${new[$e]-} ]]; then PG_LINES+=("${F_DANGER}${B}- gone    ${R}${e}"); gone=$(( gone + 1 )); fi
  done
  PG_LINES+=("" "${added} new, ${gone} gone, ${same} unchanged  (hosts show as host/up)")
}

results_hook(){
  local f
  case $1 in
    s|S) if f=$(save_results); then toast ok "Saved ${f}"; else toast err "Save failed - check ${OUTDIR}"; fi;;
    r|R) if f=$(write_unique "_report" md "$(make_report)"); then toast ok "Report ${f}"; else toast err "Report failed - check ${OUTDIR}"; fi;;
    e|E) if f=$(write_unique "_ports" csv "$(make_csv)"); then toast ok "CSV ${f}"; else toast err "CSV failed - check ${OUTDIR}"; fi;;
    n|N) PHASE=1; return 1;;
  esac
  return 0
}

screen_results(){
  if (( VIEW_FRESH )); then PG_TAB=0; VIEW_FRESH=0; fi
  PG_TABS=("Summary" "Raw output" "Changes")
  PG_CRUMB="Results: ${TARGET}"; PG_STEP=5
  PG_BUILD=build_results; PG_HOOK=results_hook
  PG_KEYS=("Tab" "view" "↑↓" "scroll" "/" "find" "s" "save" "r" "report" "e" "csv" "n" "new" "q" "menu")
  PHASE=0
  pager
  PG_HOOK=""; PG_TABS=()
}

# ── History: selectable list with detail pane ─────────────────────────────────
screen_history(){
  local sel=0 top=0 n=${#HIST_TS[@]} h i idx line c cmd note y
  FULL_CLEAR=1
  while true; do
    ensure_min_terminal_size
    begin_frame "History" 0
    h=$(( ROWS - 12 ))
    card 3 1 $(( h + 2 )) "$COLS" "Scans, newest first (${n})"
    if (( sel < top )); then top=$sel; fi
    if (( sel >= top + h )); then top=$(( sel - h + 1 )); fi
    for (( i=0; i<h; i++ )); do
      idx=$(( n - 1 - top - i ))
      if (( idx < 0 )); then
        if (( i == 0 && n == 0 )); then put 4 4 "${F_MUTED}No scans yet. Choose New scan from the menu."; fi
        continue
      fi
      pad note "${HIST_NOTE[idx]}" 9; pad cmd "${HIST_CMD[idx]}" $(( COLS - 38 ))
      case ${HIST_NOTE[idx]} in ok) c=$F_GOOD;; cancelled) c=$F_WARN;; *) c=$F_DANGER;; esac
      if (( top + i == sel )); then put $(( 4 + i )) 3 "${B_SEL}${F_INK}${B}▸ ${HIST_TS[idx]}  ${note}  ${cmd} "
      else put $(( 4 + i )) 3 "  ${F_MUTED}${HIST_TS[idx]}  ${c}${note}  ${F_TXT}${cmd} "; fi
    done
    y=$(( h + 6 ))
    card "$y" 1 4 "$COLS" "Selected"
    if (( n > 0 )); then
      idx=$(( n - 1 - sel ))
      fit line "${HIST_CMD[idx]}" $(( COLS - 6 )); put $(( y + 1 )) 4 "${F_TXT}${line}"
      line=${HIST_PORTS[idx]}; if [[ $line == - ]]; then line="(nothing recorded)"; fi
      fit line "Open/up: ${line//,/, }" $(( COLS - 6 )); put $(( y + 2 )) 4 "${F_MUTED}${line}"
    fi
    keybar "↑↓" "move" "Enter" "re-run" "?" "help" "q" "back"
    TOAST=""
    read_key
    case $KEY in
      "${ESC}[A"|k) if (( sel > 0 )); then sel=$(( sel - 1 )); fi;;
      "${ESC}[B"|j) if (( sel < n - 1 )); then sel=$(( sel + 1 )); fi;;
      "${ESC}[5~")  sel=$(( sel - h > 0 ? sel - h : 0 ));;
      "${ESC}[6~")  sel=$(( sel + h < n ? sel + h : (n > 0 ? n - 1 : 0) ));;
      ENTER)        if (( n > 0 )) && history_rerun $(( n - 1 - sel )); then return; fi;;
      q|Q|ESC|b)    PHASE=0; return;;
      '?')          screen_help;;
      RESIZE)       FULL_CLEAR=1;;
    esac
  done
}

# history_rerun IDX -> 0 and PHASE=13 if the entry is still allowed to run
history_rerun(){
  local idx=$1
  if ! validate_target "${HIST_TGT[idx]}"; then toast err "✗ $REJECT_REASON"; return 1; fi
  # [v2.3.0 SEC] stored flags could carry extra targets past the scope check.
  if ! flags_allowed_in_scope "${HIST_FLAGS[idx]}"; then toast err "✗ $REJECT_REASON"; return 1; fi
  SCAN_PROFILE=${HIST_FLAGS[idx]}
  PHASE=13
}

# ── Methodology guide ──────────────────────────────────────────────────────────
mh(){ PG_LINES+=("${F_ACC}${B}$1${R}"); }
mi(){ PG_LINES+=("  ${F_ACC2}•${R} $1"); }
mn(){ PG_LINES+=("    ${F_MUTED}$1${R}"); }
mb(){ PG_LINES+=(""); }

build_guide(){
  PG_LINES=()
  mh "PHASE 1 — PASSIVE RECON  (no packets to target)"
  mi "OSINT: WHOIS, DNS records, Shodan, Censys, certificates (crt.sh)"
  mi "Enumerate subdomains via subfinder / amass before touching the wire"
  mi "Map ASN, IP ranges, BGP peers - know the address space"
  mn "Goal: understand the attack surface without alerting defenders"
  mb
  mh "PHASE 2 — HOST DISCOVERY  (nmap -sn)"
  mi "Ping sweep CIDR: nmap -sn 192.168.1.0/24"
  mi "ARP scan on LAN (fast, hard to filter): nmap -sn -PR"
  mi "ICMP echo + timestamp + netmask: nmap -sn -PE -PP -PM"
  mi "TCP/UDP probes for firewalled hosts: nmap -sn -PS80,443 -PA80 -PU53"
  mn "Output: list of live hosts -> feed into phase 3"
  mb
  mh "PHASE 3 — PORT SCANNING  (identify listening services)"
  mi "SYN scan (fast, less logged): nmap -sS --top-ports 1000 --open"
  mi "Full port sweep: nmap -sS -p- -T4  (takes time)"
  mi "UDP top-20 (SNMP, DNS, TFTP): nmap -sU --top-ports 20"
  mi "Firewall evasion: fragment packets (-f), decoys (-D), slow (-T1)"
  mn "Common mistakes: skipping UDP; not scanning all 65535 ports on key hosts"
  mb
  mh "PHASE 4 — SERVICE & VERSION ENUMERATION"
  mi "Banner grab: nmap -sV --version-intensity 5"
  mi "Default scripts for extra intel: nmap -sC"
  mi "Combined: nmap -sS -sV -sC -O  (the classic 'full enum' sweep)"
  mi "Identifies: web servers, SSH versions, SMB dialects, RDP, databases"
  mn "Version info feeds vulnerability matching in phase 5"
  mb
  mh "PHASE 5 — OS DETECTION & VULNERABILITY MAPPING"
  mi "OS fingerprint: nmap -O --osscan-guess  (needs root)"
  mi "NSE vuln scripts: nmap -sV --script vuln"
  mi "Targeted scripts: --script smb-vuln-ms17-010 (EternalBlue)"
  mi "Cross-ref versions with NVD / ExploitDB / Metasploit module list"
  mn "NEVER run exploit code on systems without explicit written permission"
  mb
  mh "PHASE 6 — DOCUMENTATION & REPORTING"
  mi "Save all output: nmap -oA scan_\$(date +%Y%m%d)  (XML + grepable + normal)"
  mi "Map topology: hosts -> ports -> services -> risk rating"
  mi "Produce findings report: severity, CVSS, remediation steps"
  mn "Retain proof of authorisation throughout - scope creep = crime"
}
screen_methodology(){
  PG_TABS=(); PG_TAB=0; PG_CRUMB="Methodology"; PG_STEP=0; PG_BUILD=build_guide; PG_HOOK=""
  PG_KEYS=("↑↓" "scroll" "g/G" "top/end" "/" "find" "q" "back")
  PHASE=0
  pager
}

# ── About / legal ──────────────────────────────────────────────────────────────
screen_about(){
  local w=72 col i
  local -a t=(
    "${F_DANGER}${B}⚠  Read before scanning"
    ""
    "${F_TXT}This is a front end for nmap, by Gordon Lyon and contributors."
    "${F_TXT}Scanning without written permission is illegal in most places"
    "${F_TXT}(UK CMA 1990, US CFAA, EU Directive 2013/40/EU)."
    ""
    "${F_GOOD}✓ ${F_TXT}Your own infrastructure"
    "${F_GOOD}✓ ${F_TXT}Networks with explicit written authorisation"
    "${F_GOOD}✓ ${F_TXT}Lab environments (VMs, Hack The Box, TryHackMe)"
    "${F_GOOD}✓ ${F_TXT}scanme.nmap.org, within its published limits"
    ""
    "${F_MUTED}${SCRIPT_FILE}  (v${SCRIPT_VERSION}), pure bash"
    "${F_MUTED}bash ${BASH_VERSION}"
  )
  col=$(( (COLS - w) / 2 + 1 ))
  begin_frame "About & legal" 0
  card 3 "$col" $(( ${#t[@]} + 4 )) "$w" "About"
  for (( i=0; i<${#t[@]}; i++ )); do put $(( 5 + i )) $(( col + 4 )) "${t[i]}"; done
  keybar "Any key" "back"
  read_key
  if [[ $KEY == RESIZE ]]; then FULL_CLEAR=1; else PHASE=0; fi
}

# =============================================================================
# SIGNALS / LIFECYCLE
# =============================================================================
cleanup(){
  if (( CLEANUP_DONE )); then return 0; fi
  CLEANUP_DONE=1
  # Kill an in-flight scan (never leave an orphaned nmap) and drop its temp file.
  if [[ -n $SCAN_PID ]] && kill -0 "$SCAN_PID" 2>/dev/null; then
    kill "$SCAN_PID" 2>/dev/null || true
    wait "$SCAN_PID" 2>/dev/null || true
  fi
  if [[ -n $SCAN_TMPFILE && -f $SCAN_TMPFILE ]]; then rm -f "$SCAN_TMPFILE"; fi
  if [[ -n $SCAN_SNAPFILE && -f $SCAN_SNAPFILE ]]; then rm -f "$SCAN_SNAPFILE"; fi
  if (( TTY_ACTIVE )); then
    clear_screen
    term_restore
    printf '%sGoodbye.%s\n' "$F_ACC$B" "$R"
  fi
}

# [v2.1.0 NEW] live resize: the trap runs promptly because read_key polls.
on_winch(){ NEED_REDRAW=1; get_size; }

# [v2.1.0 FIX] Ctrl+Z used to stop the process with the cursor still hidden,
# raw tty modes and the alternate screen active.  Restore the terminal, stop
# ourselves, and re-enter the TUI (and redraw) when resumed with `fg`.
on_tstp(){
  term_restore
  kill -STOP $$
  tty_setup
  get_size
  NEED_REDRAW=1
}

# =============================================================================
# MAIN LOOP
# =============================================================================
main(){
  # [v2.2.0 FIX] process-wide umask: files nmap writes for Custom -oN/-oX/-oA flags
  # are private too (before, only our own saves were).
  umask 077
  # [v2.2.0 NEW] scope fails closed: a set-but-unreadable file aborts startup.
  if ! scope_load; then
    echo "NMAP_TUI_SCOPE is set but '${SCOPE_FILE}' is not a readable file - refusing to start." >&2
    exit 1
  fi
  hist_load
  OLD_STTY=$(stty -g 2>/dev/null || true)
  NMAP_VERSION=$(nmap --version 2>/dev/null | awk 'NR==1{print $3}')
  if [[ -z $NMAP_VERSION ]]; then NMAP_VERSION="unknown"; fi

  # EXIT is separate from INT/TERM/HUP: a trap alone does not terminate bash,
  # so the signal handlers must exit explicitly (the v2.0.0 Ctrl+C bug).
  trap cleanup EXIT
  trap 'cleanup; exit 130' INT
  trap 'cleanup; exit 143' TERM
  trap 'cleanup; exit 129' HUP
  trap on_winch WINCH
  trap on_tstp TSTP

  get_size
  tty_setup
  TTY_ACTIVE=1

  # [v2.3.0 REFACTOR] each screen owns its keys and sets the next PHASE.
  local last=-1
  while true; do
    ensure_min_terminal_size
    if (( PHASE != last )); then FULL_CLEAR=1; last=$PHASE; fi
    case $PHASE in
      0)  screen_menu;;
      1)  screen_target;;
      2)  screen_profile;;
      13) screen_confirm;;
      3)  screen_scanning;;
      4)  screen_results;;
      10) screen_history;;
      11) screen_methodology;;
      12) screen_about;;
      *)  PHASE=0;;
    esac
  done
}

main "$@"
