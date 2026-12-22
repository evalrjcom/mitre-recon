#!/usr/bin/env bash
# zenmap-tui_v3.sh — Pure-bash Zenmap-style nmap TUI. No dialog, no tput, no ncurses.
# Requires: bash >= 4.4, nmap, stty, mktemp (preflight offers to install missing ones).
# Scan only hosts and networks you are authorised to test.
#
# CHANGELOG vs zenmap-tui_v2.sh (fixes are marked inline with "[v3]"; "[v2]" notes are kept)
#  Bugs fixed (each reproduced in a pty against v2):
#   F1  Output was truncated: after nmap exited only one 3000-line batch was drained.
#   F2  SCAN_TIMEOUT=08 (or 09) raised a bash octal arithmetic error.
#   F3  A positional target (zenmap-tui 10.0.0.1) was silently ignored and the default
#       subnet was scanned instead.
#   F4  In a too-small terminal with a prompt/help open, Q could not quit.
#   F5  Info tab showed the currently edited target/profile, not the ones actually scanned.
#  Also hardened:
#   F6  Clear left the old command/start time/elapsed behind.
#   F7  Overlapping targets double-counted ports.
#   F8  Topology was O(groups x hosts) per frame and panes were rebuilt every frame;
#       panes are now cached and grouping is O(hosts).
#   F9  A $(...) fork remained in the draw path; pasted input re-rendered per character.
#   F10 Old per-scan temp files accumulated until exit.
#   F11 Full-screen repaint on every clock tick; now header-only, with synchronized output.
#  New UI/UX: bordered panels, scrollbars, sticky table headers, status badge, live progress
#  bar (--stats-every), modal dialogs, context key bar, themes, output search, open-only
#  filter, welcome screen.
#
# Usage: zenmap-tui_v3.sh [-t TARGET] [-p PROFILE] [-h] [-V] [TARGET...]
# Env:   ZENMAP_THEME=dark|light|mono  NO_COLOR=1  ZENMAP_ASCII=1
#        ZENMAP_OUT=DIR  SCAN_TIMEOUT=SECONDS

# [v2] C14: version gate before using any newer syntax.
if (( BASH_VERSINFO[0] < 4 || (BASH_VERSINFO[0] == 4 && BASH_VERSINFO[1] < 4) )); then
  printf 'zenmap-tui_v3.sh: bash >= 4.4 required (found %s)\n' "$BASH_VERSION" >&2
  exit 1
fi

set -u          # catch typos; deliberately NOT -e ((( )) legitimately returns 1)
umask 077       # scan results reveal network topology -> private temp/export files

readonly VERSION="v3"
readonly SCRIPT_NAME="zenmap-tui_v3.sh"
readonly MAX_OUT=50000 MAX_HOSTS=4096 MAX_PORTS=40000

# ── profiles (argv arrays, never a word-split string) ─────────────────────────
PROFILE_KEYS=(quick regular intense ping udp os)
declare -A PROFILE_LABEL=(
  [quick]="Quick Scan" [regular]="Regular" [intense]="Intense Scan"
  [ping]="Ping Scan"   [udp]="UDP Scan"    [os]="OS Detection" )
declare -A PROFILE_DESC=(                               # [v3] shown in the profile dialog
  [quick]="Top 100 ports, fast"          [regular]="Service and version detection"
  [intense]="OS, scripts, traceroute"    [ping]="Host discovery only"
  [udp]="UDP ports (slow)"               [os]="Operating system fingerprint" )
declare -A PROFILE_ROOT=( [intense]=1 [udp]=1 [os]=1 )   # [v2] warn when not root
get_profile_argv() {   # sets PROFILE_ARGV (never empty -> safe on set -u)
  case "$1" in
    quick)   PROFILE_ARGV=(-T4 -F) ;;
    regular) PROFILE_ARGV=(-sV -T4) ;;
    intense) PROFILE_ARGV=(-T4 -A -v) ;;
    ping)    PROFILE_ARGV=(-sn) ;;
    udp)     PROFILE_ARGV=(-sU -T4) ;;
    os)      PROFILE_ARGV=(-O) ;;
    *)       PROFILE_ARGV=(-sV -T4) ;;
  esac
}
valid_profile() { local k; for k in "${PROFILE_KEYS[@]}"; do [[ $k == "$1" ]] && return 0; done; return 1; }

# ── target validation [v2] C2 ─────────────────────────────────────────────────
# Allowed: letters digits . _ : / , * - and space. Each token must not start with '-'.
# (Array exec + no leading '-' = nmap can never see an attacker-supplied option.)
re_tgt='^[A-Za-z0-9._:/,* -]+$'
valid_target() {
  local t=$1 tok n=0; local -a toks
  (( ${#t} > 0 && ${#t} <= 256 )) || return 1
  [[ $t =~ $re_tgt ]] || return 1
  read -ra toks <<<"$t"
  (( ${#toks[@]} > 0 && ${#toks[@]} <= 32 )) || return 1
  for tok in "${toks[@]}"; do
    [[ $tok == -* ]] && return 1
    n=$(( n + 1 ))
  done
  return 0
}

usage() {
  cat <<USAGE
$SCRIPT_NAME — pure-bash Zenmap-style nmap TUI

Usage: $SCRIPT_NAME [-t TARGET] [-p PROFILE] [-h] [-V] [TARGET...]
  -t TARGET   initial target (e.g. 192.168.1.0/24, scanme.nmap.org)
  -p PROFILE  one of: ${PROFILE_KEYS[*]}
  -V          print version     -h  this help
Env: ZENMAP_THEME=dark|light|mono  NO_COLOR=1  ZENMAP_ASCII=1
     ZENMAP_OUT=DIR  SCAN_TIMEOUT=SECONDS
USAGE
}

TARGET="192.168.1.0/24"; PROFILE="regular"; _t_set=0
while getopts ':t:p:hV' _o; do
  case $_o in
    t) TARGET=$OPTARG; _t_set=1 ;;
    p) PROFILE=$OPTARG ;;
    V) printf '%s %s\n' "$SCRIPT_NAME" "$VERSION"; exit 0 ;;
    h) usage; exit 0 ;;
    :) printf '%s: option -%s needs an argument\n' "$SCRIPT_NAME" "$OPTARG" >&2; exit 1 ;;
    *) usage >&2; exit 1 ;;
  esac
done
shift $(( OPTIND - 1 ))
# [v3] F3: positional arguments are a target, never silently dropped
if (( $# )); then
  (( _t_set )) && { printf '%s: give the target with -t or positionally, not both\n' "$SCRIPT_NAME" >&2; exit 1; }
  TARGET="$*"
fi
valid_profile "$PROFILE" || { printf '%s: unknown profile "%s"\n' "$SCRIPT_NAME" "$PROFILE" >&2; exit 1; }
valid_target "$TARGET"   || { printf '%s: invalid target\n' "$SCRIPT_NAME" >&2; exit 1; }

# ══ dependency preflight (cooked terminal, before any raw handling) ═══════════
# entry format: binary|apt/apk/zypper/pkg|brew|dnf/yum|pacman
REQUIRED_BINS=(
  "nmap|nmap|nmap|nmap|nmap"
  "stty|coreutils|coreutils|coreutils|coreutils"
  "mktemp|coreutils|coreutils|coreutils|coreutils"
)
detect_pkgmgr() {
  local m
  for m in apt-get dnf yum pacman brew pkg apk zypper; do
    command -v "$m" >/dev/null 2>&1 && { printf '%s' "$m"; return; }
  done
  printf 'unknown'
}
pkg_for() {   # pkg_for entry mgr
  local _b a b d p; IFS='|' read -r _b a b d p <<<"$1"
  case "$2" in brew) printf '%s' "$b" ;; dnf|yum) printf '%s' "$d" ;; pacman) printf '%s' "$p" ;; *) printf '%s' "$a" ;; esac
}
# [v2] C13: builds INSTALL_PRE (optional refresh) and INSTALL_ARGV; sudo only if needed.
build_install_argv() {   # mgr pkgs...
  local mgr=$1; shift; local -a su=()
  if (( EUID != 0 )); then
    command -v sudo >/dev/null 2>&1 && su=(sudo) || su=(NOSUDO)
  fi
  INSTALL_PRE=()
  case "$mgr" in
    apt-get) INSTALL_PRE=("${su[@]}" apt-get update); INSTALL_ARGV=("${su[@]}" apt-get install -y "$@") ;;
    dnf)     INSTALL_ARGV=("${su[@]}" dnf install -y "$@") ;;
    yum)     INSTALL_ARGV=("${su[@]}" yum install -y "$@") ;;
    pacman)  INSTALL_ARGV=("${su[@]}" pacman -S --noconfirm "$@") ;;
    brew)    INSTALL_ARGV=(brew install "$@") ;;
    pkg)     INSTALL_ARGV=("${su[@]}" pkg install -y "$@") ;;
    apk)     INSTALL_ARGV=("${su[@]}" apk add "$@") ;;
    zypper)  INSTALL_ARGV=("${su[@]}" zypper install -y "$@") ;;
    *)       INSTALL_ARGV=() ;;
  esac
}
preflight_check() {
  local -a missing=() ments=() pkgs=() still=()
  local e b mgr p ans; local -A seen=()
  for e in "${REQUIRED_BINS[@]}"; do
    b=${e%%|*}
    command -v "$b" >/dev/null 2>&1 || { missing+=("$b"); ments+=("$e"); }
  done
  (( ${#missing[@]} == 0 )) && return 0

  printf '\n%s Dependency check %s\nMissing required binaries: %s\n\n' '==' '==' "${missing[*]}"
  mgr=$(detect_pkgmgr)
  # [v2] C13: cannot prompt without a terminal -> say what to do and fail (v1 looped on EOF)
  if [[ ! -t 0 || ! -t 1 ]]; then
    printf 'Not running on a terminal; install: %s (package manager: %s)\n' "${missing[*]}" "$mgr" >&2
    exit 1
  fi
  if [[ $mgr == unknown ]]; then
    printf 'No supported package manager found. Install manually and re-run.\n' >&2; exit 1
  fi
  for e in "${ments[@]}"; do
    p=$(pkg_for "$e" "$mgr")
    [[ -n $p && -z ${seen[$p]+x} ]] && { seen[$p]=1; pkgs+=("$p"); }
  done
  build_install_argv "$mgr" "${pkgs[@]}"
  if [[ ${INSTALL_ARGV[0]:-} == NOSUDO ]]; then
    printf 'Not root and sudo not found. Re-run as root or install: %s\n' "${pkgs[*]}" >&2; exit 1
  fi
  printf 'Package manager: %s\nCommands that will run (shown in full):\n' "$mgr"
  (( ${#INSTALL_PRE[@]} )) && printf '  %s\n' "${INSTALL_PRE[*]}"
  printf '  %s\n\n' "${INSTALL_ARGV[*]}"
  while true; do
    printf 'Install now? [y]es / [n]o / [s]kip and launch anyway: '
    IFS= read -r ans || { printf '\nNo input; aborting.\n' >&2; exit 1; }   # [v2] C13: EOF safe
    case "${ans,,}" in
      y|yes)
        if (( ${#INSTALL_PRE[@]} )); then "${INSTALL_PRE[@]}" || printf 'Package index refresh failed (continuing).\n'; fi
        if "${INSTALL_ARGV[@]}"; then
          for b in "${missing[@]}"; do command -v "$b" >/dev/null 2>&1 || still+=("$b"); done
          if (( ${#still[@]} )); then printf 'Still missing: %s\n' "${still[*]}" >&2; exit 1; fi
          printf 'Installed.\n'; return 0
        fi
        printf 'Install failed. Run manually: %s\n' "${INSTALL_ARGV[*]}" >&2; exit 1 ;;
      n|no) printf 'Aborted.\n'; exit 0 ;;
      s|skip) printf 'Skipping; some features may not work.\n'; return 0 ;;
      *) printf 'Please answer y, n or s.\n' ;;
    esac
  done
}
preflight_check

# ══ terminal / theme ══════════════════════════════════════════════════════════
# All UI I/O goes through fd 3 (/dev/tty), so redirection can never corrupt the screen.
if ! ( exec 3<>/dev/tty ) 2>/dev/null; then
  printf '%s: needs a controlling terminal (/dev/tty)\n' "$SCRIPT_NAME" >&2; exit 1
fi
exec 3<>/dev/tty

ESC=$'\033'; CSI="${ESC}["
RST="${CSI}0m"; BOLD="${CSI}1m"; DIM="${CSI}2m"; REV="${CSI}7m"

UTF=0
case "${LC_ALL:-${LC_CTYPE:-${LANG:-}}}" in *[Uu][Tt][Ff]-8*|*[Uu][Tt][Ff]8*) UTF=1 ;; esac
[[ -n ${ZENMAP_ASCII:-} ]] && UTF=0
if (( UTF )); then
  G_V='│' G_H='─' G_TL='╭' G_TR='╮' G_BL='╰' G_BR='╯' G_UP='●' G_DN='○' G_BRN='├─' G_END='└─'
  G_THUMB='┃' G_FULL='█' G_EMPTY='░' G_SEL='▸' G_LOGO='◆' G_SEP='·'
  SPIN=('◐' '◓' '◑' '◒')
else
  G_V='|' G_H='-' G_TL='+' G_TR='+' G_BL='+' G_BR='+' G_UP='*' G_DN='o' G_BRN='|-' G_END='`-'
  G_THUMB='#' G_FULL='#' G_EMPTY='.' G_SEL='>' G_LOGO='*' G_SEP='-'
  SPIN=('|' '/' '-' "\\")
fi

# [v3] semantic colour tokens; 256-colour when advertised, 16-colour otherwise, or mono
setup_theme() {
  local theme=${ZENMAP_THEME:-dark} deep=0
  case "${TERM:-}${COLORTERM:-}" in *256color*|*truecolor*|*24bit*) deep=1 ;; esac
  [[ -n ${NO_COLOR:-} || ${TERM:-} == dumb ]] && theme=mono
  if [[ $theme == mono ]]; then
    T_BAR=$REV T_BADGE_RUN=$REV$BOLD T_BADGE_OK=$REV T_BADGE_ERR=$REV$BOLD T_BADGE_IDLE=$REV
    T_BORDER=$DIM T_TITLE=$BOLD T_ACCENT=$BOLD T_OK=$BOLD T_WARN=$BOLD T_ERR=$BOLD
    T_MUTED=$DIM T_SEL=$REV T_KEY=$REV T_HEAD=$BOLD
  elif (( deep )); then
    local fg="${CSI}38;5;" bg="${CSI}48;5;"
    if [[ $theme == light ]]; then
      T_BAR="${bg}25m${fg}231m" T_BORDER="${fg}246m" T_TITLE="${fg}25m$BOLD" T_ACCENT="${fg}25m"
      T_OK="${fg}28m" T_WARN="${fg}130m" T_ERR="${fg}160m" T_MUTED="${fg}243m" T_SEL="${bg}153m${fg}16m"
      T_KEY="${bg}252m${fg}16m$BOLD" T_HEAD="${fg}238m$BOLD"
    else
      T_BAR="${bg}24m${fg}231m" T_BORDER="${fg}239m" T_TITLE="${fg}117m$BOLD" T_ACCENT="${fg}75m"
      T_OK="${fg}114m" T_WARN="${fg}221m" T_ERR="${fg}203m" T_MUTED="${fg}245m" T_SEL="${bg}31m${fg}231m"
      T_KEY="${bg}238m${fg}231m$BOLD" T_HEAD="${fg}252m$BOLD"
    fi
    T_BADGE_RUN="${bg}221m${fg}16m$BOLD" T_BADGE_OK="${bg}114m${fg}16m$BOLD"
    T_BADGE_ERR="${bg}203m${fg}16m$BOLD" T_BADGE_IDLE="${bg}250m${fg}16m"
  else
    T_BAR="${CSI}44;97m" T_BADGE_RUN="${CSI}43;30m" T_BADGE_OK="${CSI}42;30m"
    T_BADGE_ERR="${CSI}41;97m" T_BADGE_IDLE="${CSI}47;30m" T_BORDER=$DIM T_TITLE="${CSI}1;36m"
    T_ACCENT="${CSI}36m" T_OK="${CSI}32m" T_WARN="${CSI}33m" T_ERR="${CSI}31m" T_MUTED=$DIM
    T_SEL="${CSI}46;30m" T_KEY=$REV$BOLD T_HEAD=$BOLD
  fi
}
setup_theme

TMPD=$(mktemp -d "${TMPDIR:-/tmp}/zenmap-tui.XXXXXX") || { printf 'mktemp failed\n' >&2; exit 1; }

# ── state ──────────────────────────────────────────────────────────────────────
MODE=main            # main | profile | prompt | help | search | confirm
ACTIVE_TAB=0         # 0 Output 1 Ports 2 Details 3 Topology 4 Info
TAB_NAMES=(Output Ports Details Topology Info)
declare -a SCR=(0 0 0 0 0 0) LAST_TOP=(0 0 0 0 0 0)    # index 5 = help dialog
OUT_FOLLOW=1; SEL=0; SBTOP=0; PSEL=0; QUERY=""; OPEN_ONLY=0
QUIT=0; EXIT_RC=0; GOT_WINCH=1; CLEANED=0; FRAME=0
SCANNING=0; SCAN_STATE=idle; SCAN_PID=""; SCAN_RC=""; STOP_REQ=0; STOP_AT=0; T0=0; ELAPSED=0
STARTED="-"; PROGRESS=-1; PHASE=""; SUMMARY=""; DOWN_NOTES=0; CARRY=""; RAW=""; CMD_DISPLAY=""
SCAN_TARGET=""; SCAN_PROFILE=""
MSG=""; MSG_UNTIL=0; MSG_ERR=0; PERR=""
PBUF=""; PCUR=0
ROWS=24; COLS=80; LW=28; RW=52; TW=48; BH=17; SP=""; RULE=""; TOO_SMALL=0; VIEW_H=1
SCAN_TIMEOUT=${SCAN_TIMEOUT:-0}
# [v3] F2: force base 10 so "08" is not parsed as octal
if [[ $SCAN_TIMEOUT =~ ^[0-9]{1,9}$ ]]; then SCAN_TIMEOUT=$(( 10#$SCAN_TIMEOUT )); else SCAN_TIMEOUT=0; fi

declare -a OUT_LINES=() FOUT=() H_IP=() H_NAME=() H_ST=() H_OS=() H_MAC=() H_LAT=() H_OPEN=() H_PIDX=()
declare -a P_HOST=() P_PORT=() P_STATE=() P_SVC=() P_VER=()
declare -A HIDX=() PSEEN=()
declare -a PL_T=() PL_C=()          # cached pane rows (text / style)
PL_N=0; PL_HEAD=""; CKEY=""; FSCANNED=0; DATA_VER=0
CI=-1; N_UP=0; N_OPEN=0; OUT_CAPPED=0; MORE=0

# ── cleanup: single idempotent path ────────────────────────────────────────────
# shellcheck disable=SC2329  # invoked via the EXIT trap
_kill_scan() {
  [[ -n $SCAN_PID ]] || return 0
  if kill -0 "$SCAN_PID" 2>/dev/null; then
    kill -TERM "$SCAN_PID" 2>/dev/null
    local i
    for (( i = 0; i < 10; i++ )); do kill -0 "$SCAN_PID" 2>/dev/null || break; sleep 0.05; done
    kill -0 "$SCAN_PID" 2>/dev/null && kill -KILL "$SCAN_PID" 2>/dev/null
  fi
  wait "$SCAN_PID" 2>/dev/null
  SCAN_PID=""
}
STTY_SAVE=""
# shellcheck disable=SC2329  # invoked via the EXIT trap
cleanup() {
  (( CLEANED )) && return
  CLEANED=1
  _kill_scan
  [[ -n $STTY_SAVE ]] && stty "$STTY_SAVE" <&3 2>/dev/null
  printf '%s' "${CSI}?7h${CSI}?25h${RST}${CSI}?1049l" >&3 2>/dev/null
  rm -rf -- "$TMPD"
}
trap cleanup EXIT
trap 'QUIT=1; EXIT_RC=130' INT
trap 'QUIT=1; EXIT_RC=143' TERM
trap 'QUIT=1; EXIT_RC=129' HUP
trap 'GOT_WINCH=1' WINCH
trap '' TSTP

# ── layout ─────────────────────────────────────────────────────────────────────
recalc_layout() {
  local sz r c
  if sz=$(stty size <&3 2>/dev/null) && [[ $sz =~ ^[0-9]+\ [0-9]+$ ]]; then r=${sz% *}; c=${sz#* }
  else r=${LINES:-24}; c=${COLUMNS:-80}; fi
  (( r > 0 )) || r=24; (( c > 0 )) || c=80
  ROWS=$r; COLS=$c
  TOO_SMALL=0; (( ROWS < 16 || COLS < 64 )) && TOO_SMALL=1
  LW=30; (( COLS < 100 )) && LW=24
  RW=$(( COLS - LW )); TW=$(( RW - 4 )); (( TW < 1 )) && TW=1
  BH=$(( ROWS - 7 )); (( BH < 1 )) && BH=1       # body rows between the panel borders
  printf -v SP '%*s' "$COLS" ''
  RULE=${SP// /$G_H}
}

# ══ output ingest + nmap parser ═══════════════════════════════════════════════
re_rep_paren='^(.+) \((.+)\)$'
re_port='^([0-9]+)/(tcp|udp|sctp)[[:space:]]+([a-z|]+)[[:space:]]*(.*)$'
re_prog='^(.*) Timing: About ([0-9]+)(\.[0-9]+)?% done'
re_lat='\(([0-9.]+)s latency\)'
re_svcos='OS: ([^;]+)'

add_host() {   # ip name state
  local ip=$1 name=$2 st=$3
  [[ -n $ip ]] || return
  if [[ -n ${HIDX[$ip]+x} ]]; then
    CI=${HIDX[$ip]}
    [[ -n $name ]] && H_NAME[CI]=$name
    if [[ ${H_ST[CI]} != "$st" ]]; then
      if [[ $st == up ]]; then N_UP=$(( N_UP + 1 )); else N_UP=$(( N_UP - 1 )); fi
      H_ST[CI]=$st
    fi
    return
  fi
  if (( ${#H_IP[@]} >= MAX_HOSTS )); then CI=-1; return; fi
  CI=${#H_IP[@]}
  HIDX[$ip]=$CI
  H_IP[CI]=$ip; H_NAME[CI]=$name; H_ST[CI]=$st; H_OS[CI]=""; H_MAC[CI]=""; H_LAT[CI]=""; H_OPEN[CI]=0; H_PIDX[CI]=""
  [[ $st == up ]] && N_UP=$(( N_UP + 1 ))
}

add_port() {   # key state service version  (current host CI)
  local key="$CI:$1" n
  if [[ -n ${PSEEN[$key]+x} ]]; then           # [v3] F7: update, never double count
    n=${PSEEN[$key]}
    [[ ${P_STATE[n]} == open ]] && { H_OPEN[CI]=$(( H_OPEN[CI] - 1 )); N_OPEN=$(( N_OPEN - 1 )); }
  else
    (( ${#P_HOST[@]} >= MAX_PORTS )) && return
    n=${#P_HOST[@]}; PSEEN[$key]=$n; H_PIDX[CI]+=" $n"     # [v3] F8: per-host index
  fi
  P_HOST[n]=$CI; P_PORT[n]=$1; P_STATE[n]=$2; P_SVC[n]=$3; P_VER[n]=$4
  [[ $2 == open ]] && { H_OPEN[CI]=$(( H_OPEN[CI] + 1 )); N_OPEN=$(( N_OPEN + 1 )); }
}

parse_line() {   # line is already sanitised
  local l=$1 rest svc ver
  case $l in
    "Nmap scan report for "*)
      rest=${l#Nmap scan report for }
      local st=up name=""
      if [[ $rest == *" [host down]" ]]; then rest=${rest% \[host down\]}; st=down; fi
      if [[ $rest =~ $re_rep_paren ]]; then name=${BASH_REMATCH[1]}; rest=${BASH_REMATCH[2]}; fi
      add_host "$rest" "$name" "$st"; return ;;
    "Nmap done:"*) SUMMARY=$l; CI=-1; return ;;
    "Note: Host seems down"*) DOWN_NOTES=$(( DOWN_NOTES + 1 )); return ;;
  esac
  (( CI >= 0 )) || return
  case $l in
    "Host is up"*) [[ $l =~ $re_lat ]] && H_LAT[CI]=${BASH_REMATCH[1]}s; return ;;
    "MAC Address: "*) H_MAC[CI]=${l#MAC Address: }; return ;;
    "OS details: "*) H_OS[CI]=${l#OS details: }; return ;;
    "Running: "*) [[ -z ${H_OS[CI]} ]] && H_OS[CI]=${l#Running: }; return ;;
    "Aggressive OS guesses: "*) rest=${l#Aggressive OS guesses: }; [[ -z ${H_OS[CI]} ]] && H_OS[CI]=${rest%% (*}; return ;;
    "Service Info: "*) [[ -z ${H_OS[CI]} && $l =~ $re_svcos ]] && H_OS[CI]=${BASH_REMATCH[1]}; return ;;
  esac
  if [[ $l =~ $re_port ]]; then
    local port="${BASH_REMATCH[1]}/${BASH_REMATCH[2]}" state=${BASH_REMATCH[3]}
    rest=${BASH_REMATCH[4]}
    svc=${rest%% *}; ver=${rest#"$svc"}; ver=${ver#"${ver%%[![:space:]]*}"}
    add_port "$port" "$state" "$svc" "$ver"
  fi
}

ingest_line() {
  local l=$1
  l=${l//$'\r'/}; l=${l//$'\t'/    }
  l=${l//[^[:print:]]/?}                 # no control byte can reach the terminal
  # [v3] --stats-every lines drive the progress bar and are kept out of the Output tab
  if [[ $l =~ $re_prog ]]; then PHASE=${BASH_REMATCH[1]}; PROGRESS=$(( 10#${BASH_REMATCH[2]} )); (( PROGRESS > 100 )) && PROGRESS=100; return; fi
  [[ $l == "Stats: "* ]] && return
  if (( ${#OUT_LINES[@]} < MAX_OUT )); then OUT_LINES+=("$l")
  elif (( ! OUT_CAPPED )); then OUT_CAPPED=1; OUT_LINES+=("[zenmap-tui: output truncated at $MAX_OUT lines]"); fi
  parse_line "$l"
}

CHG=0; HCHG=0; CURSOR=""
ingest() {   # incremental read through fd 5; MORE=1 when the batch limit was hit
  local line n=0 rc
  MORE=1
  while (( n < 3000 )); do
    IFS= read -r -u 5 line; rc=$?
    if (( rc == 0 )); then
      ingest_line "${CARRY}${line}"; CARRY=""; n=$(( n + 1 )); CHG=1
    else
      [[ -n $line ]] && CARRY+=$line
      MORE=0; break
    fi
  done
  (( n )) && DATA_VER=$(( DATA_VER + 1 ))
}

# ── scan control ───────────────────────────────────────────────────────────────
msg() { MSG=$1; MSG_ERR=${2:-0}; MSG_UNTIL=$(( SECONDS + 5 )); }

reset_results() {
  OUT_LINES=(); FOUT=(); H_IP=(); H_NAME=(); H_ST=(); H_OS=(); H_MAC=(); H_LAT=(); H_OPEN=(); H_PIDX=()
  P_HOST=(); P_PORT=(); P_STATE=(); P_SVC=(); P_VER=(); HIDX=(); PSEEN=()
  N_UP=0; N_OPEN=0; CI=-1; OUT_CAPPED=0; CARRY=""; PROGRESS=-1; PHASE=""; SUMMARY=""; DOWN_NOTES=0
  SEL=0; SBTOP=0; SCR=(0 0 0 0 0 0); OUT_FOLLOW=1; FSCANNED=0; DATA_VER=$(( DATA_VER + 1 ))
  # [v3] F6: metadata belongs to the results, so clear it with them
  CMD_DISPLAY=""; STARTED="-"; ELAPSED=0; SCAN_TARGET=""; SCAN_PROFILE=""; SCAN_RC=""; SCAN_STATE=idle
}

start_scan() {
  (( SCANNING )) && { msg "A scan is already running (X stops it)" 1; return; }
  command -v nmap >/dev/null 2>&1 || { msg "nmap not found in PATH" 1; return; }
  valid_target "$TARGET" || { msg "Invalid target" 1; return; }
  reset_results
  get_profile_argv "$PROFILE"
  local -a toks cmd
  read -ra toks <<<"$TARGET"
  cmd=(nmap "${PROFILE_ARGV[@]}" "${toks[@]}")
  CMD_DISPLAY="${cmd[*]}"; SCAN_TARGET=$TARGET; SCAN_PROFILE=$PROFILE     # [v3] F5 snapshot
  cmd=(nmap --stats-every 2s "${PROFILE_ARGV[@]}" "${toks[@]}")
  command -v stdbuf >/dev/null 2>&1 && cmd=(stdbuf -oL -eL "${cmd[@]}")
  [[ -n $RAW ]] && rm -f -- "$RAW"                                         # [v3] F10
  RAW="$TMPD/raw.$SECONDS.$RANDOM"
  : > "$RAW" || { msg "Cannot create temp file" 1; return; }
  exec 5<"$RAW"
  "${cmd[@]}" </dev/null >"$RAW" 2>&1 3<&- 5<&- &
  SCAN_PID=$!
  SCANNING=1; SCAN_STATE=scanning; STOP_REQ=0; T0=$SECONDS
  printf -v STARTED '%(%Y-%m-%d %H:%M:%S)T' -1
  ACTIVE_TAB=0; QUERY=""
  if [[ -n ${PROFILE_ROOT[$PROFILE]+x} ]] && (( EUID != 0 )); then
    msg "Scan started. Note: '${PROFILE_LABEL[$PROFILE]}' normally needs root" 1
  else
    msg "Scan started"
  fi
}

stop_scan() {
  (( SCANNING )) || { msg "No scan is running"; return; }
  (( STOP_REQ )) && return
  STOP_REQ=1; STOP_AT=$SECONDS; SCAN_STATE=stopping
  [[ -n $SCAN_PID ]] && kill -TERM "$SCAN_PID" 2>/dev/null
  msg "Stopping scan..."
}

tick_scan() {
  (( SCANNING )) || return 0
  local el=$(( SECONDS - T0 ))
  if (( el != ELAPSED )); then ELAPSED=$el; HCHG=1; (( ACTIVE_TAB == 4 )) && CHG=1; fi
  ingest
  if (( SCAN_TIMEOUT > 0 && ELAPSED >= SCAN_TIMEOUT && ! STOP_REQ )); then stop_scan; msg "Scan timeout reached" 1; fi
  (( STOP_REQ && SECONDS - STOP_AT >= 3 )) && [[ -n $SCAN_PID ]] && kill -KILL "$SCAN_PID" 2>/dev/null
  if ! kill -0 "$SCAN_PID" 2>/dev/null; then
    wait "$SCAN_PID" 2>/dev/null; SCAN_RC=$?
    SCAN_PID=""
    while :; do ingest; (( MORE )) || break; done          # [v3] F1: drain to EOF
    [[ -n $CARRY ]] && { ingest_line "$CARRY"; CARRY=""; DATA_VER=$(( DATA_VER + 1 )); }
    exec 5<&-
    SCANNING=0; CHG=1
    if [[ $MODE == confirm ]]; then MODE=main; fi
    if (( STOP_REQ )); then SCAN_STATE=stopped; msg "Scan stopped; partial results kept"
    elif (( SCAN_RC == 0 )); then SCAN_STATE="done"; msg "Scan complete: $N_UP hosts up, $N_OPEN open ports"
    else SCAN_STATE=failed; msg "nmap exited with code $SCAN_RC (see the Output tab)" 1; fi
  fi
}

# ══ rendering: one buffered frame, no forks ═══════════════════════════════════
F=""
fmt_time() {
  if (( $1 >= 3600 )); then printf -v REPLY '%d:%02d:%02d' $(( $1 / 3600 )) $(( $1 / 60 % 60 )) $(( $1 % 60 ))
  else printf -v REPLY '%02d:%02d' $(( $1 / 60 )) $(( $1 % 60 )); fi
}
at()  { F+="${CSI}$1;$2H"; }
fit() { REPLY=${1:0:$2}; REPLY+=${SP:0:$2-${#REPLY}}; }     # clip + pad to exactly $2 cells

add_pl() { PL_T[PL_N]=$1; PL_C[PL_N]=${2:-}; PL_N=$(( PL_N + 1 )); }
kv() { printf -v REPLY '%-13s %s' "$1" "$2"; add_pl "$REPLY" "${3:-}"; }
state_style() { case $1 in open) REPLY=$T_OK ;; closed*) REPLY=$T_MUTED ;; *) REPLY=$T_WARN ;; esac; }

build_ports_pane() {
  local n t shown=0
  (( ${#H_IP[@]} )) || return
  printf -v PL_HEAD '%-11s %-13s %-13s %s' PORT STATE SERVICE VERSION
  for n in ${H_PIDX[SEL]}; do
    (( OPEN_ONLY )) && [[ ${P_STATE[n]} != open ]] && continue
    printf -v t '%-11s %-13s %-13s %s' "${P_PORT[n]}" "${P_STATE[n]}" "${P_SVC[n]}" "${P_VER[n]}"
    [[ -n $QUERY && ${t,,} != *"${QUERY,,}"* ]] && continue
    state_style "${P_STATE[n]}"; add_pl "$t" "$REPLY"; shown=$(( shown + 1 ))
  done
  (( shown )) || add_pl "No ports to show for this host." "$T_MUTED"
}
build_details_pane() {
  (( ${#H_IP[@]} )) || return
  local i=$SEL n
  kv Address "${H_IP[i]}" "$T_TITLE"; kv Hostname "${H_NAME[i]:--}"
  if [[ ${H_ST[i]} == up ]]; then kv State up "$T_OK"; else kv State down "$T_ERR"; fi
  kv Latency "${H_LAT[i]:--}"; kv "MAC address" "${H_MAC[i]:--}"; kv "Operating sys" "${H_OS[i]:--}"
  kv "Open ports" "${H_OPEN[i]}"; add_pl ""; add_pl "Open services" "$T_HEAD"
  for n in ${H_PIDX[i]}; do
    [[ ${P_STATE[n]} == open ]] || continue
    printf -v REPLY '  %-11s %-13s %s' "${P_PORT[n]}" "${P_SVC[n]}" "${P_VER[n]}"; add_pl "$REPLY" "$T_OK"
  done
}
build_topology_pane() {
  local -a grp=(); local -A members=() count=(); local i g m last k
  for (( i = 0; i < ${#H_IP[@]}; i++ )); do           # [v3] F8: one pass
    if [[ ${H_IP[i]} =~ ^([0-9]+\.[0-9]+\.[0-9]+)\.[0-9]+$ ]]; then g="${BASH_REMATCH[1]}.0/24"; else g="other"; fi
    [[ -z ${count[$g]+x} ]] && { grp+=("$g"); count[$g]=0; }
    count[$g]=$(( count[$g] + 1 )); members[$g]+=" $i"
  done
  for g in "${grp[@]}"; do
    add_pl "$g  (${count[$g]} hosts)" "$T_TITLE"
    k=0; last=${count[$g]}
    for m in ${members[$g]}; do
      k=$(( k + 1 ))
      local br=$G_BRN; (( k == last )) && br=$G_END
      printf -v REPLY ' %-16s %-4s open %-4s %s' "${H_IP[m]}" "${H_ST[m]}" "${H_OPEN[m]}" "${H_NAME[m]}"
      if [[ ${H_ST[m]} == up ]]; then add_pl "  $br$REPLY" "$T_OK"; else add_pl "  $br$REPLY" "$T_MUTED"; fi
    done
  done
}
build_info_pane() {
  [[ -n $SCAN_TARGET ]] || return
  fmt_time "$ELAPSED"; local t=$REPLY priv=non-root; (( EUID == 0 )) && priv=root
  kv Target "$SCAN_TARGET"; kv Profile "${PROFILE_LABEL[$SCAN_PROFILE]}"; kv Command "$CMD_DISPLAY" "$T_ACCENT"
  kv Started "$STARTED"; kv Elapsed "$t"; kv State "$SCAN_STATE"; kv "Exit code" "${SCAN_RC:--}"
  kv Privileges "$priv"; add_pl ""
  kv "Hosts up" "$N_UP of ${#H_IP[@]}"; kv "Open ports" "$N_OPEN"; kv "Output lines" "${#OUT_LINES[@]}"
  kv "Down notes" "$DOWN_NOTES"; kv Summary "${SUMMARY:--}"
}
build_welcome() {
  add_pl ""; add_pl "  $G_LOGO  Ready to scan" "$T_TITLE"; add_pl ""
  add_pl "  Target    $TARGET" "$T_HEAD"
  add_pl "  Profile   ${PROFILE_LABEL[$PROFILE]}: ${PROFILE_DESC[$PROFILE]}"; add_pl ""
  add_pl "  S  start the scan" "$T_ACCENT"; add_pl "  T  change the target" "$T_ACCENT"
  add_pl "  P  choose a profile" "$T_ACCENT"; add_pl "  ?  all keys" "$T_ACCENT"; add_pl ""
  add_pl "  Only scan networks you are authorised to test." "$T_MUTED"
}

build_pane() {   # [v3] F8: rebuild only when something it depends on changed
  local key="$ACTIVE_TAB|$DATA_VER|$OPEN_ONLY|$QUERY|$TW|$SCAN_STATE|$TARGET|$PROFILE"
  (( ACTIVE_TAB == 1 || ACTIVE_TAB == 2 )) && key+="|$SEL"      # only these depend on the host
  (( ACTIVE_TAB == 4 )) && key+="|$ELAPSED"
  [[ $key == "$CKEY" ]] && return
  CKEY=$key; PL_N=0; PL_T=(); PL_C=(); PL_HEAD=""
  case $ACTIVE_TAB in
    0) [[ $SCAN_STATE == idle ]] && build_welcome ;;
    1) build_ports_pane ;; 2) build_details_pane ;; 3) build_topology_pane ;; 4) build_info_pane ;;
  esac
  if (( PL_N == 0 && ACTIVE_TAB != 0 )); then add_pl ""; add_pl "  Nothing here yet. Press S to scan." "$T_MUTED"; fi
}

out_style() {
  case $1 in
    "Nmap scan report"*) REPLY=$T_TITLE ;;
    [0-9]*/tcp*" open "*|[0-9]*/udp*" open "*) REPLY=$T_OK ;;
    [0-9]*/*filtered*) REPLY=$T_WARN ;;
    *QUITTING*|*ERROR*|*Failed*|*"requires root"*) REPLY=$T_ERR ;;
    *WARNING*|*Warning*|"Note: "*) REPLY=$T_WARN ;;
    "Nmap done"*) REPLY=$T_HEAD ;;
    *) REPLY="" ;;
  esac
}
update_filter() {   # incremental: only lines not yet examined
  local n=${#OUT_LINES[@]} q=${QUERY,,}
  while (( FSCANNED < n )); do
    [[ ${OUT_LINES[FSCANNED],,} == *"$q"* ]] && FOUT+=("${OUT_LINES[FSCANNED]}")
    FSCANNED=$(( FSCANNED + 1 ))
  done
}

draw_header() {
  local badge bst
  case $SCAN_STATE in
    scanning) fmt_time "$ELAPSED"; badge=" ${SPIN[FRAME % ${#SPIN[@]}]} SCANNING $REPLY "; bst=$T_BADGE_RUN ;;
    stopping) badge=" STOPPING "; bst=$T_BADGE_RUN ;;
    done)     fmt_time "$ELAPSED"; badge=" DONE $REPLY "; bst=$T_BADGE_OK ;;
    stopped)  badge=" STOPPED "; bst=$T_BADGE_IDLE ;;
    failed)   badge=" FAILED rc=$SCAN_RC "; bst=$T_BADGE_ERR ;;
    *)        badge=" READY "; bst=$T_BADGE_IDLE ;;
  esac
  local title=" $G_LOGO ZENMAP TUI $VERSION  $G_SEP  network explorer"
  fit "$title" $(( COLS - ${#badge} - 1 ))
  at 1 1; F+="${T_BAR}${BOLD}${REPLY}${RST}${bst}${badge}${RST}${T_BAR} ${RST}"

  local priv=" non-root "; (( EUID == 0 )) && priv=" root "
  local pl="${PROFILE_LABEL[$PROFILE]}"
  local avail=$(( COLS - ${#priv} - ${#pl} - 24 )); (( avail < 8 )) && avail=8
  local tg=${TARGET:0:avail}
  local used=$(( 9 + ${#tg} + 12 + ${#pl} ))
  at 2 1; F+=" ${T_MUTED}Target ${RST} ${BOLD}${tg}${RST}    ${T_MUTED}Profile ${RST} ${T_ACCENT}${pl}${RST}"
  F+="${SP:0:COLS-used-${#priv}-1}${T_MUTED}${priv}${RST} "

  at 3 1; F+="${CSI}2K"
  if (( SCANNING )); then
    local w=30; (( COLS < 90 )) && w=18
    local ph=${PHASE:-starting}
    if (( PROGRESS >= 0 )); then
      local fill=$(( PROGRESS * w / 100 )) bar rest
      bar=${SP:0:fill}; rest=${SP:0:w-fill}
      F+=" ${T_WARN}${bar// /$G_FULL}${RST}${T_BORDER}${rest// /$G_EMPTY}${RST} ${BOLD}${PROGRESS}%${RST} "
      F+="${T_MUTED}${ph:0:COLS-w-9}${RST}"
    else
      F+=" ${T_MUTED}Waiting for nmap progress...${RST}"
    fi
  elif [[ -n $SCAN_TARGET ]]; then
    F+=" ${T_OK}$G_UP $N_UP up${RST}   ${T_ACCENT}$N_OPEN open ports${RST}   ${T_MUTED}${#H_IP[@]} hosts seen${RST}"
    [[ $SCAN_TARGET != "$TARGET" || $SCAN_PROFILE != "$PROFILE" ]] && F+="   ${T_WARN}settings changed: S rescans${RST}"
  fi
}

draw_panels() {
  local li=$(( LW - 2 )) ri=$(( RW - 2 )) rc=$(( LW + 1 ))
  # top border: hosts title + tab strip
  local title=" Hosts ${#H_IP[@]} "
  at 4 1; F+="${T_BORDER}${G_TL}${G_H}${RST}${T_HEAD}${title}${RST}${T_BORDER}${RULE:0:li-1-${#title}}${G_TR}${RST}"
  at 4 "$rc"; F+="${T_BORDER}${G_TL}${G_H}${RST}"
  local i lab used=1 full=0
  for (( i = 0; i < 5; i++ )); do full=$(( full + ${#TAB_NAMES[i]} + 4 )); done
  for (( i = 0; i < 5; i++ )); do
    lab=" $(( i + 1 )) ${TAB_NAMES[i]} "
    (( full > ri - 1 && i != ACTIVE_TAB )) && lab=" $(( i + 1 )) "       # compact strip
    (( used + ${#lab} > ri )) && break
    used=$(( used + ${#lab} ))
    if (( i == ACTIVE_TAB )); then F+="${T_SEL}${BOLD}${lab}${RST}"; else F+="${T_MUTED}${lab}${RST}"; fi
  done
  F+="${T_BORDER}${RULE:0:ri-used}${G_TR}${RST}"

  # pane content
  build_pane
  local total src=pl
  if (( ACTIVE_TAB == 0 )) && [[ $SCAN_STATE != idle ]]; then
    if [[ -n $QUERY ]]; then update_filter; src=filt; total=${#FOUT[@]}; else src=out; total=${#OUT_LINES[@]}; fi
  else total=$PL_N; fi
  local head=$PL_HEAD hrows=0
  [[ -n $head ]] && hrows=1
  VIEW_H=$(( BH - hrows ))
  local maxtop=$(( total - VIEW_H )); (( maxtop < 0 )) && maxtop=0
  local top=${SCR[ACTIVE_TAB]}
  if (( ACTIVE_TAB == 0 )) && [[ $src != pl ]] && (( OUT_FOLLOW )); then top=$maxtop; fi
  (( top > maxtop )) && top=$maxtop; (( top < 0 )) && top=0
  SCR[ACTIVE_TAB]=$top; LAST_TOP[ACTIVE_TAB]=$top
  (( ACTIVE_TAB == 0 && top >= maxtop )) && OUT_FOLLOW=1

  # scrollbar geometry
  local th=0 tp=0
  if (( total > VIEW_H )); then
    th=$(( VIEW_H * VIEW_H / total )); (( th < 1 )) && th=1
    tp=$(( top * (VIEW_H - th) / maxtop ))
  fi

  (( SEL < SBTOP )) && SBTOP=$SEL
  (( SEL >= SBTOP + BH )) && SBTOP=$(( SEL - BH + 1 ))
  (( SBTOP < 0 )) && SBTOP=0

  local r row idx hi gl gst nm cnt txt clr edge ER
  for (( r = 0; r < BH; r++ )); do
    row=$(( 5 + r ))
    at "$row" 1; F+="${T_BORDER}${G_V}${RST}"
    idx=$(( SBTOP + r ))
    if (( idx < ${#H_IP[@]} )); then
      if [[ ${H_ST[idx]} == up ]]; then gl=$G_UP; gst=$T_OK; else gl=$G_DN; gst=$T_MUTED; fi
      cnt=${H_OPEN[idx]}; (( cnt )) || cnt=""
      fit "${H_NAME[idx]:-${H_IP[idx]}}" $(( li - 5 - ${#cnt} )); nm=$REPLY
      if (( idx == SEL )); then F+="${T_SEL}${G_SEL}${gl} ${nm} ${cnt} ${RST}"
      else F+=" ${gst}${gl}${RST} ${nm} ${T_MUTED}${cnt}${RST} "; fi
    elif (( r == 1 && ${#H_IP[@]} == 0 )); then fit "  No hosts yet" "$li"; F+="${T_MUTED}${REPLY}${RST}"
    else F+=${SP:0:li}; fi
    F+="${T_BORDER}${G_V}${RST}"

    at "$row" "$rc"; F+="${T_BORDER}${G_V}${RST} "
    txt=""; clr=""; ER=$(( r - hrows )); edge="${T_BORDER}${G_V}"
    if (( r < hrows )); then txt=$head; clr=$T_HEAD
    else
      hi=$(( top + ER ))
      if (( hi < total )); then
        case $src in
          out)  txt=${OUT_LINES[hi]}; out_style "$txt"; clr=$REPLY ;;
          filt) txt=${FOUT[hi]}; out_style "$txt"; clr=$REPLY ;;
          *)    txt=${PL_T[hi]}; clr=${PL_C[hi]} ;;
        esac
      elif [[ $src == filt ]] && (( total == 0 && ER == 1 )); then txt="No lines match \"$QUERY\"."; clr=$T_MUTED
      fi
      (( th && ER >= tp && ER < tp + th )) && edge="${T_ACCENT}${G_THUMB}"
    fi
    fit "$txt" "$TW"
    F+="${clr}${REPLY}${RST} ${edge}${RST}"
  done

  # bottom border with position read-out
  local pos="" filt=""
  (( total > VIEW_H )) && pos=" $(( top + 1 ))-$(( top + VIEW_H ))/$total "
  [[ -n $QUERY ]] && (( ACTIVE_TAB < 2 )) && filt=" filter: ${QUERY:0:20} "
  (( OPEN_ONLY && ACTIVE_TAB == 1 )) && filt+=" open only "
  at $(( ROWS - 2 )) 1; F+="${T_BORDER}${G_BL}${RULE:0:li}${G_BR}${G_BL}${G_H}${RST}${T_WARN}${filt}${RST}"
  local fillw=$(( ri - 1 - ${#filt} - ${#pos} )); (( fillw < 0 )) && fillw=0
  F+="${T_BORDER}${RULE:0:fillw}${RST}${T_MUTED}${pos}${RST}${T_BORDER}${G_BR}${RST}"
}

draw_footer() {
  at $(( ROWS - 1 )) 1; F+="${CSI}2K"
  if [[ $MODE == search ]]; then
    F+=" ${T_ACCENT}${BOLD}/${RST}${QUERY:0:COLS-30}${REV} ${RST}  ${T_MUTED}Enter keep  Esc clear${RST}"
  elif [[ -n $MSG ]]; then
    local st=$T_ACCENT; (( MSG_ERR )) && st=$T_ERR
    F+=" ${st}${MSG:0:COLS-2}${RST}"
  fi
  local -a keys
  case $MODE in
    profile) keys=("↑↓:Select" "Enter:Apply" "Esc:Cancel") ;;
    prompt)  keys=("Enter:Save" "Esc:Cancel" "^U:Clear") ;;
    help)    keys=("↑↓:Scroll" "Esc:Close") ;;
    confirm) keys=("Y:Stop and quit" "N:Keep scanning") ;;
    search)  keys=("Enter:Keep" "Esc:Clear") ;;
    *)
      if (( SCANNING )); then keys=("X:Stop"); else keys=("S:Scan"); fi
      keys+=("T:Target" "P:Profile")
      case $ACTIVE_TAB in 0) keys+=("/:Search") ;; 1) keys+=("O:Open only" "/:Filter") ;; esac
      keys+=("J/K:Host" "E:Export" "?:Help" "Q:Quit") ;;
  esac
  local k cap lab used=1 out=" " tail="" tw=0
  if [[ $MODE == main ]]; then tail="?:Help Q:Quit"; tw=18; fi     # always reserve Help/Quit
  for k in "${keys[@]}"; do
    [[ -n $tail && ( $k == "?:Help" || $k == "Q:Quit" ) ]] && continue
    cap=${k%%:*}; lab=${k#*:}
    (( used + ${#cap} + ${#lab} + 5 > COLS - tw )) && continue
    used=$(( used + ${#cap} + ${#lab} + 5 ))
    out+="${T_KEY} ${cap} ${RST} ${lab}  "
  done
  [[ -n $tail ]] && out+="${T_KEY} ? ${RST} Help  ${T_KEY} Q ${RST} Quit"
  (( UTF )) || out=${out//↑↓/Up\/Dn}
  at "$ROWS" 1; F+="${CSI}2K${out}"
}

# ── dialogs ────────────────────────────────────────────────────────────────────
declare -a ML_T=() ML_C=()
ml() { ML_T+=("$1"); ML_C+=("${2:-}"); }
MD_TOP=0; MD_LEFT=0
draw_modal() {   # title width scroll_top  (rows come from ML_T/ML_C)
  local title=" $1 " w=$2 from=$3 n=${#ML_T[@]} h i
  (( w > COLS - 4 )) && w=$(( COLS - 4 ))
  h=$(( n + 2 )); (( h > ROWS - 4 )) && h=$(( ROWS - 4 ))
  MD_TOP=$(( (ROWS - h) / 2 + 1 )); MD_LEFT=$(( (COLS - w) / 2 + 1 ))
  at "$MD_TOP" "$MD_LEFT"
  F+="${T_ACCENT}${G_TL}${G_H}${RST}${T_TITLE}${title}${RST}${T_ACCENT}${RULE:0:w-3-${#title}}${G_TR}${RST}"
  for (( i = 0; i < h - 2; i++ )); do
    fit "${ML_T[from+i]-}" $(( w - 4 ))
    at $(( MD_TOP + 1 + i )) "$MD_LEFT"
    F+="${T_ACCENT}${G_V}${RST} ${ML_C[from+i]-}${REPLY}${RST} ${T_ACCENT}${G_V}${RST}"
  done
  at $(( MD_TOP + h - 1 )) "$MD_LEFT"; F+="${T_ACCENT}${G_BL}${RULE:0:w-2}${G_BR}${RST}"
}

build_help() {
  ml "Scan" "$T_HEAD"
  ml "  S          start a scan           X   stop it"
  ml "  T          edit the target        P   choose a profile"
  ml "  E          export TXT + CSV       C   clear results"
  ml "Navigate" "$T_HEAD"
  ml "  Tab / ←→   switch tabs            1-5 jump to a tab"
  ml "  ↑↓ PgUp/Dn scroll                 Home / End  top / follow"
  ml "  J / K      next / previous host"
  ml "View" "$T_HEAD"
  ml "  /          search output or ports (Esc clears)"
  ml "  O          Ports tab: open ports only"
  ml "  Ctrl+L     redraw the screen      Q   quit"
  ml ""
  ml "Targets: IPs, ranges, CIDR, hostnames, space separated." "$T_MUTED"
  ml "A token cannot start with '-' (blocks option injection)." "$T_MUTED"
}

draw_dialogs() {
  ML_T=(); ML_C=()
  local i k
  case $MODE in
    help)
      build_help
      local max=$(( ${#ML_T[@]} - (ROWS - 6) )); (( max < 0 )) && max=0
      (( SCR[5] > max )) && SCR[5]=$max
      LAST_TOP[5]=${SCR[5]}
      draw_modal "Keyboard help" 66 "${SCR[5]}" ;;
    profile)
      for (( i = 0; i < ${#PROFILE_KEYS[@]}; i++ )); do
        k=${PROFILE_KEYS[i]}
        printf -v REPLY ' %d  %-14s %s' $(( i + 1 )) "${PROFILE_LABEL[$k]}" "${PROFILE_DESC[$k]}"
        if (( i == PSEL )); then ml "$REPLY" "$T_SEL"; else ml "$REPLY"; fi
      done
      k=${PROFILE_KEYS[PSEL]}; get_profile_argv "$k"
      ml ""; ml " Runs: nmap ${PROFILE_ARGV[*]}" "$T_ACCENT"
      if [[ -n ${PROFILE_ROOT[$k]+x} ]] && (( EUID != 0 )); then ml " Needs root; you are not root." "$T_WARN"; fi
      draw_modal "Scan profile" 62 0 ;;
    confirm)
      ml ""; ml "A scan is still running."; ml "Stop it and quit?"; ml ""
      ml "[Y] Stop and quit     [N] Keep scanning" "$T_HEAD"
      draw_modal "Quit" 48 0 ;;
    prompt)
      local w=66; (( w > COLS - 4 )) && w=$(( COLS - 4 ))
      local fw=$(( w - 6 )) ws=0
      (( PCUR > fw - 1 )) && ws=$(( PCUR - fw + 1 ))
      fit "${PBUF:ws:fw}" "$fw"
      ml ""; ml " $REPLY " "$REV"; ml ""
      if [[ -n $PERR ]]; then ml "$PERR" "$T_ERR"; else ml "Examples: 10.0.0.0/24   10.0.0.1-50   scanme.nmap.org" "$T_MUTED"; fi
      draw_modal "Scan target" 66 0
      CURSOR="${CSI}$(( MD_TOP + 2 ));$(( MD_LEFT + 3 + PCUR - ws ))H${CSI}?25h"; F+=$CURSOR ;;
  esac
}

# [v3] ?2026 = synchronized output: supporting terminals show the frame at once, others ignore it
emit() { printf '%s' "${CSI}?2026h${F}${CSI}?2026l" >&3 || QUIT=1; }
render() {
  F="${CSI}?25l"
  if (( TOO_SMALL )); then
    F+="${CSI}2J${CSI}H${T_WARN}Terminal too small: need 64x16, have ${COLS}x${ROWS}.${RST}"
    F+="${CSI}2;1HEnlarge the window, or press Q to quit."
  else
    draw_header; draw_panels; draw_footer; draw_dialogs
  fi
  emit
}
render_header() {   # [v3] clock/spinner ticks repaint three rows, not the whole screen
  (( TOO_SMALL )) && return
  F="${CSI}?25l"; draw_header
  [[ $MODE == prompt ]] && F+=$CURSOR
  emit
}

# ══ input [v2] C3/C7 ══════════════════════════════════════════════════════════
KEY=""
read_key() {   # sets KEY: TICK EOF UP DOWN LEFT RIGHT HOME END PGUP PGDN BTAB DEL ENTER ESC TAB BS or the literal char
  local c="" seq="" ch rc
  KEY=""
  IFS= read -rsn1 -t 0.25 -u 3 c; rc=$?
  if (( rc > 128 )); then KEY=TICK; return; fi
  if (( rc != 0 )); then KEY=EOF; return; fi         # tty closed
  case $c in
    "")           KEY=ENTER ;;                        # newline is the read delimiter -> empty
    $'\r')        KEY=ENTER ;;
    $'\t')        KEY=TAB ;;
    $'\177'|$'\b') KEY=BS ;;
    $'\f')        KEY=REDRAW ;;                       # [v3] Ctrl+L
    "$ESC")
      IFS= read -rsn1 -t 0.05 -u 3 ch; rc=$?
      if (( rc != 0 )); then KEY=ESC; return; fi      # lone ESC
      if [[ $ch == '[' || $ch == O ]]; then
        local n=0
        while (( n < 8 )); do
          IFS= read -rsn1 -t 0.05 -u 3 ch || break
          seq+=$ch; n=$(( n + 1 ))
          [[ $ch == [A-Za-z~] ]] && break
        done
        case $seq in
          A) KEY=UP ;; B) KEY=DOWN ;; C) KEY=RIGHT ;; D) KEY=LEFT ;; H|1~|7~) KEY=HOME ;;
          F|4~|8~) KEY=END ;; 5~) KEY=PGUP ;; 6~) KEY=PGDN ;; Z) KEY=BTAB ;; 3~) KEY=DEL ;;
          *) KEY=NONE ;;
        esac
      else KEY=NONE; fi ;;
    *) KEY=$c ;;
  esac
}

# ── actions ────────────────────────────────────────────────────────────────────
set_tab() { ACTIVE_TAB=$1; }
move_host() {
  local n=$(( SEL + $1 )); (( n >= ${#H_IP[@]} )) && n=$(( ${#H_IP[@]} - 1 )); (( n < 0 )) && n=0
  (( n != SEL )) && { SEL=$n; SCR[1]=0; SCR[2]=0; }          # [v3] new host starts at the top
}
scroll() {   # scroll delta|home|end for the active pane
  local t=$ACTIVE_TAB; [[ $MODE == help ]] && t=5
  case $1 in
    home) SCR[t]=0; (( t == 0 )) && OUT_FOLLOW=0 ;;
    end)  SCR[t]=999999999; (( t == 0 )) && OUT_FOLLOW=1 ;;
    *)    SCR[t]=$(( LAST_TOP[t] + $1 )); (( SCR[t] < 0 )) && SCR[t]=0
          (( t == 0 && $1 < 0 )) && OUT_FOLLOW=0 ;;
  esac
}
set_query() { QUERY=$1; FOUT=(); FSCANNED=0; SCR[0]=0; SCR[1]=0; OUT_FOLLOW=1; }

csv_field() {   # [v2] quote + neutralise spreadsheet formulas (=,+,-,@)
  local v=$1
  [[ $v == [=+@-]* ]] && v="'$v"
  v=${v//\"/\"\"}
  REPLY="\"$v\""
}
export_results() {
  (( ${#OUT_LINES[@]} )) || { msg "Nothing to export" 1; return; }
  local dir=${ZENMAP_OUT:-$PWD} ts base i hp f1 f2 f3 f4 f5 f6
  [[ -d $dir && -w $dir ]] || { msg "Export dir not writable: $dir" 1; return; }
  printf -v ts '%(%Y%m%d_%H%M%S)T' -1
  base="$dir/zenmap_$ts"
  # noclobber: never overwrite or follow a pre-planted file
  if ! ( set -o noclobber; printf '%s\n' "${OUT_LINES[@]}" > "$base.txt" ) 2>/dev/null; then
    msg "Export failed (file exists or not writable)" 1; return
  fi
  if ! (
    set -o noclobber
    printf 'host,hostname,host_state,port,proto,port_state,service,version\n'
    for (( i = 0; i < ${#P_HOST[@]}; i++ )); do
      hp=${P_HOST[i]}
      csv_field "${H_IP[hp]}"; f1=$REPLY; csv_field "${H_NAME[hp]}"; f2=$REPLY; csv_field "${H_ST[hp]}"; f3=$REPLY
      csv_field "${P_PORT[i]%/*}"; f4=$REPLY; csv_field "${P_PORT[i]#*/}"; f5=$REPLY; csv_field "${P_STATE[i]}"; f6=$REPLY
      local f7 f8; csv_field "${P_SVC[i]}"; f7=$REPLY; csv_field "${P_VER[i]}"; f8=$REPLY
      printf '%s,%s,%s,%s,%s,%s,%s,%s\n' "$f1" "$f2" "$f3" "$f4" "$f5" "$f6" "$f7" "$f8"
    done > "$base.csv"
  ) 2>/dev/null; then msg "Wrote $base.txt (CSV failed)" 1; return; fi
  msg "Exported: $base.{txt,csv}"
}

enter_prompt() { PBUF=$TARGET; PCUR=${#PBUF}; PERR=""; MODE=prompt; }

handle_prompt_key() {
  case $KEY in
    ENTER)
      if valid_target "$PBUF"; then TARGET=$PBUF; MODE=main; msg "Target set. Press S to scan"
      else PERR="Invalid: use letters digits . _ : / , * - (no leading '-')"; fi ;;
    ESC) MODE=main ;;
    BS)    (( PCUR > 0 )) && { PBUF="${PBUF:0:PCUR-1}${PBUF:PCUR}"; PCUR=$(( PCUR - 1 )); PERR=""; } ;;
    DEL)   PBUF="${PBUF:0:PCUR}${PBUF:PCUR+1}" ;;
    LEFT)  (( PCUR > 0 )) && PCUR=$(( PCUR - 1 )) ;;
    RIGHT) (( PCUR < ${#PBUF} )) && PCUR=$(( PCUR + 1 )) ;;
    HOME|$'\001') PCUR=0 ;;
    END|$'\005')  PCUR=${#PBUF} ;;
    $'\025') PBUF=""; PCUR=0; PERR="" ;;
    ?)  if [[ $KEY =~ ^[A-Za-z0-9._:/,*\ -]$ ]] && (( ${#PBUF} < 256 )); then
          PBUF="${PBUF:0:PCUR}${KEY}${PBUF:PCUR}"; PCUR=$(( PCUR + 1 )); PERR=""
        else PERR="That character is not allowed in a target"; fi ;;
  esac
}

handle_search_key() {
  case $KEY in
    ENTER) MODE=main ;;
    ESC)   set_query ""; MODE=main ;;
    BS)    [[ -n $QUERY ]] && set_query "${QUERY%?}" ;;
    $'\025') set_query "" ;;
    ?)     [[ $KEY == [[:print:]] ]] && (( ${#QUERY} < 64 )) && set_query "$QUERY$KEY" ;;
  esac
}

pick_profile_idx() { PROFILE=${PROFILE_KEYS[$1]}; MODE=main; msg "Profile: ${PROFILE_LABEL[$PROFILE]}"; }
handle_profile_key() {
  local np=${#PROFILE_KEYS[@]}
  case $KEY in
    UP|k)   PSEL=$(( (PSEL + np - 1) % np )) ;;
    DOWN|j) PSEL=$(( (PSEL + 1) % np )) ;;
    ENTER)  pick_profile_idx "$PSEL" ;;
    ESC|q|Q) MODE=main ;;
    [1-9])  (( KEY <= np )) && pick_profile_idx $(( KEY - 1 )) ;;
  esac
}

handle_main_key() {
  case $KEY in
    s|S) start_scan ;;
    x|X) stop_scan ;;
    t|T) enter_prompt ;;
    p|P) local i; for (( i = 0; i < ${#PROFILE_KEYS[@]}; i++ )); do [[ ${PROFILE_KEYS[i]} == "$PROFILE" ]] && PSEL=$i; done; MODE=profile ;;
    e|E) export_results ;;
    c|C) if (( SCANNING )); then msg "Stop the scan first" 1; else reset_results; set_query ""; msg "Cleared"; fi ;;
    o|O) (( ACTIVE_TAB == 1 )) && { OPEN_ONLY=$(( ! OPEN_ONLY )); SCR[1]=0; } ;;
    /)   (( ACTIVE_TAB > 1 )) && ACTIVE_TAB=0; MODE=search ;;
    '?'|h|H) MODE=help; SCR[5]=0 ;;
    q|Q) if (( SCANNING )); then MODE=confirm; else QUIT=1; fi ;;
    ESC) [[ -n $QUERY ]] && set_query "" ;;
    TAB|RIGHT) set_tab $(( (ACTIVE_TAB + 1) % 5 )) ;;
    LEFT|BTAB) set_tab $(( (ACTIVE_TAB + 4) % 5 )) ;;
    [1-5]) set_tab $(( KEY - 1 )) ;;
    UP) scroll -1 ;;  DOWN) scroll 1 ;;
    PGUP) scroll $(( -(VIEW_H - 1) )) ;;  PGDN) scroll $(( VIEW_H - 1 )) ;;
    HOME) scroll home ;;  END) scroll end ;;
    j|J|']') move_host 1 ;;
    k|K|'[') move_host -1 ;;
  esac
}

handle_key() {
  if [[ $KEY == REDRAW ]]; then GOT_WINCH=1; return; fi
  # [v3] F4: when the UI cannot be drawn, Q must always work, whatever dialog was open
  if (( TOO_SMALL )); then [[ $KEY == [qQ] ]] && QUIT=1; return; fi
  case $MODE in
    prompt)  handle_prompt_key ;;
    profile) handle_profile_key ;;
    search)  handle_search_key ;;
    confirm) case $KEY in y|Y|q|Q) QUIT=1 ;; n|N|ESC) MODE=main ;; esac ;;
    help)    case $KEY in UP) scroll -1 ;; DOWN) scroll 1 ;; ESC|q|Q|'?'|h|ENTER) MODE=main ;; esac ;;
    *)       handle_main_key ;;
  esac
}

# ══ main ═════════════════════════════════════════════════════════════════════
main() {
  STTY_SAVE=$(stty -g <&3 2>/dev/null) || STTY_SAVE=""
  stty -echo -icanon -ixon -ixoff min 1 time 0 <&3 2>/dev/null
  printf '%s' "${CSI}?1049h${CSI}?7l${CSI}2J${CSI}H" >&3
  local dirty=1 hdirty=0 last_sec=-1 skipped=0
  while (( ! QUIT )); do
    if (( GOT_WINCH )); then GOT_WINCH=0; recalc_layout; printf '%s' "${CSI}2J" >&3; dirty=1; fi
    CHG=0; HCHG=0; tick_scan
    (( HCHG )) && hdirty=1
    if (( CHG )); then
      # [v3] never repaint under an open dialog (flicker); closing it redraws everything
      case $MODE in main|search) dirty=1 ;; *) hdirty=1 ;; esac
    fi
    if (( SECONDS != last_sec )); then
      last_sec=$SECONDS
      if [[ -n $MSG ]] && (( SECONDS >= MSG_UNTIL )); then MSG=""; dirty=1; fi
    fi
    if (( dirty )); then
      # [v3] F9: while input is queued (paste, key repeat) process it before redrawing
      if (( skipped < 64 )) && read -t 0 -u 3 2>/dev/null; then skipped=$(( skipped + 1 ))
      else render; dirty=0; hdirty=0; skipped=0; fi
    elif (( hdirty )); then render_header; hdirty=0
    fi
    read_key
    case $KEY in
      TICK) (( SCANNING )) && { FRAME=$(( FRAME + 1 )); hdirty=1; } ;;
      EOF)  QUIT=1 ;;
      *)    handle_key; dirty=1 ;;
    esac
  done
}
main
exit "$EXIT_RC"
