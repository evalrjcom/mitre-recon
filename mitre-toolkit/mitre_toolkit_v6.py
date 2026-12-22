#!/usr/bin/env python3
"""
mitre_toolkit_v6.py
--------------------------------------------------------------------
MITRE ATT&CK Tactic Launcher for Kali / Parrot / other pentest distros
(OSCP lab / CTF use)

Purpose
-------
A single-file Tkinter GUI that organizes the security tools already
bundled in mainstream pentest distros (Kali Linux, Parrot Security OS,
BlackArch, and similar Debian/Arch-based derivatives) by MITRE ATT&CK
tactic, and launches the selected tool (with a user-supplied target/
argument string) in a new terminal window, or in a terminal embedded
right in the tab -- against one target, or a whole queue of them. It
does not embed any exploit code, payload generators' output, or attack
automation of its own -- it is purely an orchestration / reporting
front-end over tools you already have installed and are authorized to
use (OSCP labs, HTB, your own range).

Every launch is timestamped and appended to a local session log
(~/mitre_toolkit_sessions/session_<date>.log) so you can reuse the
log as raw material for your OSCP report timeline; it can also be
exported to JSON (File > Export Session Log as JSON) and a tab's log
entries + PNG snapshots bundled into one zip (per-tab "Bundle Report"
button) for dropping straight into a report. Credential-bearing flags
(-p/--password/-H/--hash/etc., including combined forms like -pFoo or
--password=Foo) are redacted before anything is written to that log --
see SessionLogger._redact_argv(). v4: that redaction is now tool-aware
-- msfvenom's "-p" (payload module, e.g. "-p windows/meterpreter/
reverse_tcp") is no longer mistaken for a password flag and masked,
which previously corrupted exactly the report data this log exists
to preserve. v5: redaction also covers "user:pass@host" / URL-userinfo
credentials (the documented Impacket target format used to be logged in
PLAINTEXT) and no longer masks nmap's -p/-Pn or scp's -P (ports).

Design notes
------------
- Tool availability is checked with shutil.which() at startup; tools
  not found on $PATH are greyed out rather than hidden, so you can
  see what your distro expects vs. what's actually installed.
- Commands are launched via the user's terminal emulator (auto-
  detected, overridable) using `-e` / `-hold` semantics so the
  window stays open after the tool exits and you can read output.
- Target/argument substitution uses a `{target}` placeholder in each
  command template. Most tools take a single bare host/IP/URL/path,
  substituted as ONE argv element. A handful of tools (Hydra, netexec,
  hashcat, nc, scp, msfvenom, searchsploit, john, responder) expect the
  target field to hold several of THEIR OWN arguments, space-separated,
  exactly as documented in that tool's notes (e.g. Hydra: "-l admin -P
  wordlist.txt ssh://10.10.10.10") -- those tools are marked
  target_is_argv=True on their Tool() entry, and the target string is
  itself shlex.split() into multiple argv elements. Either way, nothing
  is ever passed through a shell string built by concatenation and
  `shell=True` is never used: the *user's* target text is parsed with
  Python's own shlex (no shell involved), and the resulting argv list
  is what actually executes.
- A live hint under the target field flags a target string that looks
  malformed for the currently selected tool (stray spaces for a
  simple-target tool, unbalanced quotes for an argv-mode one) before
  you launch anything, not after.
- No command is ever executed with shell=True.

Requires: Python 3.8+, Tkinter (python3-tk), and a pentest distro
(Kali, Parrot, BlackArch, etc.) with the referenced tools on $PATH.
Optional, for the embedded-terminal tabs: `pip install pyte Pillow`
(pyte renders the pty output and its scrollback history; Pillow
renders PNG snapshots).

Chroot note: a chroot target (File > Set Chroot Path) requires running
this GUI as root, and os.chroot() alone is NOT a security sandbox --
a root process can trivially escape a plain chroot. It exists here as
a convenience for running a tool against a different filesystem layout
(e.g. a 32-bit or legacy toolchain), not as isolation/containment.

v6: UI/UX pass -- one consistent dark theme across every widget (ttk.Style
plus direct coloring of the plain Tk widgets ttk can't style: the tool
list, the embedded terminal, and the File/Set-Terminal/Set-Chroot/Target-
List dialogs), a header bar with at-a-glance distro/terminal/queue
status, a per-tab tool search box, grouped + tooltipped action buttons,
and a running-indicator on any tab with a live embedded session so you
don't have to click through all 14 tabs to see what's still going. Also
fixes two correctness bugs found auditing v5: the malformed-target hint
rejected a bare IPv6 address (leading ":", e.g. "::1"), and a chroot
launch could substitute a HOST-resolved alt-binary name (e.g.
impacket-psexec, found via the host's $PATH) into argv[0] even though
the chroot's own filesystem -- not the host's -- is what actually has
to contain that binary, which could point the chrooted command at a
name that doesn't exist inside it. Buttons that are guaranteed to fail
(Launch in External Terminal with no terminal configured; the embedded-
terminal actions with pyte/pty unavailable) are now disabled instead of
left clickable into an error dialog every time.
"""

import ast
import codecs        # v5 NEW: incremental UTF-8 decoder for the pty stream
import functools
import json
import os
import platform
import queue
import re
import select        # v5 NEW: reader thread / writer poll the pty with timeouts
import shlex
import shutil
import signal
import subprocess
import sys
import threading
import time          # v5 NEW: progress-based deadline in TerminalSession.send_keys
import tkinter as tk
import tkinter.font as tkfont
import zipfile
from dataclasses import dataclass, field
from datetime import datetime
from ipaddress import ip_network, AddressValueError
from itertools import islice
from pathlib import Path
from tkinter import filedialog, messagebox, ttk

try:
    import pty
except ImportError:      # pty is POSIX-only; toolkit is Linux-only anyway
    pty = None

try:
    import pyte
except ImportError:
    pyte = None

try:
    from PIL import Image, ImageDraw, ImageFont
except ImportError:
    Image = ImageDraw = ImageFont = None

APP_VERSION = "6.0.0"
APP_TITLE = f"MITRE ATT&CK Toolkit Launcher v{APP_VERSION}"
LOG_DIR = Path.home() / "mitre_toolkit_sessions"
SNAPSHOT_DIR = LOG_DIR / "snapshots"
REPORT_DIR = LOG_DIR / "reports"
CONFIG_PATH = Path.home() / ".mitre_toolkit_v6.json"
# v6: config filename bumped alongside the script version, same as every
# prior bump. load_config() falls back through v5's, v4's, v3's, v2's
# and v1's paths so an existing install's saved terminal/chroot settings
# aren't dropped.
LEGACY_CONFIG_PATHS = [
    Path.home() / ".mitre_toolkit_v5.json",
    Path.home() / ".mitre_toolkit_v4.json",
    Path.home() / ".mitre_toolkit_v3.json",
    Path.home() / ".mitre_toolkit_v2.json",
    Path.home() / ".mitre_toolkit_v1.json",
]

TERM_COLS = 100     # initial/fallback embedded-terminal size, in character
TERM_ROWS = 28      # cells, before the pane's own <Configure> handler (see
                     # ToolkitApp._build_tactic_tab) measures its real size.
SCROLLBACK_LINES = 2000   # pyte.HistoryScreen history size (v3: scrollback)
MAX_QUEUE_TARGETS = 1024  # sanity cap when a CIDR expands to many hosts

# ---------------------------------------------------------------------------
# v6 NEW: visual theme -- one palette, applied through ttk.Style, so every
# widget (notebook, buttons, frames, the tool list, status badges) reads as
# one consistent dark "ops console" look instead of each widget's raw Tk
# default grey. Plain tk widgets (Listbox, Text, Toplevel dialogs) aren't
# ttk and don't pick up a ttk.Style automatically -- those are colored
# directly from this same dict wherever they're created (see
# ToolkitApp._build_style and every dialog builder), so nothing is left
# looking like a different, older app bolted onto the window.
PALETTE = {
    "bg": "#1e2228",         # window / frame background
    "bg_alt": "#262b33",     # panel / listbox background
    "bg_input": "#14161a",  # entry / readonly-field background
    "fg": "#e6e9ef",         # primary text
    "fg_muted": "#8a93a3",  # secondary text / unavailable tools
    "accent": "#3fa7ff",    # focus / links
    "accent_dark": "#1f6fb2",  # selected-tab / active-button background
    "ok": "#3ddc84",        # available / running-ok
    "warn": "#f2b705",      # hints, truncation warnings
    "danger": "#ff5c5c",    # kill / stop / errors
    "border": "#343b46",
    "term_bg": "#0c0c0c",
    "term_fg": "#00ff46",
}
UI_FONT_FAMILY = "DejaVu Sans"
MONO_FONT_FAMILY = "DejaVu Sans Mono"
PAD = 8


class _Tooltip:
    """v6 NEW: small hover tooltip for a widget -- one shared
    implementation so every toolbar button can explain itself without a
    bar full of unlabeled icons, or a UI dense enough to need a separate
    help document. Destroys its own popup on <Leave>/<ButtonPress>, so
    nothing is left behind if the pointer moves on quickly."""

    def __init__(self, widget, text: str):
        self.widget = widget
        self.text = text
        self.tip = None
        widget.bind("<Enter>", self._show, add="+")
        widget.bind("<Leave>", self._hide, add="+")
        widget.bind("<ButtonPress>", self._hide, add="+")

    def _show(self, _event=None):
        if self.tip is not None or not self.text:
            return
        try:
            x = self.widget.winfo_rootx() + 12
            y = self.widget.winfo_rooty() + self.widget.winfo_height() + 6
        except tk.TclError:
            return   # widget already destroyed/unmapped
        self.tip = tk.Toplevel(self.widget)
        self.tip.wm_overrideredirect(True)
        self.tip.wm_geometry(f"+{x}+{y}")
        tk.Label(
            self.tip, text=self.text, justify="left",
            background="#2a2f38", foreground=PALETTE["fg"],
            relief="solid", borderwidth=1, font=(UI_FONT_FAMILY, 9),
            padx=6, pady=3,
        ).pack()

    def _hide(self, _event=None):
        if self.tip is not None:
            try:
                self.tip.destroy()
            except tk.TclError:
                pass
            self.tip = None


# ---------------------------------------------------------------------------
# Terminal emulator detection
# ---------------------------------------------------------------------------

# Each entry: (binary_name, argv_template_for_running_a_command_and_staying_open)
# {cmd} is replaced with the full shell-quoted command string.
TERMINAL_CANDIDATES = [
    ("qterminal", ["qterminal", "-e", "bash", "-c", "{cmd}; echo; read -p 'Press Enter to close...'"]),
    ("x-terminal-emulator", ["x-terminal-emulator", "-e", "bash", "-c", "{cmd}; echo; read -p 'Press Enter to close...'"]),
    ("xterm", ["xterm", "-hold", "-e", "bash", "-c", "{cmd}"]),
    ("mate-terminal", ["mate-terminal", "--", "bash", "-c", "{cmd}; echo; read -p 'Press Enter to close...'"]),
    ("gnome-terminal", ["gnome-terminal", "--", "bash", "-c", "{cmd}; echo; read -p 'Press Enter to close...'"]),
]


def detect_terminal():
    for binary, template in TERMINAL_CANDIDATES:
        if shutil.which(binary):
            return binary, template
    return None, None


# ---------------------------------------------------------------------------
# Pentest distro detection
# ---------------------------------------------------------------------------

# Known pentest-oriented distros: (id/id_like token to match, display name).
# Matched against /etc/os-release's ID and ID_LIKE fields (case-insensitive).
KNOWN_PENTEST_DISTROS = [
    ("kali", "Kali Linux"),
    ("parrot", "Parrot Security OS"),
    ("blackarch", "BlackArch"),
    ("backbox", "BackBox"),
    ("pentoo", "Pentoo"),
    ("wifislax", "Wifislax"),
    ("cyborg", "Cyborg Hawk"),
    ("archstrike", "ArchStrike"),
]


def parse_os_release(path: str = "/etc/os-release") -> dict:
    """Minimal /etc/os-release parser -- avoids a subprocess dependency."""
    data = {}
    try:
        with open(path, encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                key, _, value = line.partition("=")
                data[key.strip()] = value.strip().strip('"')
    except OSError:
        pass
    return data


def detect_distro() -> dict:
    """
    Returns a dict: {
        "pretty_name": str,      # human-readable string for the status bar
        "id": str,               # os-release ID, lowercased ('' if unknown)
        "known_pentest": bool,   # True if it matches a known pentest distro
        "matched_label": str,    # friendly name of the matched distro, or ""
    }
    Works on any Linux distro -- unrecognized ones still report their
    real name via os-release rather than being forced into a guess.
    """
    if sys.platform != "linux":
        return {
            "pretty_name": platform.platform(),
            "id": "",
            "known_pentest": False,
            "matched_label": "",
        }

    osr = parse_os_release()
    os_id = osr.get("ID", "").lower()
    os_id_like = osr.get("ID_LIKE", "").lower()
    pretty = osr.get("PRETTY_NAME") or osr.get("NAME") or platform.platform()

    haystack = f"{os_id} {os_id_like} {pretty.lower()}"
    matched_label = ""
    for token, label in KNOWN_PENTEST_DISTROS:
        if re.search(rf"\b{re.escape(token)}\b", haystack):
            matched_label = label
            break

    return {
        "pretty_name": pretty,
        "id": os_id,
        "known_pentest": bool(matched_label),
        "matched_label": matched_label,
    }


# ---------------------------------------------------------------------------
# Data model: MITRE ATT&CK tactics -> tools available on the distro
# ---------------------------------------------------------------------------

@dataclass
class Tool:
    name: str
    binary: str                 # binary checked with shutil.which
    description: str
    template: str                # argv-style template string; {target} placeholder
    notes: str = ""
    # True when the target field holds several of the TOOL's OWN
    # arguments, space-separated (e.g. Hydra: "-l admin -P wordlist.txt
    # ssh://10.10.10.10"), rather than one bare host/IP/URL/path. See
    # ToolkitApp._build_argv() for how this is used.
    target_is_argv: bool = False
    # v5 NEW: other names the same tool ships under. Kali packages Impacket
    # as `impacket-psexec` (NOT `psexec.py`, which only lives under
    # /usr/share/doc/...), and NetExec as both `netexec` and `nxc`, so a
    # lookup of only the canonical name showed those tools as "not found"
    # on the very distros this launcher targets.
    alt_binaries: tuple = ()


def resolve_binary(tool: "Tool"):
    """v5 NEW: first of tool.binary / tool.alt_binaries found on $PATH, or
    None. Used for the availability check AND to substitute argv[0], so
    what is shown/launched is the name that actually exists."""
    for name in (tool.binary, *tool.alt_binaries):
        if shutil.which(name):
            return name
    return None


@dataclass
class Tactic:
    tactic_id: str
    name: str
    tools: list = field(default_factory=list)


# NOTE: templates assume the *binary itself* is on PATH (the distro ships
# all of these in its default/full metapackages, or via `sudo apt install`).
# {target} is substituted as described on Tool.target_is_argv above.
TACTICS = [
    Tactic("TA0043", "Reconnaissance", [
        Tool("Nmap (service/version scan)", "nmap",
             "Active network/service enumeration.",
             "nmap -sC -sV -oN nmap_{target_safe}.txt {target}"),
        Tool("theHarvester (OSINT)", "theHarvester",
             "Passive OSINT: emails, subdomains, hosts.",
             "theHarvester -d {target} -b all",
             alt_binaries=("theharvester",)),
        Tool("whois", "whois",
             "Domain registration lookup.",
             "whois {target}"),
        Tool("dnsenum", "dnsenum",
             "DNS enumeration / zone transfer attempts.",
             "dnsenum {target}"),
        Tool("Amass (subdomain enum)", "amass",
             "Passive+active subdomain enumeration.",
             "amass enum -d {target}"),
    ]),
    Tactic("TA0042", "Resource Development", [
        Tool("msfvenom (payload staging)", "msfvenom",
             "Build a payload binary for an authorized engagement. "
             "You supply full LHOST/LPORT/format args in the target field.",
             "msfvenom {target}", target_is_argv=True),
        Tool("searchsploit", "searchsploit",
             "Search local Exploit-DB mirror for a product/version "
             "(e.g. 'openssh 7.2' -- space-separated search terms).",
             "searchsploit {target}", target_is_argv=True),
    ]),
    Tactic("TA0001", "Initial Access", [
        Tool("Metasploit Framework", "msfconsole",
             "Exploit framework console (interactive).",
             "msfconsole"),
        Tool("Hydra (service brute force)", "hydra",
             "Credential brute force against a service. Target field: "
             "e.g. '-l admin -P wordlist.txt ssh://10.10.10.10'.",
             "hydra {target}", target_is_argv=True),
        Tool("sqlmap", "sqlmap",
             "Automated SQL injection testing against a URL.",
             "sqlmap -u {target} --batch"),
    ]),
    Tactic("TA0002", "Execution", [
        Tool("Metasploit Framework", "msfconsole",
             "Use exploit/multi/handler or a chosen module interactively.",
             "msfconsole"),
        Tool("CrackMapExec/NetExec", "netexec",
             "Execute commands / validate creds across SMB, WinRM, etc. "
             "Target field: full netexec argv, e.g. 'smb 10.10.10.0/24 -u user -p pass -x whoami'.",
             "netexec {target}", target_is_argv=True,
             alt_binaries=("nxc",)),
    ]),
    Tactic("TA0003", "Persistence", [
        Tool("Metasploit Framework", "msfconsole",
             "Use post/*/manage/persistence modules interactively.",
             "msfconsole"),
    ]),
    Tactic("TA0004", "Privilege Escalation", [
        Tool("LinPEAS (local script)", "bash",
             "Runs a locally-downloaded linpeas.sh -- put the full path "
             "in the target field, e.g. '/opt/peass/linpeas.sh'.",
             "bash {target}"),
        Tool("Metasploit local_exploit_suggester", "msfconsole",
             "Interactive: use post/multi/recon/local_exploit_suggester.",
             "msfconsole"),
    ]),
    Tactic("TA0005", "Defense Evasion", [
        Tool("msfvenom (encoded payload)", "msfvenom",
             "Encode/obfuscate a payload for an authorized test. Full "
             "args (encoder, iterations, format) go in the target field.",
             "msfvenom {target}", target_is_argv=True),
    ]),
    Tactic("TA0006", "Credential Access", [
        Tool("Hashcat", "hashcat",
             "Offline hash cracking. Target field: full hashcat argv, "
             "e.g. '-m 1000 hashes.txt rockyou.txt'.",
             "hashcat {target}", target_is_argv=True),
        Tool("John the Ripper", "john",
             "Offline password cracking. Target field: hash file (+opts), "
             "e.g. 'hashes.txt --format=nt'.",
             "john {target}", target_is_argv=True),
        Tool("Responder", "responder",
             "LLMNR/NBT-NS/mDNS poisoner for credential capture. Target "
             "field: interface flag, e.g. '-I eth0'.",
             "responder {target}", target_is_argv=True),
    ]),
    Tactic("TA0007", "Discovery", [
        Tool("NetExec (AD/host enum)", "netexec",
             "Domain/AD enumeration. Target field: full netexec argv.",
             "netexec {target}", target_is_argv=True,
             alt_binaries=("nxc",)),
        Tool("enum4linux-ng", "enum4linux-ng",
             "SMB/AD host enumeration.",
             "enum4linux-ng {target}"),
    ]),
    Tactic("TA0008", "Lateral Movement", [
        Tool("Impacket psexec.py", "psexec.py",
             "Lateral movement over SMB with valid creds. Target field: "
             "e.g. 'user:pass@10.10.10.10'.",
             "psexec.py {target}", alt_binaries=("impacket-psexec",)),
        Tool("Impacket wmiexec.py", "wmiexec.py",
             "Lateral movement over WMI with valid creds.",
             "wmiexec.py {target}", alt_binaries=("impacket-wmiexec",)),
    ]),
    Tactic("TA0009", "Collection", [
        Tool("Impacket secretsdump.py", "secretsdump.py",
             "Dump SAM/NTDS/LSA secrets with valid creds/hash.",
             "secretsdump.py {target}", alt_binaries=("impacket-secretsdump",)),
    ]),
    Tactic("TA0011", "Command and Control", [
        Tool("Metasploit multi/handler", "msfconsole",
             "Interactive: set up a listener for a staged payload.",
             "msfconsole"),
        Tool("netcat listener", "nc",
             "Simple TCP listener. Target field: e.g. '-lvnp 4444'.",
             "nc {target}", target_is_argv=True),
    ]),
    Tactic("TA0010", "Exfiltration", [
        Tool("netcat (file transfer)", "nc",
             "Simple TCP transfer. Target field: full nc argv.",
             "nc {target}", target_is_argv=True),
        Tool("scp", "scp",
             "Exfil over SSH to your attack box. Target field: full scp argv.",
             "scp {target}", target_is_argv=True),
    ]),
    Tactic("TA0040", "Impact", [
        Tool("Metasploit Framework", "msfconsole",
             "Interactive -- impact-stage modules per engagement scope.",
             "msfconsole"),
    ]),
]


# ---------------------------------------------------------------------------
# Session logger
# ---------------------------------------------------------------------------

def _write_private(path: Path, text: str, append: bool = False) -> None:
    """v5 NEW: write a file that is private to the user (0600). The log,
    JSON export and config hold targets / tool arguments from a pentest
    engagement; with the default umask they were created world-readable
    (0644) in a world-traversable home on many distros."""
    flags = os.O_WRONLY | os.O_CREAT | (os.O_APPEND if append else os.O_TRUNC)
    fd = os.open(path, flags, 0o600)
    with os.fdopen(fd, "a" if append else "w", encoding="utf-8") as fh:
        fh.write(text)


class SessionLogger:
    # Flags whose FOLLOWING token (space-separated form: "-p", "secret") is
    # masked before anything is written to disk.
    # v5: + Impacket's single-dash long options -hashes / -aesKey.
    _SENSITIVE_FLAGS = frozenset({
        "-p", "-P", "--password", "--passwords", "--pass",
        "-H", "--hash", "--hashes", "-k", "--key", "--ntlm",
        "-hashes", "-aesKey",
    })
    _LONG_NAMES = ("--password", "--passwords", "--pass",
                   "--hash", "--hashes", "--key", "--ntlm")
    _SHORT_LETTERS = "pPHk"
    # v5 NEW: per-binary flags that are NOT secrets for that tool. v4 only
    # special-cased msfvenom; the same false positive hit every tool that
    # reuses -p/-P for ports or host-discovery: nmap "-p 80" was logged as
    # "-p ***REDACTED***", nmap "-Pn" as "-P***REDACTED***" (the combined-
    # form rule), scp "-P 2222" likewise. Over-redaction corrupts the
    # report timeline this log exists to preserve.
    _NON_SECRET_FLAGS = {
        "msfvenom": frozenset({"-p", "-P"}),    # payload / platform
        "nmap": frozenset({"-p", "-P"}),        # ports / -Pn -PS -PE ...
        "nc": frozenset({"-p"}), "ncat": frozenset({"-p"}),
        "netcat": frozenset({"-p"}),            # source/listen port
        "scp": frozenset({"-p", "-P"}),         # preserve times / port
        "ssh": frozenset({"-p"}),
        "sqlmap": frozenset({"-p"}),            # injectable parameter
    }
    # v5 NEW: credentials embedded in a token rather than behind a flag:
    #   http://user:pw@host/        (URL userinfo -- sqlmap -u, curl, ...)
    #   DOMAIN/user:pw@10.0.0.5     (Impacket psexec.py/wmiexec.py/
    #                                secretsdump.py; the documented target
    #                                format in this tool's own Lateral
    #                                Movement notes was logged in PLAINTEXT)
    _URL_CRED_RE = re.compile(r'(://[^/\s:@]*):([^/\s@]+)@')
    _USERPASS_AT_RE = re.compile(r'^((?:[^\s:@/\\]+[/\\])?[^\s:@/\\]+):(.+)@([^@]*)$')
    def __init__(self):
        # v5: 0700 so a fresh install doesn't leave engagement data readable
        # by other local users (an already-existing dir is left as the user
        # configured it).
        LOG_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)
        stamp = datetime.now().strftime("%Y-%m-%d")
        self.path = LOG_DIR / f"session_{stamp}.log"

    @classmethod
    @functools.lru_cache(maxsize=None)
    def _patterns(cls, exempt: frozenset):
        """(sensitive_flags, long_re|None, short_re|None) for one tool's
        exemption set. Cached: _redact_argv runs on every launch."""
        sensitive = cls._SENSITIVE_FLAGS - exempt
        longs = [n for n in cls._LONG_NAMES if n not in exempt]
        letters = "".join(c for c in cls._SHORT_LETTERS if f"-{c}" not in exempt)
        long_re = re.compile(r'^(' + "|".join(map(re.escape, longs)) + r')=(.+)$') if longs else None
        short_re = re.compile(r'^-([' + letters + r'])(.+)$') if letters else None
        return sensitive, long_re, short_re

    @classmethod
    def _redact_token(cls, token: str) -> str:
        """v5 NEW: mask credentials embedded in a token (URL userinfo,
        Impacket-style user:pass@host)."""
        if "://" in token:
            return cls._URL_CRED_RE.sub(r"\1:***REDACTED***@", token)
        m = cls._USERPASS_AT_RE.match(token)
        if m:
            return f"{m.group(1)}:***REDACTED***@{m.group(3)}"
        return token

    @classmethod
    def _redact_argv(cls, argv: list, tool_binary: str = "") -> list:
        """Mask credential-bearing values before they're written to disk:
        the space-separated form (-p secret), the combined form (-psecret,
        --password=secret) and (v5) credentials embedded in a token
        (http://u:pw@h, DOMAIN/user:pw@host). Heuristic, not exhaustive --
        treat the log as reporting evidence, not as a guaranteed-safe
        credential store. tool_binary narrows the flag set for tools where
        a masked letter has a different, non-secret meaning (see
        _NON_SECRET_FLAGS)."""
        exempt = cls._NON_SECRET_FLAGS.get(tool_binary, frozenset())
        sensitive_flags, long_re, short_re = cls._patterns(exempt)
        redacted = []
        mask_next = False
        for token in argv:
            if mask_next:
                redacted.append("***REDACTED***")
                mask_next = False
                continue
            long_match = long_re.match(token) if long_re else None
            if long_match:
                redacted.append(f"{long_match.group(1)}=***REDACTED***")
                continue
            short_match = short_re.match(token) if short_re else None
            if short_match:
                redacted.append(f"-{short_match.group(1)}***REDACTED***")
                continue
            redacted.append(cls._redact_token(token))
            if token in sensitive_flags:
                mask_next = True
        return redacted

    def log(self, tactic: str, tool: str, argv: list, target: str, tool_binary: str = ""):
        safe_argv = self._redact_argv(argv, tool_binary=tool_binary)
        # The raw target string can itself be "-l admin -p hunter2 ..." for
        # argv-mode tools, so redact it the same way (split/rejoin) rather
        # than logging it a second time unredacted.
        try:
            safe_target = " ".join(self._redact_argv(shlex.split(target), tool_binary=tool_binary))
        except ValueError:
            safe_target = "<unparsable target string>"
        line = (
            f"{datetime.now().isoformat(timespec='seconds')}\t"
            f"tactic={tactic}\ttool={tool}\ttarget={safe_target!r}\t"
            f"argv={safe_argv!r}\n"
        )
        try:
            _write_private(self.path, line, append=True)   # v5: 0600
        except OSError as exc:
            # Logging is best-effort and must never block running a tool.
            print(f"[mitre_toolkit] warning: could not write session log: {exc}",
                  file=sys.stderr)

    def export_json(self) -> Path:
        """v3 NEW: parse this session's tab-separated log into a list of
        JSON records (one per launch), for scripting report generation.
        Raises OSError/ValueError on read/write failure; caller handles
        user-facing messaging."""
        out_path = self.path.with_suffix(".json")
        records = []
        if self.path.exists():
            for line in self.path.read_text(encoding="utf-8").splitlines():
                parts = line.split("\t")
                if len(parts) < 2:
                    continue
                rec = {"timestamp": parts[0]}
                for part in parts[1:]:
                    key, _, raw_value = part.partition("=")
                    if not key:
                        continue
                    try:
                        # Fields are logged via repr() (!r) -- literal_eval
                        # is the safe inverse (no eval of arbitrary code).
                        rec[key] = ast.literal_eval(raw_value)
                    except (ValueError, SyntaxError):
                        rec[key] = raw_value
                records.append(rec)
        _write_private(out_path, json.dumps(records, indent=2))   # v5: 0600
        return out_path


# ---------------------------------------------------------------------------
# Config (terminal override, persisted)
# ---------------------------------------------------------------------------

def load_config() -> dict:
    for candidate in [CONFIG_PATH, *LEGACY_CONFIG_PATHS]:
        if candidate.exists():
            try:
                data = json.loads(candidate.read_text(encoding="utf-8"))
            except (json.JSONDecodeError, OSError, UnicodeDecodeError):
                continue
            # v5 CHANGED: a hand-edited / corrupted config that is valid
            # JSON but not an object ("[]", "null", "3") used to be
            # returned as-is and crash ToolkitApp.__init__ at
            # config_data.get(...) before the window ever opened.
            if isinstance(data, dict):
                return data
    return {}


def save_config(cfg: dict) -> None:
    # v5 CHANGED: atomic (temp file + os.replace) and 0600, so a crash or a
    # full disk mid-write can't leave a truncated config behind.
    tmp = CONFIG_PATH.with_name(CONFIG_PATH.name + ".tmp")
    try:
        _write_private(tmp, json.dumps(cfg, indent=2))
        os.replace(tmp, CONFIG_PATH)
    except OSError:
        pass


# ---------------------------------------------------------------------------
# Target-list parsing (v3 NEW: multi-target queue)
# ---------------------------------------------------------------------------

def parse_target_list(raw_text: str) -> tuple:
    """Parse a block of text (one target/CIDR per line, '#' comments and
    blank lines ignored) into a flat list of target strings. A line that
    parses as a CIDR network is expanded to its individual host addresses
    (capped at MAX_QUEUE_TARGETS). Duplicates are dropped (first wins).
    Returns (targets, warnings) -- warnings is a list of human-readable
    strings about anything truncated or skipped.

    v5 CHANGED (resource bug): the cap used to be applied AFTER
    list(network.hosts()), so the "capped so you don't queue a /8" guard
    only ran once the whole network had been materialized -- measured on
    v4: a /12 took 2.2 s and ~100 MB, a /8 ~30 s and >1 GB, and an IPv6
    /64 (2**64 hosts) never returned, freezing the GUI. hosts() is a lazy
    generator, so islice() takes just MAX_QUEUE_TARGETS + 1 of them."""
    targets = []
    seen = set()
    warnings = []

    def add(item: str):
        if item not in seen:
            seen.add(item)
            targets.append(item)

    for raw_line in raw_text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if "/" in line:
            try:
                network = ip_network(line, strict=False)
            except (AddressValueError, ValueError):
                network = None
            if network is not None:
                hosts = list(islice(network.hosts(), MAX_QUEUE_TARGETS + 1))
                if not hosts:                       # /32 (or /128) network
                    hosts = [network.network_address]
                if len(hosts) > MAX_QUEUE_TARGETS:
                    warnings.append(
                        f"{line} expands to {network.num_addresses} addresses "
                        f"-- truncated to the first {MAX_QUEUE_TARGETS}."
                    )
                    hosts = hosts[:MAX_QUEUE_TARGETS]
                for h in hosts:
                    add(str(h))
                continue
        add(line)
        if len(targets) > MAX_QUEUE_TARGETS:
            break   # no point reading the rest of a huge pasted list
    if len(targets) > MAX_QUEUE_TARGETS:
        warnings.append(
            f"Target list has more than {MAX_QUEUE_TARGETS} entries -- "
            f"truncated to the first {MAX_QUEUE_TARGETS}."
        )
        targets = targets[:MAX_QUEUE_TARGETS]
    return targets, warnings


# ---------------------------------------------------------------------------
# Embedded terminal: pty + pyte screen buffer (with scrollback), optional chroot
# ---------------------------------------------------------------------------

class TerminalSession:
    """
    Runs one command under a real pty and feeds its output into a
    pyte.HistoryScreen, so a Tkinter Text widget can render/follow it
    live and the user can scroll back through output pyte has already
    scrolled off-screen (Page Up / Page Down in the pane -- see
    ToolkitApp._tk_event_to_bytes / forward_key).

    If chroot_path is set, the child process calls os.chroot() before
    exec -- this REQUIRES the whole GUI to be running as root, and the
    chroot target must be a populated root filesystem (with /bin/bash,
    shared libs, and the pentest tool itself installed inside it).
    Nothing here builds or provisions that chroot; it must already exist.
    NOTE: os.chroot() alone is not a security boundary -- a root
    process can escape a plain chroot with well-known techniques. This
    is a filesystem-layout convenience, not a sandbox.
    """

    def __init__(self, argv: list, chroot_path: str = "",
                 cols: int = TERM_COLS, rows: int = TERM_ROWS):
        if pty is None or pyte is None:
            raise RuntimeError(
                "Embedded terminals require the 'pty' (POSIX-only) and "
                "'pyte' packages. Install pyte with: pip install pyte"
            )
        self.argv = argv
        self.chroot_path = chroot_path
        self.cols, self.rows = cols, rows
        # v3: HistoryScreen (not plain Screen) adds scrollback -- the user
        # can Page Up/Down through output that's scrolled off the visible
        # pane instead of only ever seeing the last `rows` lines.
        if hasattr(pyte, "HistoryScreen"):
            self.screen = pyte.HistoryScreen(cols, rows, history=SCROLLBACK_LINES)
        else:  # pragma: no cover -- older pyte without HistoryScreen
            self.screen = pyte.Screen(cols, rows)
        self.stream = pyte.Stream(self.screen)
        # v5 NEW: stateful decoder. v4 decoded each os.read() chunk on its
        # own with errors="replace", so a multi-byte UTF-8 character split
        # across two reads (box-drawing, progress bars, non-ASCII banners)
        # became two U+FFFD garbage cells. (Latent: not reproducible on
        # light output, but guaranteed under sustained output.)
        self._decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
        self.out_queue: "queue.Queue[bytes]" = queue.Queue()
        self.alive = True
        # finalized tracks whether _poll_terminals has already done its one
        # post-exit redraw, so a finished session doesn't get the Text
        # widget cleared/reinserted on every single poll tick forever.
        self.finalized = False
        self.master_fd = None
        self.proc = None
        self._lock = threading.Lock()
        self._close_lock = threading.Lock()
        self._fd_closed = False
        self._reader_thread = None
        self._start()

    def _start(self):
        master_fd, slave_fd = pty.openpty()
        chroot_path = self.chroot_path

        def preexec():
            os.setsid()
            if chroot_path:
                os.chroot(chroot_path)
                os.chdir("/")

        # v5 CHANGED: the child's TERM is forced to "xterm". A GUI launched
        # from a desktop entry/sudo often has TERM unset or "dumb", and
        # ncurses tools (msfconsole's readline, hashcat/john status, less,
        # nmap --stats-every) then fail or emit nothing useful; a parent
        # TERM like "xterm-kitty" produces escape sequences pyte can't
        # render. "xterm" is the one entry every terminfo database has,
        # including a minimal chroot's, and pyte understands it.
        env = dict(os.environ)
        env["TERM"] = "xterm"
        try:
            self.proc = subprocess.Popen(
                self.argv,
                stdin=slave_fd, stdout=slave_fd, stderr=slave_fd,
                preexec_fn=preexec, close_fds=True, env=env,
            )
        except BaseException:
            os.close(master_fd)   # v5: v4 leaked master_fd if Popen raised
            raise                 # (e.g. chroot target missing -> OSError)
        finally:
            os.close(slave_fd)
        self.master_fd = master_fd

        self._reader_thread = threading.Thread(target=self._read_loop, daemon=True)
        self._reader_thread.start()

    def _read_loop(self):
        # v5 CHANGED: poll with select() (0.25 s) instead of a bare blocking
        # os.read(). v4's terminate() had to close the fd out from under a
        # thread blocked in read() to wake it -- the classic close-while-
        # reading fd race. Now the thread notices `alive == False` by
        # itself, and terminate()/kill() close the fd only AFTER joining it.
        fd = self.master_fd
        while self.alive:
            try:
                ready, _, _ = select.select([fd], [], [], 0.25)
            except (OSError, ValueError):
                break
            if not ready:
                # Idle. If the direct child has exited and nothing is left
                # to read, stop -- otherwise a daemonized grandchild that
                # keeps the slave open would pin this thread (and the fd)
                # for the life of the app.
                if self.proc is not None and self.proc.poll() is not None:
                    break
                continue
            try:
                chunk = os.read(fd, 4096)
            except BlockingIOError:
                continue
            except OSError:
                break
            if not chunk:
                break
            self.out_queue.put(chunk)
        self.alive = False
        # Closing is centralized and idempotent (see _close_master_fd) so
        # whichever side notices EOF/exit first reclaims the fd -- avoids
        # leaking it for the lifetime of the app on a natural process exit.
        self._close_master_fd()

    def _close_master_fd(self):
        with self._close_lock:
            if not self._fd_closed and self.master_fd is not None:
                try:
                    os.close(self.master_fd)
                except OSError:
                    pass
                self._fd_closed = True

    def drain_into_screen(self) -> bool:
        """Feed any pending output into the pyte screen. Returns True if
        anything changed (so the caller knows to redraw)."""
        changed = False
        with self._lock:
            while True:
                try:
                    chunk = self.out_queue.get_nowait()
                except queue.Empty:
                    break
                # v5: stateful decode (see __init__) -- never splits a
                # multi-byte character across chunks.
                self.stream.feed(self._decoder.decode(chunk))
                changed = True
        return changed

    def send_keys(self, data: bytes):
        """v5 CHANGED: writes in small chunks, each gated by select(), under
        the same lock that guards closing the fd. v4 did one blocking
        os.write() on the Tk main thread (a large paste into a child that
        isn't reading froze the whole GUI once the tty buffer filled), and
        could write to a stale fd number that the reader thread had just
        closed and the kernel had re-issued to another tab's new pty. Gives
        up only after ~2 s without progress."""
        view = memoryview(data)
        last_progress = time.monotonic()
        while view:
            with self._close_lock:
                if self._fd_closed or self.master_fd is None or not self.alive:
                    return
                try:
                    _, writable, _ = select.select([], [self.master_fd], [], 0.1)
                    if writable:
                        n = os.write(self.master_fd, view[:256])
                        view = view[n:]
                        last_progress = time.monotonic()
                except (OSError, ValueError):
                    return
            if view and time.monotonic() - last_progress > 2.0:
                return

    def scroll(self, lines: int):
        """v3 NEW: scroll the HistoryScreen's viewport. Positive = back
        into history (Page Up), negative = toward the live tail (Page
        Down). No-op on a plain Screen (older pyte without history)."""
        if not hasattr(self.screen, "prev_page"):
            return
        with self._lock:
            if lines > 0:
                for _ in range(lines):
                    self.screen.prev_page()
            else:
                for _ in range(-lines):
                    self.screen.next_page()

    def resize(self, cols: int, rows: int):
        import fcntl
        import struct
        import termios
        if cols == self.cols and rows == self.rows:
            return
        self.cols, self.rows = cols, rows
        self.screen.resize(rows, cols)   # pyte.Screen.resize(lines, columns)
        with self._close_lock:   # v5: don't ioctl an fd that was just closed
            if self.master_fd is not None and not self._fd_closed and self.alive:
                try:
                    fcntl.ioctl(
                        self.master_fd, termios.TIOCSWINSZ,
                        struct.pack("HHHH", rows, cols, 0, 0),
                    )
                except OSError:
                    pass

    def is_running(self) -> bool:
        return self.alive and self.proc is not None and self.proc.poll() is None

    def _signal_process_group(self, sig: int):
        """v4 CHANGED (critical bug fix): terminate()/kill() used to call
        self.proc.terminate()/.kill(), which signals ONLY the immediate
        child -- the "bash -lc ..." wrapper, not whatever bash itself
        forks to actually run the tool. Confirmed experimentally (this
        file's own v4 smoke test): when a pty is attached, bash does NOT
        exec() the command in-place the way it does with a plain pipe/
        no-tty stdio -- it forks, so the real tool (hydra, a netcat
        listener, a long-running scan, ...) ends up as bash's CHILD. On
        SIGTERM/SIGKILL to bash alone, bash dies and is reaped, but that
        grandchild is immediately re-parented and keeps running to
        completion, orphaned and invisible to this GUI -- e.g. an active
        Hydra brute-force or a Responder listener the user believed they
        had stopped (Force Kill / Stop / Quit) silently continues in the
        background. preexec() already calls os.setsid() for every
        session, which makes the child its own process-group leader, so
        signaling the whole group with os.killpg(pid, sig) reaches that
        child AND every process it has forked, not just the top one."""
        if self.proc is None or self.proc.poll() is not None:
            return
        try:
            os.killpg(self.proc.pid, sig)
        except ProcessLookupError:
            pass  # already gone -- nothing to signal
        except OSError:
            # Fall back to signaling just the direct child -- better than
            # nothing if, for some reason, it isn't its own group leader.
            try:
                self.proc.send_signal(sig)
            except OSError:
                pass

    def terminate(self):
        """Graceful stop (SIGTERM, to the whole process group -- see
        _signal_process_group). See kill() for an immediate SIGKILL
        fallback when a tool ignores this."""
        self.alive = False
        self._signal_process_group(signal.SIGTERM)
        # v5 CHANGED order: join the reader FIRST (it sees alive == False
        # within one 0.25 s select tick and exits), close the fd AFTER. The
        # join is bounded so a wedged thread can't hang the GUI; closing
        # only once the thread is done means the kernel can't re-issue the
        # fd number to the caller's next pty while the old thread is still
        # using it.
        if self._reader_thread is not None and self._reader_thread.is_alive():
            self._reader_thread.join(timeout=1.0)
        self._close_master_fd()

    def kill(self):
        """v3 NEW: SIGKILL fallback for a tool that ignores SIGTERM/
        Ctrl+C (terminate() uses SIGTERM; some tools -- or a hung
        interactive session -- won't respond to that). v4: now signals
        the whole process group too, same fix as terminate()."""
        self.alive = False
        self._signal_process_group(signal.SIGKILL)
        if self._reader_thread is not None and self._reader_thread.is_alive():
            self._reader_thread.join(timeout=1.0)
        self._close_master_fd()   # v5: after the join, same as terminate()

    def render_text(self) -> str:
        return "\n".join(self.screen.display)

    def render_png(self, path: Path):
        """Render the current screen buffer to a monochrome PNG snapshot."""
        if Image is None:
            raise RuntimeError(
                "PNG snapshots require Pillow. Install with: pip install Pillow"
            )
        font = None
        for candidate in (
            "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
            "/usr/share/fonts/truetype/liberation/LiberationMono-Regular.ttf",
        ):
            if Path(candidate).exists():
                font = ImageFont.truetype(candidate, 14)
                break
        if font is None:
            font = ImageFont.load_default()

        char_w, char_h = 9, 17
        img_w = self.cols * char_w + 20
        img_h = self.rows * char_h + 20
        img = Image.new("RGB", (img_w, img_h), color=(12, 12, 12))
        draw = ImageDraw.Draw(img)
        for row_idx, line in enumerate(self.screen.display):
            draw.text((10, 10 + row_idx * char_h), line,
                       font=font, fill=(0, 255, 70))
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        img.save(path, "PNG")


# ---------------------------------------------------------------------------
# GUI
# ---------------------------------------------------------------------------

class ToolkitApp(tk.Tk):
    # v3 NEW: light format check for a "simple" (non-argv) target -- a
    # bare host/IP/URL/path shouldn't contain stray spaces or quotes.
    # Deliberately permissive (this flags obvious mistakes, it does not
    # validate that something is a real hostname).
    # v6 CHANGED: leading ':' (IPv6 "::" shorthand, e.g. "::1",
    # "fe80::1") and a trailing ']' (a bracketed IPv6 literal, e.g.
    # "[::1]") are now accepted -- v5's regex required the target to
    # both start and end with an alphanumeric, so every bare IPv6
    # address using the "::" shorthand was flagged as malformed.
    _SIMPLE_TARGET_RE = re.compile(r'^\[?[A-Za-z0-9:](?:[A-Za-z0-9._\-:/%?=&@~]*[A-Za-z0-9:/\]])?\]?$')

    def __init__(self):
        super().__init__()
        self.title(APP_TITLE)
        self.geometry("1150x760")   # v6: a bit wider/taller for the header bar
        self.minsize(860, 620)
        self._build_style()         # v6 NEW: must run before any widget is built

        self.config_data = load_config()
        self.logger = SessionLogger()
        self.distro_info = detect_distro()
        self.chroot_path = self.config_data.get("chroot_path", "")
        self.terminal_sessions = {}   # tactic_id -> TerminalSession
        self.terminal_widgets = {}    # tactic_id -> tk.Text
        self.terminal_sizes = {}      # tactic_id -> (cols, rows), from <Configure>
        self._tab_refreshers = {}     # tactic_id -> callable taking no args
        self._tab_current_tool = {}   # tactic_id -> currently selected Tool
        self._queues = {}             # tactic_id -> {"targets": [...], "index": int}
        # v4 NEW: tactic_id -> that tab's real "Resolved command" StringVar.
        # _advance_queue_by_id used to fall back to a brand-new throwaway
        # StringVar for every target after the first one in a queue run,
        # so the on-screen command preview would freeze after target #1
        # and silently stop reflecting what was actually executing for
        # the rest of the queue. Keeping the real one here lets every
        # queued run update the visible widget instead of an orphaned var.
        self._tab_cmd_vars = {}
        # v6 NEW below: tactic_id -> list mapping a visible listbox ROW to
        # the tool's real index in tactic.tools, so the per-tab search/
        # filter box can hide non-matching rows without shifting what
        # on_select()/_resolve_argv() resolve a selection to.
        self._tab_tool_index_map = {}
        self._tactic_tab_index = {}       # tactic_id -> notebook tab index
        self._tab_running_shown = {}      # tactic_id -> bool already reflected on its tab label
        self._external_buttons = []       # buttons that need a terminal emulator
        self._embedded_buttons = []       # buttons that need pty + pyte

        term_binary, term_template = detect_terminal()
        override = self.config_data.get("terminal_binary")
        if override and shutil.which(override):
            term_binary = override
            for b, t in TERMINAL_CANDIDATES:
                if b == override:
                    term_template = t
                    break
        self.terminal_binary = term_binary
        self.terminal_template = term_template

        self._build_menu()
        self._build_layout()
        self._refresh_terminal_button_states()   # v6 NEW: initial button/badge state
        # Registered ONCE (not once per tab) -- only refreshes the active
        # tab's preview + hint, so a keystroke in the target field does
        # O(1) work instead of O(number of tabs).
        self.target_var.trace_add("write", lambda *_: self._refresh_active_tab())
        self.notebook.bind("<<NotebookTabChanged>>", lambda _e: self._refresh_active_tab())
        # v4 CHANGED (bug fix): keep the scheduled-callback id so _on_close
        # can cancel it. Previously the recurring self.after(150, ...)
        # chain was never cancelled, so whichever tick was already queued
        # when the window was destroyed would fire anyway and hit
        # "invalid command name ..." (a TclError) trying to touch
        # already-destroyed widgets -- caught by this file's own v4
        # smoke test, which saw that exact error printed on teardown.
        self._poll_after_id = self.after(150, self._poll_terminals)
        self.protocol("WM_DELETE_WINDOW", self._on_close)

        if not self.terminal_binary:
            messagebox.showwarning(
                APP_TITLE,
                "No supported terminal emulator was found on $PATH "
                "(tried qterminal, x-terminal-emulator, xterm, mate-terminal, "
                "gnome-terminal). Launch buttons will be disabled until "
                "you install one or set a custom terminal via "
                "File > Set Terminal Binary.",
            )

        if not self.distro_info["known_pentest"]:
            messagebox.showinfo(
                APP_TITLE,
                f"Detected OS: {self.distro_info['pretty_name']}\n\n"
                "This isn't one of the pentest distros this toolkit knows "
                "about by name (Kali, Parrot, BlackArch, BackBox, Pentoo, "
                "Wifislax, Cyborg Hawk, ArchStrike). The tool list will "
                "still work -- tools are detected individually via $PATH --"
                " but package names/paths may differ on your distro.",
            )

    # -- style (v6 NEW) ---------------------------------------------------
    def _build_style(self):
        """One ttk.Style pass for the whole app -- see PALETTE above.
        'clam' is the one built-in ttk theme that honors custom colors on
        every widget it styles on Linux ('default'/'alt' ignore background/
        foreground on several widgets); the other names are probed in case
        'clam' isn't compiled into some distro's Tk. Plain (non-ttk) widgets
        -- tk.Listbox, tk.Text, tk.Toplevel dialogs -- aren't touched by
        ttk.Style at all and are colored directly wherever they're built."""
        self.configure(background=PALETTE["bg"])
        style = ttk.Style(self)
        for candidate in ("clam", "alt", "default"):
            if candidate in style.theme_names():
                style.theme_use(candidate)
                break
        style.configure(".", background=PALETTE["bg"], foreground=PALETTE["fg"],
                         font=(UI_FONT_FAMILY, 10))
        style.configure("TFrame", background=PALETTE["bg"])
        style.configure("TLabel", background=PALETTE["bg"], foreground=PALETTE["fg"])
        style.configure("Muted.TLabel", background=PALETTE["bg"], foreground=PALETTE["fg_muted"])
        style.configure("Hint.TLabel", background=PALETTE["bg"], foreground=PALETTE["warn"])
        style.configure("Header.TLabel", background=PALETTE["bg"], foreground=PALETTE["fg"],
                         font=(UI_FONT_FAMILY, 15, "bold"))
        style.configure("Badge.TLabel", background=PALETTE["bg"], foreground=PALETTE["fg_muted"],
                         font=(UI_FONT_FAMILY, 9))
        style.configure("BadgeOk.TLabel", background=PALETTE["bg"], foreground=PALETTE["ok"],
                         font=(UI_FONT_FAMILY, 9, "bold"))
        style.configure("BadgeWarn.TLabel", background=PALETTE["bg"], foreground=PALETTE["warn"],
                         font=(UI_FONT_FAMILY, 9, "bold"))
        style.configure("TNotebook", background=PALETTE["bg"], borderwidth=0)
        style.configure("TNotebook.Tab", background=PALETTE["bg_alt"],
                         foreground=PALETTE["fg_muted"], padding=(10, 5))
        style.map(
            "TNotebook.Tab",
            background=[("selected", PALETTE["accent_dark"])],
            foreground=[("selected", PALETTE["fg"])],
        )
        style.configure("TButton", background=PALETTE["bg_alt"], foreground=PALETTE["fg"],
                         padding=(8, 4), borderwidth=1, focusthickness=1)
        style.map(
            "TButton",
            background=[("active", PALETTE["accent_dark"]), ("disabled", PALETTE["bg"])],
            foreground=[("disabled", PALETTE["fg_muted"])],
        )
        style.configure("Danger.TButton", background=PALETTE["bg_alt"], foreground=PALETTE["danger"])
        style.map("Danger.TButton", foreground=[("disabled", PALETTE["fg_muted"])])
        style.configure("TEntry", fieldbackground=PALETTE["bg_input"],
                         foreground=PALETTE["fg"], insertcolor=PALETTE["fg"],
                         bordercolor=PALETTE["border"])
        style.map(
            "TEntry",
            fieldbackground=[("readonly", PALETTE["bg_input"]), ("disabled", PALETTE["bg"])],
            foreground=[("disabled", PALETTE["fg_muted"])],
        )
        style.configure("TLabelframe", background=PALETTE["bg"], foreground=PALETTE["fg"],
                         bordercolor=PALETTE["border"])
        style.configure("TLabelframe.Label", background=PALETTE["bg"],
                         foreground=PALETTE["fg_muted"], font=(UI_FONT_FAMILY, 9, "bold"))
        style.configure("TScrollbar", background=PALETTE["bg_alt"],
                         troughcolor=PALETTE["bg"], bordercolor=PALETTE["border"])
        style.configure("TSeparator", background=PALETTE["border"])
        style.configure("TMenubutton", background=PALETTE["bg_alt"], foreground=PALETTE["fg"])

    # -- menu -----------------------------------------------------------
    def _build_menu(self):
        menubar = tk.Menu(self)
        file_menu = tk.Menu(menubar, tearoff=0)
        file_menu.add_command(label="Set Terminal Binary...", command=self._set_terminal_binary)
        file_menu.add_command(label="Open Session Log Folder", command=self._open_log_folder)
        file_menu.add_command(label="Export Session Log as JSON", command=self._export_log_json)
        file_menu.add_command(label="Show Detected OS", command=self._show_distro_info)
        file_menu.add_command(label="Set Chroot Path...", command=self._set_chroot_path)
        file_menu.add_separator()
        # v4 CHANGED (bug fix): this used to call self.destroy directly,
        # which skipped _on_close()'s session.terminate() loop entirely.
        # Any tool still running in an embedded terminal (hydra, a
        # listener, msfconsole, ...) was orphaned as a live background
        # process with its pty fd leaked, instead of being sent SIGTERM
        # and cleanly joined, every time the GUI was closed via this menu
        # item rather than the window's [x] button. Both paths now go
        # through the same cleanup.
        file_menu.add_command(label="Quit", command=self._on_close)
        menubar.add_cascade(label="File", menu=file_menu)

        # v6 NEW: Help > About -- a reasonably professional app names
        # itself and its version somewhere other than the title bar.
        help_menu = tk.Menu(menubar, tearoff=0)
        help_menu.add_command(label="About", command=self._show_about)
        menubar.add_cascade(label="Help", menu=help_menu)

        self.config(menu=menubar)

    def _set_terminal_binary(self):
        top = tk.Toplevel(self)
        top.title("Set Terminal Binary")
        top.geometry("380x130")
        top.configure(background=PALETTE["bg"])   # v6: match the main window
        tk.Label(
            top, text="Terminal binary name (must be on $PATH):",
            background=PALETTE["bg"], foreground=PALETTE["fg"],
        ).pack(pady=(12, 4))
        entry = tk.Entry(
            top, width=30, background=PALETTE["bg_input"], foreground=PALETTE["fg"],
            insertbackground=PALETTE["fg"], relief="flat",
        )
        entry.insert(0, self.terminal_binary or "")
        entry.pack(ipady=3)

        def apply_and_close():
            val = entry.get().strip()
            if not val:
                top.destroy()
                return
            if not shutil.which(val):
                messagebox.showerror(APP_TITLE, f"'{val}' was not found on $PATH.")
                return
            known = {b: t for b, t in TERMINAL_CANDIDATES}
            if val not in known:
                messagebox.showerror(
                    APP_TITLE,
                    f"'{val}' is not a recognized terminal template. "
                    f"Supported: {', '.join(known)}",
                )
                return
            self.terminal_binary = val
            self.terminal_template = known[val]
            self.config_data["terminal_binary"] = val
            save_config(self.config_data)
            self._refresh_terminal_button_states()   # v6 NEW: re-enable Launch buttons
            top.destroy()

        ttk.Button(top, text="Save", command=apply_and_close).pack(pady=10)

    def _show_about(self):
        """v6 NEW: File > Help > About."""
        messagebox.showinfo(
            APP_TITLE,
            f"{APP_TITLE}\n\n"
            "A single-file Tkinter launcher that organizes pentest-distro "
            "tools by MITRE ATT&CK tactic, for authorized OSCP-lab/CTF use.\n\n"
            f"Distro: {self.distro_info['pretty_name']}\n"
            f"Terminal: {self.terminal_binary or 'none found'}\n"
            f"Session log: {self.logger.path}",
        )

    def _show_distro_info(self):
        info = self.distro_info
        messagebox.showinfo(
            APP_TITLE,
            f"Pretty name: {info['pretty_name']}\n"
            f"os-release ID: {info['id'] or '(unknown)'}\n"
            f"Recognized pentest distro: "
            f"{info['matched_label'] if info['known_pentest'] else 'No'}",
        )

    def _set_chroot_path(self):
        top = tk.Toplevel(self)
        top.title("Set Chroot Path")
        top.geometry("460x220")
        top.configure(background=PALETTE["bg"])   # v6: match the main window
        tk.Label(
            top, wraplength=420, justify="left",
            background=PALETTE["bg"], foreground=PALETTE["fg"],
            text=(
                "Path to a chroot root filesystem to run each embedded-"
                "terminal command inside (must contain a working /bin/bash "
                "plus the target tool and its libs). Requires this GUI to "
                "run as root. Leave blank to run commands directly on the "
                "host instead.\n\n"
                "SECURITY NOTE: a plain os.chroot() is NOT a sandbox. A "
                "process running as root (which this GUI must be, to set "
                "a chroot at all) can escape a chroot with well-known "
                "techniques. Only use this for filesystem-layout "
                "convenience against targets you already control, never "
                "as a containment boundary."
            ),
        ).pack(pady=(12, 6), padx=10)
        entry = tk.Entry(
            top, width=48, background=PALETTE["bg_input"], foreground=PALETTE["fg"],
            insertbackground=PALETTE["fg"], relief="flat",
        )
        entry.insert(0, self.chroot_path)
        entry.pack(ipady=3)

        def apply_and_close():
            val = entry.get().strip()
            if val and not Path(val).is_dir():
                messagebox.showerror(APP_TITLE, f"'{val}' is not a directory.")
                return
            if val and os.geteuid() != 0:
                messagebox.showwarning(
                    APP_TITLE,
                    "A chroot path is set, but this process is not running "
                    "as root -- os.chroot() will fail at launch time unless "
                    "you restart this GUI with sudo.",
                )
            self.chroot_path = val
            self.config_data["chroot_path"] = val
            save_config(self.config_data)
            top.destroy()

        ttk.Button(top, text="Save", command=apply_and_close).pack(pady=10)

    def _export_log_json(self):
        """v3 NEW: File > Export Session Log as JSON."""
        try:
            out_path = self.logger.export_json()
        except (OSError, ValueError) as exc:
            messagebox.showerror(APP_TITLE, f"Could not export log: {exc}")
            return
        messagebox.showinfo(APP_TITLE, f"Session log exported to:\n{out_path}")

    def _on_close(self):
        # v4 CHANGED (bug fix): cancel the pending poll-loop callback
        # before destroying the window -- otherwise that already-queued
        # self.after(150, self._poll_terminals) tick fires anyway against
        # now-destroyed widgets and raises a TclError ("invalid command
        # name ..."). See the matching comment in __init__.
        if getattr(self, "_poll_after_id", None) is not None:
            try:
                self.after_cancel(self._poll_after_id)
            except tk.TclError:
                pass
        for session in self.terminal_sessions.values():
            session.terminate()
        self.destroy()

    def _poll_terminals(self):
        for tactic_id, session in list(self.terminal_sessions.items()):
            self._update_tab_running_marker(tactic_id)   # v6 NEW
            widget = self.terminal_widgets.get(tactic_id)
            if widget is None:
                continue
            if session.drain_into_screen():
                self._redraw_terminal(widget, session)
            # Only do the one post-exit redraw once (guarded by
            # session.finalized) instead of re-clearing and re-inserting
            # the whole buffer into the Tk widget on every poll tick
            # forever for every finished session.
            if not session.is_running() and not session.finalized:
                self._redraw_terminal(widget, session)
                session.finalized = True
                # v3: advance this tab's target queue (if one is running)
                # now that its current run has finished.
                if tactic_id in self._queues:
                    self.after(300, lambda tid=tactic_id: self._advance_queue_by_id(tid))
        self._poll_after_id = self.after(150, self._poll_terminals)

    def _update_tab_running_marker(self, tactic_id: str):
        """v6 NEW: append/remove a small running-indicator marker on the
        tab's own label, so which of (up to) 14 tabs has a live embedded
        command is visible without clicking through each one. Cheap: bails
        out before touching the Tk notebook at all when nothing changed."""
        idx = self._tactic_tab_index.get(tactic_id)
        if idx is None:
            return
        session = self.terminal_sessions.get(tactic_id)
        running = session is not None and session.is_running()
        if self._tab_running_shown.get(tactic_id) == running:
            return
        self._tab_running_shown[tactic_id] = running
        tactic = next((t for t in TACTICS if t.tactic_id == tactic_id), None)
        if tactic is None:
            return
        base = f"{tactic.tactic_id} {tactic.name}"
        try:
            self.notebook.tab(idx, text=f"{base}  ●" if running else base)
        except tk.TclError:
            pass   # window closing

    @staticmethod
    def _redraw_terminal(widget: tk.Text, session: TerminalSession):
        widget.config(state="normal")
        widget.delete("1.0", "end")
        widget.insert("1.0", session.render_text())
        widget.see("end")
        widget.config(state="disabled")

    def _open_log_folder(self):
        try:
            subprocess.Popen(["xdg-open", str(LOG_DIR)])
        except OSError as exc:
            messagebox.showerror(APP_TITLE, f"Could not open log folder: {exc}")

    # -- main layout ------------------------------------------------------
    def _build_layout(self):
        # v6 NEW: header bar -- app identity + at-a-glance distro/terminal
        # badges, so the detail that used to live only in the small status
        # line at the very bottom (easy to miss on a 1150-wide window) is
        # also visible immediately under the title.
        header = ttk.Frame(self, padding=(PAD, PAD, PAD, 4))
        header.pack(fill="x")
        ttk.Label(header, text="MITRE ATT&CK Toolkit", style="Header.TLabel").pack(side="left")
        ttk.Label(header, text=f"v{APP_VERSION}", style="Muted.TLabel").pack(
            side="left", padx=(8, 0), pady=(4, 0))

        badges = ttk.Frame(header)
        badges.pack(side="right")
        distro_label = self.distro_info["matched_label"] or self.distro_info["pretty_name"]
        distro_style = "BadgeOk.TLabel" if self.distro_info["known_pentest"] else "Badge.TLabel"
        ttk.Label(badges, text=f"●  {distro_label}", style=distro_style).pack(side="left", padx=(0, 14))
        term_label = self.terminal_binary or "no terminal found"
        term_style = "BadgeOk.TLabel" if self.terminal_binary else "BadgeWarn.TLabel"
        self.terminal_badge = ttk.Label(badges, text=f"●  {term_label}", style=term_style)
        self.terminal_badge.pack(side="left")

        ttk.Separator(self, orient="horizontal").pack(fill="x", padx=PAD)

        top_frame = ttk.Frame(self, padding=8)
        top_frame.pack(fill="x")

        ttk.Label(top_frame, text="Target / Argument string:").pack(side="left")
        self.target_var = tk.StringVar()
        target_entry = ttk.Entry(top_frame, textvariable=self.target_var, width=50)
        target_entry.pack(side="left", padx=6, fill="x", expand=True)

        # v3 NEW: live hint -- flags a target string that looks malformed
        # for the currently selected tool (stray spaces for a simple-
        # target tool, unbalanced quotes for an argv-mode one) before you
        # launch anything.
        self.target_hint_var = tk.StringVar()
        self.target_hint_label = ttk.Label(
            top_frame, textvariable=self.target_hint_var, style="Hint.TLabel",   # v6: themed color
        )
        self.target_hint_label.pack(side="left", padx=6)

        self.notebook = ttk.Notebook(self)
        self.notebook.pack(fill="both", expand=True, padx=8, pady=8)

        for i, tactic in enumerate(TACTICS):
            frame = ttk.Frame(self.notebook, padding=8)
            self.notebook.add(frame, text=f"{tactic.tactic_id} {tactic.name}")
            self._tactic_tab_index[tactic.tactic_id] = i   # v6 NEW: for the running-marker
            self._build_tactic_tab(frame, tactic)

        status = ttk.Frame(self, padding=(8, 0, 8, 8))
        status.pack(fill="x")
        term_label = self.terminal_binary or "NONE FOUND"
        distro_label = self.distro_info["matched_label"] or self.distro_info["pretty_name"]
        self.status_label = ttk.Label(
            status,
            text=(
                f"v{APP_VERSION}    |    Distro: {distro_label}    |    "
                f"Terminal: {term_label}    |    Log: {self.logger.path}"
            ),
            style="Muted.TLabel",
        )
        self.status_label.pack(side="left")

    def _refresh_terminal_button_states(self):
        """v6 NEW: enable/disable every 'Launch in External Terminal'
        button (one per tab) based on whether a terminal emulator is
        currently configured, and refresh the header badge to match --
        called at startup and again right after File > Set Terminal
        Binary succeeds, so the buttons never sit clickable into a
        guaranteed 'No terminal emulator configured' error."""
        state = "normal" if self.terminal_binary else "disabled"
        for btn in self._external_buttons:
            try:
                btn.configure(state=state)
            except tk.TclError:
                pass   # tab destroyed (shouldn't happen -- tabs are static)
        if hasattr(self, "terminal_badge"):
            term_label = self.terminal_binary or "no terminal found"
            term_style = "BadgeOk.TLabel" if self.terminal_binary else "BadgeWarn.TLabel"
            self.terminal_badge.configure(text=f"●  {term_label}", style=term_style)

    def _build_tactic_tab(self, frame, tactic: Tactic):
        left = ttk.Frame(frame)
        left.pack(side="left", fill="y", padx=(0, 10))

        # v6 NEW: per-tab search/filter box above the tool list -- a quick
        # win for "effectiveness/efficiency" on tabs like Credential Access
        # or Lateral Movement where every entry is worth scanning by name.
        # Filtering hides rows rather than reordering tactic.tools, so a
        # separate row->tool index map (self._tab_tool_index_map) is what
        # on_select()/_resolve_argv() actually resolve a selection through
        # -- that way a filtered view can never desync a click from the
        # tool it visibly points at.
        filter_var = tk.StringVar()
        filter_entry = ttk.Entry(left, textvariable=filter_var, width=42)
        filter_entry.insert(0, "")
        filter_entry.pack(side="top", fill="x", pady=(0, 4))
        _Tooltip(filter_entry, "Filter this tab's tool list by name")

        list_frame = ttk.Frame(left)
        list_frame.pack(side="top", fill="y")
        listbox = tk.Listbox(
            list_frame, width=42, height=19, exportselection=False,
            background=PALETTE["bg_alt"], foreground=PALETTE["fg"],
            selectbackground=PALETTE["accent_dark"], selectforeground=PALETTE["fg"],
            highlightthickness=1, highlightbackground=PALETTE["border"],
            relief="flat", borderwidth=0,
        )
        listbox.pack(side="left", fill="y")
        scrollbar = ttk.Scrollbar(list_frame, orient="vertical", command=listbox.yview)
        scrollbar.pack(side="left", fill="y")
        listbox.config(yscrollcommand=scrollbar.set)

        def populate_listbox(filter_text: str = ""):
            needle = filter_text.strip().lower()
            prior_tool = self._tab_current_tool.get(tactic.tactic_id)
            listbox.delete(0, "end")
            index_map = []
            for i, tool in enumerate(tactic.tools):
                if needle and needle not in tool.name.lower() and needle not in tool.description.lower():
                    continue
                available = resolve_binary(tool) is not None   # v5: alt names
                label = (f"✓ {tool.name}" if available
                         else f"✗ {tool.name}  (not found: {tool.binary})")
                listbox.insert("end", label)
                listbox.itemconfig("end", foreground=PALETTE["fg"] if available else PALETTE["fg_muted"])
                index_map.append(i)
            self._tab_tool_index_map[tactic.tactic_id] = index_map
            # Keep the previously selected tool selected if the new filter
            # still shows it; otherwise fall back to the first visible row.
            if prior_tool is not None and prior_tool in tactic.tools:
                prior_real_index = tactic.tools.index(prior_tool)
                if prior_real_index in index_map:
                    listbox.selection_set(index_map.index(prior_real_index))
                    return
            if index_map:
                listbox.selection_set(0)

        filter_var.trace_add(
            "write", lambda *_: (populate_listbox(filter_var.get()), on_select()))

        right = ttk.Frame(frame)
        right.pack(side="left", fill="both", expand=True)

        desc_text = tk.Text(
            right, height=5, wrap="word", state="disabled",
            background=PALETTE["bg_alt"], foreground=PALETTE["fg"],
            relief="flat", borderwidth=0, padx=6, pady=4,
            font=(UI_FONT_FAMILY, 10),
        )
        desc_text.pack(fill="x", pady=(0, 8))

        cmd_var = tk.StringVar()
        self._tab_cmd_vars[tactic.tactic_id] = cmd_var  # v4 NEW: see __init__
        ttk.Label(right, text="Resolved command:", style="Muted.TLabel").pack(anchor="w")
        cmd_entry = ttk.Entry(right, textvariable=cmd_var, state="readonly",
                               font=(MONO_FONT_FAMILY, 9))
        cmd_entry.pack(fill="x", pady=(0, 8))

        # v6 CHANGED: three labeled + tooltipped groups (Run / Control /
        # Reporting) instead of three unlabeled button rows -- same
        # commands, clearer at a glance which actions affect a running
        # session vs. which just read or export one. Buttons that are
        # guaranteed to fail right now (no terminal configured; pyte/pty
        # unavailable) are disabled instead of left clickable into an
        # error dialog -- see self._external_buttons / self._embedded_buttons
        # and _refresh_terminal_button_states().
        embedded_ok = pty is not None and pyte is not None
        embedded_state = "normal" if embedded_ok else "disabled"
        embedded_hint = "" if embedded_ok else "  (needs: pip install pyte)"

        # v6: one row per group (Run, then Control, then Reporting) rather
        # than packing more than one labelframe into a row -- confirmed
        # against the real pane width that two full groups side by side
        # already overflow it, and (like the old per-row button limit this
        # replaces) Tk's pack() silently clips the overflow instead of
        # wrapping it, so a group sharing a row can lose its last button
        # with no error and no visual cue other than a blank gap.
        groups_row1 = ttk.Frame(right)
        groups_row1.pack(anchor="w", fill="x", pady=(0, 4))
        groups_row2 = ttk.Frame(right)
        groups_row2.pack(anchor="w", fill="x", pady=(0, 4))
        groups_row3 = ttk.Frame(right)
        groups_row3.pack(anchor="w", fill="x", pady=(0, 6))

        run_group = ttk.LabelFrame(groups_row1, text="Run", padding=6)
        run_group.pack(side="left", anchor="n", padx=(0, 6))
        launch_btn = ttk.Button(
            run_group, text="▶ External",
            command=lambda: self._launch(tactic, listbox, cmd_var),
        )
        launch_btn.pack(side="left")
        _Tooltip(launch_btn, "Launch the resolved command in a new terminal window")
        self._external_buttons.append(launch_btn)
        embed_btn = ttk.Button(
            run_group, text=f"▶ Embedded{embedded_hint}",
            command=lambda: self._run_embedded(tactic, listbox, cmd_var),
            state=embedded_state,
        )
        embed_btn.pack(side="left", padx=6)
        _Tooltip(embed_btn, "Run inside this tab's own terminal pane, below")
        self._embedded_buttons.append(embed_btn)
        copy_btn = ttk.Button(run_group, text="⧉ Copy", command=lambda: self._copy_command(cmd_var))
        copy_btn.pack(side="left", padx=6)
        _Tooltip(copy_btn, "Copy the resolved command line to the clipboard")

        control_group = ttk.LabelFrame(groups_row2, text="Control", padding=6)
        control_group.pack(side="left", anchor="n", padx=(0, 6))
        ctrlc_btn = ttk.Button(
            control_group, text="Ctrl+C", state=embedded_state,
            command=lambda: self._send_ctrl_c(tactic),
        )
        ctrlc_btn.pack(side="left")
        _Tooltip(ctrlc_btn, "Send SIGINT to the embedded session (graceful stop)")
        self._embedded_buttons.append(ctrlc_btn)
        kill_btn = ttk.Button(
            control_group, text="■ Force Kill", style="Danger.TButton", state=embedded_state,
            command=lambda: self._force_kill(tactic),
        )
        kill_btn.pack(side="left", padx=6)
        _Tooltip(kill_btn, "SIGKILL the embedded session -- use if Ctrl+C doesn't respond")
        self._embedded_buttons.append(kill_btn)
        snap_btn = ttk.Button(
            control_group, text="▣ Snapshot", state=embedded_state,
            command=lambda: self._save_png_snapshot(tactic),
        )
        snap_btn.pack(side="left", padx=6)
        _Tooltip(snap_btn, "Save a PNG of the embedded terminal's current buffer")
        self._embedded_buttons.append(snap_btn)

        report_group = ttk.LabelFrame(groups_row3, text="Reporting", padding=6)
        report_group.pack(side="left", anchor="n")
        queue_btn = ttk.Button(
            report_group, text="☰ Target List...", state=embedded_state,
            command=lambda: self._open_target_queue_dialog(tactic, listbox, cmd_var),
        )
        queue_btn.pack(side="left")
        _Tooltip(queue_btn, "Run the selected tool against a list/CIDR of targets, one at a time")
        self._embedded_buttons.append(queue_btn)
        stopq_btn = ttk.Button(
            report_group, text="Stop Queue",
            command=lambda: self._stop_queue(tactic),
        )
        stopq_btn.pack(side="left", padx=6)
        _Tooltip(stopq_btn, "Stop queuing further targets (a run already in progress keeps going)")
        bundle_btn = ttk.Button(
            report_group, text="▤ Bundle Report",
            command=lambda: self._bundle_report(tactic),
        )
        bundle_btn.pack(side="left", padx=6)
        _Tooltip(bundle_btn, "Zip this tab's log entries + PNG snapshots into one report file")

        ttk.Label(
            right, style="Muted.TLabel",
            text="Embedded terminal -- click inside, then type to follow along; "
                 "PageUp/PageDown to scroll history:",
        ).pack(anchor="w")
        term_frame = ttk.Frame(right)
        term_frame.pack(fill="both", expand=True)
        term_text = tk.Text(
            term_frame, height=14, bg=PALETTE["term_bg"], fg=PALETTE["term_fg"],
            insertbackground=PALETTE["term_fg"], font=(MONO_FONT_FAMILY, 10),
            state="disabled", wrap="none", relief="flat", borderwidth=0,
        )
        term_text.pack(side="left", fill="both", expand=True)
        term_scroll = ttk.Scrollbar(term_frame, orient="vertical", command=term_text.yview)
        term_scroll.pack(side="left", fill="y")
        term_text.config(yscrollcommand=term_scroll.set)
        self.terminal_widgets[tactic.tactic_id] = term_text
        self.terminal_sizes[tactic.tactic_id] = (TERM_COLS, TERM_ROWS)

        # Wires TerminalSession.resize() to the pane's real pixel size (via
        # the widget's own font metrics), so a session started in this tab
        # uses the pane's actual size instead of a hardcoded 100x28, and
        # live-resizes a running session when the window/pane is resized.
        # v5 CHANGED: build the Font once per tab. v4 constructed a new
        # tkfont.Font on EVERY <Configure> event -- dozens per second while
        # dragging the window edge, times 14 tabs.
        term_font = tkfont.Font(font=term_text.cget("font"))

        def on_configure(event, tactic_id=tactic.tactic_id, fnt=term_font):
            char_w = max(fnt.measure("0"), 1)
            char_h = max(fnt.metrics("linespace"), 1)
            cols = max(event.width // char_w, 10)
            rows = max(event.height // char_h, 4)
            self.terminal_sizes[tactic_id] = (cols, rows)
            session = self.terminal_sessions.get(tactic_id)
            if session is not None and session.is_running():
                session.resize(cols, rows)

        term_text.bind("<Configure>", on_configure)

        def forward_key(event, tactic_id=tactic.tactic_id):
            session = self.terminal_sessions.get(tactic_id)
            if session is None:
                return "break"
            # v3: Page Up/Down scroll the HistoryScreen's viewport locally
            # instead of being forwarded to the child process.
            if event.keysym == "Prior":
                session.drain_into_screen()
                session.scroll(5)
                self._redraw_terminal(self.terminal_widgets[tactic_id], session)
                return "break"
            if event.keysym == "Next":
                session.drain_into_screen()
                session.scroll(-5)
                self._redraw_terminal(self.terminal_widgets[tactic_id], session)
                return "break"
            # v5 NEW: terminal-style clipboard keys. v4 treated Ctrl+Shift+C
            # as Ctrl+C (sent SIGINT to the running tool) and Ctrl+Shift+V
            # as ^V, so there was no way to copy output or paste a command/
            # password into the pane.
            ctrl, shift = bool(event.state & 0x4), bool(event.state & 0x1)
            if ctrl and shift and event.keysym in ("C", "c"):
                try:
                    text = self.terminal_widgets[tactic_id].get("sel.first", "sel.last")
                    self.clipboard_clear()
                    self.clipboard_append(text)
                except tk.TclError:
                    pass   # nothing selected
                return "break"
            if (ctrl and shift and event.keysym in ("V", "v")) or \
                    (shift and event.keysym == "Insert"):
                if session.is_running():
                    try:
                        pasted = self.clipboard_get()
                    except tk.TclError:
                        pasted = ""
                    if pasted:
                        session.send_keys(
                            pasted.replace("\r\n", "\n").replace("\n", "\r").encode("utf-8"))
                return "break"
            if not session.is_running():
                return "break"
            data = self._tk_event_to_bytes(event)
            if data:
                session.send_keys(data)
            return "break"  # keep the Text widget read-only to the user;
                             # keystrokes go to the pty, not the buffer

        term_text.bind("<Key>", forward_key)

        def on_select(_event=None):
            sel = listbox.curselection()
            if not sel:
                return
            index_map = self._tab_tool_index_map.get(tactic.tactic_id, [])
            if sel[0] >= len(index_map):
                return   # v6: stale selection event from a filter change mid-flight
            tool = tactic.tools[index_map[sel[0]]]
            self._tab_current_tool[tactic.tactic_id] = tool
            desc_text.config(state="normal")
            desc_text.delete("1.0", "end")
            desc_text.insert("1.0", f"{tool.name}\n\n{tool.description}\n\n{tool.notes}")
            desc_text.config(state="disabled")
            self._refresh_command_preview(tool, cmd_var)
            self._update_target_hint(tool)

        listbox.bind("<<ListboxSelect>>", on_select)
        # Registered once per tab in this dict rather than via a per-tab
        # target_var.trace_add() (see ToolkitApp.__init__ for why).
        self._tab_refreshers[tactic.tactic_id] = on_select

        populate_listbox()   # v6: builds the initial (unfiltered) row->tool map
        if tactic.tools:
            on_select()

    def _refresh_active_tab(self):
        """Re-run the currently visible tab's on_select() (updates its
        command preview + target hint against the current target text)
        without touching the other tabs."""
        try:
            current = self.notebook.select()
            if not current:
                return
            index = self.notebook.index(current)
        except tk.TclError:
            return
        if 0 <= index < len(TACTICS):
            refresher = self._tab_refreshers.get(TACTICS[index].tactic_id)
            if refresher is not None:
                refresher()

    def _update_target_hint(self, tool: Tool):
        """v3 NEW: compute and display the malformed-target warning for
        the given (currently selected) tool against the current target
        text."""
        target = self.target_var.get().strip()
        hint = ""
        if target and tool is not None:
            if tool.target_is_argv:
                try:
                    shlex.split(target)
                except ValueError:
                    hint = "⚠ unbalanced quotes in argument string"
            elif not self._SIMPLE_TARGET_RE.match(target):
                hint = "⚠ doesn't look like a plain host/IP/URL/path"
        self.target_hint_var.set(hint)

    def _refresh_command_preview(self, tool: Tool, cmd_var: tk.StringVar):
        target = self.target_var.get()
        try:
            argv = self._build_argv(
                tool, target if target else "<target>",
                self._safe(target) if target else "<target>",
                chroot_active=bool(self.chroot_path),   # v6: see _build_argv
            )
            cmd_var.set(" ".join(shlex.quote(a) for a in argv))
        except ValueError as exc:
            cmd_var.set(f"<invalid target: {exc}>")   # v5: say WHY

    @staticmethod
    def _safe(s: str) -> str:
        # Capped to a sane length for a filename fragment -- an unbounded
        # target string (e.g. a long argv pasted into the target field)
        # could otherwise overflow the ~255-byte filename limit on most
        # Linux filesystems and make the launch fail with ENAMETOOLONG.
        cleaned = "".join(c if c.isalnum() or c in "._-" else "_" for c in s)
        return cleaned[:80]

    @staticmethod
    def _build_argv(tool: Tool, target: str, target_safe: str,
                     chroot_active: bool = False) -> list:
        """Resolve a tool's command template against the user's target
        string into a safe argv list -- never through a shell string.

        Most tools take a single-token target (a bare host/IP/URL/path)
        and {target} is substituted as one opaque argv element. Tools
        marked target_is_argv=True (Hydra, netexec, hashcat, nc, scp,
        msfvenom, searchsploit, john, responder) expect the target field
        to hold SEVERAL of their own arguments, space-separated -- for
        those, the target string is itself shlex.split() (pure Python
        tokenizing -- no shell is invoked) and the resulting tokens are
        spliced in at {target}'s position.

        Raises ValueError if the template or the target string has
        unbalanced quoting, which callers surface to the user instead of
        letting a malformed command launch silently wrong.

        chroot_active (v6 NEW): when True, argv[0] is left as the tool's
        canonical binary name (never substituted for a host-resolved alt
        name -- see resolve_binary()). A chroot target's filesystem is
        what the chrooted process actually execs against, and
        resolve_binary() only ever probes the HOST's $PATH; substituting
        a host-only alt name (e.g. "impacket-psexec", found via the
        host's Impacket package) into argv[0] could point the chrooted
        command at a name that doesn't exist inside that chroot at all,
        even though the canonical name (e.g. "psexec.py") does.
        """
        template_tokens = shlex.split(tool.template)  # may raise ValueError
        argv = []
        for tok in template_tokens:
            if tok == "{target}" and not tool.target_is_argv and target.startswith("-"):
                # v5 NEW (option injection): a simple-target tool receives
                # the target as ONE argv element, so "--script=..." /
                # "-iL" / "--datadir=..." typed (or loaded from a queue
                # file) as a "target" was handed to the tool as an OPTION.
                # Hosts, URLs and paths never start with "-". Argv-mode
                # tools are exempt (their target field IS options).
                raise ValueError(
                    f"target {target!r} starts with '-' and would be read "
                    f"as an option by {tool.binary}")
            if tok == "{target}" and tool.target_is_argv:
                if target:
                    argv.extend(shlex.split(target))  # may raise ValueError
                # else: empty target -> contribute no tokens at all,
                # matching the "continue with nothing" choice the user
                # already confirmed via the empty-target prompt.
            else:
                # Plain substring substitution (not just an exact-token
                # match) -- matches every OTHER case the original v1 code
                # handled: a bare {target} token for a simple (non-argv)
                # tool, AND {target}/{target_safe} embedded inside a larger
                # token (e.g. "nmap_{target_safe}.txt"). A prior version of
                # this method only handled the exact-token case, which
                # silently dropped substitution for any token where
                # {target} wasn't the WHOLE token -- caught by this file's
                # own smoke test using a template like "echo x={target}".
                argv.append(tok.replace("{target}", target).replace("{target_safe}", target_safe))
        # v5 NEW: launch the name that exists on this box (impacket-psexec
        # for psexec.py, nxc for netexec, ...). tool.binary stays canonical
        # for logging/redaction. v6 CHANGED: never when chrooting -- see
        # the chroot_active note in this method's docstring.
        if argv and argv[0] == tool.binary and not chroot_active:
            resolved = resolve_binary(tool)
            if resolved:
                argv[0] = resolved
        return argv

    def _copy_command(self, cmd_var: tk.StringVar):
        """v3 NEW: Copy Command button."""
        text = cmd_var.get()
        if not text:
            return
        self.clipboard_clear()
        self.clipboard_append(text)

    # -- launch -----------------------------------------------------------
    def _resolve_argv(self, tactic: Tactic, listbox: tk.Listbox, target_override: str = None):
        """Shared by _launch and _run_embedded: validates selection/target,
        builds the resolved argv (via _build_argv), and returns
        (tool, argv) or (None, None) if the user should not proceed.
        target_override lets the v3 target queue drive a run without
        going through self.target_var (and the dialogs it would pop)."""
        sel = listbox.curselection()
        if not sel:
            messagebox.showinfo(APP_TITLE, "Select a tool first.")
            return None, None
        index_map = self._tab_tool_index_map.get(tactic.tactic_id, [])
        if sel[0] >= len(index_map):
            messagebox.showinfo(APP_TITLE, "Select a tool first.")
            return None, None
        tool = tactic.tools[index_map[sel[0]]]

        if resolve_binary(tool) is None and not self.chroot_path:
            messagebox.showerror(
                APP_TITLE,
                f"'{tool.binary}' is not on $PATH. Install it "
                f"(e.g. `sudo apt install {tool.binary}`), or point "
                f"File > Set Chroot Path at a root filesystem that has it.",
            )
            return None, None

        target = (self.target_var.get().strip() if target_override is None
                  else target_override.strip())
        if "{target}" in tool.template and not target and target_override is None:
            if not messagebox.askyesno(
                APP_TITLE,
                "The target/argument field is empty. Continue anyway "
                "(the tool will run with no target arguments)?",
            ):
                return None, None

        target_safe = self._safe(target)
        try:
            argv = self._build_argv(
                tool, target, target_safe,
                chroot_active=bool(self.chroot_path),   # v6: see _build_argv
            )
        except ValueError as exc:
            messagebox.showerror(
                APP_TITLE,
                f"Could not parse the command template or the target/"
                f"argument string (unbalanced quotes?): {exc}",
            )
            return None, None
        return tool, argv

    def _launch(self, tactic: Tactic, listbox: tk.Listbox, cmd_var: tk.StringVar):
        if not self.terminal_binary:
            messagebox.showerror(APP_TITLE, "No terminal emulator configured.")
            return

        tool, argv = self._resolve_argv(tactic, listbox)
        if tool is None:
            return

        cmd_str = " ".join(shlex.quote(a) for a in argv)
        cmd_var.set(cmd_str)

        term_argv = [
            (part.format(cmd=cmd_str) if "{cmd}" in part else part)
            for part in self.terminal_template
        ]

        try:
            # v5 CHANGED: own session + no stdin, so the external terminal
            # isn't tied to the GUI's process group / controlling terminal
            # (closing the GUI from a shell no longer HUPs it).
            subprocess.Popen(term_argv, start_new_session=True,
                             stdin=subprocess.DEVNULL)
        except OSError as exc:
            messagebox.showerror(APP_TITLE, f"Failed to launch terminal: {exc}")
            return

        # v4 CHANGED: pass tool.binary so the logger can skip the
        # password-flag heuristic for tools (e.g. msfvenom) where it
        # doesn't apply -- see SessionLogger._redact_argv.
        self.logger.log(tactic.name, tool.name, argv, self.target_var.get().strip(),
                         tool_binary=tool.binary)

    # -- embedded terminal (pyte + pty, optional chroot) -------------------
    def _run_embedded(self, tactic: Tactic, listbox: tk.Listbox, cmd_var: tk.StringVar,
                       target_override: str = None) -> bool:
        """Returns True iff a new session was started. (v5: v4 returned
        None on every path, so the target queue could not tell a failed
        launch from a started one and silently stalled forever.)"""
        if pty is None or pyte is None:
            messagebox.showerror(
                APP_TITLE,
                "Embedded terminals need the 'pyte' package (POSIX pty is "
                "built in). Install with: pip install pyte",
            )
            return False

        tool, argv = self._resolve_argv(tactic, listbox, target_override=target_override)
        if tool is None:
            return False

        # v5 CHANGED: validate the chroot setting BEFORE touching a running
        # session. v4 terminated the tab's running tool first and only then
        # discovered it couldn't start the replacement (chroot set, not
        # root) -- the user lost a live job for nothing.
        if self.chroot_path and os.geteuid() != 0:
            messagebox.showerror(
                APP_TITLE,
                "A chroot path is set but this process is not root -- "
                "os.chroot() requires root. Restart the GUI with sudo, or "
                "clear the chroot path in File > Set Chroot Path.",
            )
            return False

        cmd_str = " ".join(shlex.quote(a) for a in argv)
        cmd_var.set(cmd_str)

        existing = self.terminal_sessions.get(tactic.tactic_id)
        if existing is not None and existing.is_running():
            if target_override is None and not messagebox.askyesno(
                APP_TITLE,
                "A command is already running in this tab's embedded "
                "terminal. Stop it and start the new one?",
            ):
                return False
            existing.terminate()  # blocks briefly (join, timeout=1s) so the
                                   # new pty below can't collide with the
                                   # old session's fd -- see terminate()'s
                                   # own comment for the race it closes.

        cols, rows = self.terminal_sizes.get(tactic.tactic_id, (TERM_COLS, TERM_ROWS))
        try:
            session = TerminalSession(
                ["bash", "-lc", cmd_str],
                chroot_path=self.chroot_path,
                cols=cols, rows=rows,
            )
        except RuntimeError as exc:
            messagebox.showerror(APP_TITLE, str(exc))
            return False
        except (OSError, subprocess.SubprocessError) as exc:   # v5: + SubprocessError
            messagebox.showerror(APP_TITLE, f"Failed to start terminal session: {exc}")
            return False

        self.terminal_sessions[tactic.tactic_id] = session
        # Clear the pane immediately so a re-run doesn't briefly show the
        # PREVIOUS run's leftover output before the new session's first
        # poll tick arrives.
        self._redraw_terminal(self.terminal_widgets[tactic.tactic_id], session)
        target_for_log = target_override if target_override is not None else self.target_var.get().strip()
        self.logger.log(tactic.name, tool.name, argv, target_for_log, tool_binary=tool.binary)
        return True

    def _send_ctrl_c(self, tactic: Tactic):
        session = self.terminal_sessions.get(tactic.tactic_id)
        if session is None or not session.is_running():
            messagebox.showinfo(APP_TITLE, "No running embedded terminal in this tab.")
            return
        session.send_keys(b"\x03")

    def _force_kill(self, tactic: Tactic):
        """v3 NEW: SIGKILL fallback for a tool that doesn't respond to
        Ctrl+C/SIGTERM."""
        session = self.terminal_sessions.get(tactic.tactic_id)
        if session is None or not session.is_running():
            messagebox.showinfo(APP_TITLE, "No running embedded terminal in this tab.")
            return
        if not messagebox.askyesno(
            APP_TITLE,
            "Force-kill (SIGKILL) the running command in this tab? "
            "Unsaved output in the tool itself may be lost.",
        ):
            return
        session.kill()

    def _save_png_snapshot(self, tactic: Tactic):
        session = self.terminal_sessions.get(tactic.tactic_id)
        if session is None:
            messagebox.showinfo(APP_TITLE, "No embedded terminal session in this tab yet.")
            return
        stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        safe_name = self._safe(tactic.name)
        path = SNAPSHOT_DIR / f"{tactic.tactic_id}_{safe_name}_{stamp}.png"
        try:
            session.render_png(path)
        except RuntimeError as exc:
            messagebox.showerror(APP_TITLE, str(exc))
            return
        except OSError as exc:
            # v4 CHANGED (bug fix): render_png()'s mkdir()/img.save() can
            # raise OSError (disk full, permission denied, path too long)
            # and this call site only caught RuntimeError (the "no
            # Pillow" case) -- an OSError here used to propagate up
            # uncaught into Tk's default callback-exception handler
            # (a traceback on stderr the user likely never sees) instead
            # of a visible error dialog.
            messagebox.showerror(APP_TITLE, f"Could not save snapshot: {exc}")
            return
        messagebox.showinfo(APP_TITLE, f"Snapshot saved:\n{path}")

    # -- target queue (v3 NEW) --------------------------------------------
    def _open_target_queue_dialog(self, tactic: Tactic, listbox: tk.Listbox, cmd_var: tk.StringVar):
        if not listbox.curselection():
            messagebox.showinfo(APP_TITLE, "Select a tool first.")
            return
        top = tk.Toplevel(self)
        top.title(f"Run Against Target List — {tactic.name}")
        top.geometry("480x380")

        tk.Label(
            top, justify="left", wraplength=440,
            text=(
                "One target per line. '#' comments and blank lines are "
                "ignored. A CIDR (e.g. 10.10.10.0/28) is expanded to its "
                f"individual host addresses (capped at {MAX_QUEUE_TARGETS}). "
                "Each target runs the currently selected tool in this tab's "
                "embedded terminal, one at a time, waiting for each to "
                "finish before starting the next; every run is logged."
            ),
        ).pack(padx=10, pady=(10, 6))

        text_box = tk.Text(top, height=14, width=56)
        text_box.pack(padx=10, fill="both", expand=True)

        def load_from_file():
            path = filedialog.askopenfilename(title="Load target list")
            if not path:
                return
            try:
                content = Path(path).read_text(encoding="utf-8", errors="replace")
            except OSError as exc:
                messagebox.showerror(APP_TITLE, f"Could not read {path}: {exc}")
                return
            text_box.delete("1.0", "end")
            text_box.insert("1.0", content)

        btn_frame = ttk.Frame(top)
        btn_frame.pack(pady=8)
        ttk.Button(btn_frame, text="Load from file...", command=load_from_file).pack(side="left")

        def start_queue():
            targets, warnings = parse_target_list(text_box.get("1.0", "end"))
            if not targets:
                messagebox.showinfo(APP_TITLE, "No targets parsed from that list.")
                return
            if warnings:
                messagebox.showwarning(APP_TITLE, "\n".join(warnings))
            running = self.terminal_sessions.get(tactic.tactic_id)
            extra = ""
            if running is not None and running.is_running():
                # v5 NEW: the queue's first run silently replaced whatever
                # was running in the tab (target_override skips the usual
                # "stop it?" prompt) -- say so up front.
                extra = ("\n\nA command is currently running in this tab; "
                         "it will be stopped to start the queue.")
            if not messagebox.askyesno(
                APP_TITLE,
                f"Run the selected tool against {len(targets)} target(s), "
                f"one at a time, in this tab's embedded terminal?{extra}",
            ):
                return
            top.destroy()
            self._queues[tactic.tactic_id] = {"targets": targets, "index": 0}
            self._advance_queue_by_id(tactic.tactic_id, listbox=listbox, cmd_var=cmd_var)

        ttk.Button(btn_frame, text="Start Queue", command=start_queue).pack(side="left", padx=8)
        ttk.Button(btn_frame, text="Cancel", command=top.destroy).pack(side="left")

    def _advance_queue_by_id(self, tactic_id: str, listbox: tk.Listbox = None,
                              cmd_var: tk.StringVar = None):
        state = self._queues.get(tactic_id)
        if state is None:
            return
        tactic = next((t for t in TACTICS if t.tactic_id == tactic_id), None)
        if tactic is None:
            del self._queues[tactic_id]
            return
        if state["index"] >= len(state["targets"]):
            del self._queues[tactic_id]
            messagebox.showinfo(
                APP_TITLE,
                f"Target queue for {tactic.name} finished "
                f"({len(state['targets'])} target(s)).",
            )
            return

        # listbox/cmd_var aren't persisted between calls (the queue can be
        # advanced from _poll_terminals, which doesn't have them handy) --
        # recover them from the live tab widgets instead.
        # v4 CHANGED (bug fix): this used to hand _run_embedded a brand-new
        # throwaway StringVar for every target after the first, so the
        # tab's real "Resolved command" field would stop updating after
        # target #1 of a queue and silently show stale output for the
        # rest of the run. Reuse the tab's actual cmd_var (registered in
        # _tab_cmd_vars by _build_tactic_tab) so the preview stays live
        # for every queued target, not just the first.
        if listbox is None:
            listbox = self._find_listbox(tactic_id)
        if cmd_var is None:
            cmd_var = self._tab_cmd_vars.get(tactic_id) or tk.StringVar()

        target = state["targets"][state["index"]]
        state["index"] += 1
        if not self._run_embedded(tactic, listbox, cmd_var, target_override=target):
            # v5 CHANGED (bug fix): a launch that failed (tool missing,
            # target rejected, pty error) started no session, so nothing
            # would ever finish and re-trigger _advance_queue_by_id: the
            # queue sat in self._queues forever, half-done and silent.
            # Abort it explicitly and say where it stopped.
            self._queues.pop(tactic_id, None)
            messagebox.showwarning(
                APP_TITLE,
                f"Target queue for {tactic.name} aborted: could not start "
                f"{target!r} (target {state['index']} of "
                f"{len(state['targets'])}).",
            )

    def _find_listbox(self, tactic_id: str):
        term_widget = self.terminal_widgets.get(tactic_id)
        if term_widget is None:
            return None
        # Walk up from the embedded-terminal widget to the tab frame, then
        # find the descendant listbox -- avoids keeping a second parallel
        # tactic_id -> listbox registry in sync with _tab_refreshers.
        frame = term_widget
        while frame is not None and not isinstance(frame.master, ttk.Notebook):
            frame = frame.master
        if frame is None:
            return None
        # v6 CHANGED: recursive descendant search, not a fixed two-level
        # (child -> grandchild) walk. The v6 search/filter box added one
        # more level of nesting around the listbox (left -> list_frame ->
        # listbox, where it used to be left -> listbox directly), which
        # silently broke the old fixed-depth walk -- found auditing this
        # method against the actual v6 layout, not a bug in v5.
        stack = list(frame.winfo_children())
        while stack:
            widget = stack.pop()
            if isinstance(widget, tk.Listbox):
                return widget
            stack.extend(widget.winfo_children())
        return None

    def _stop_queue(self, tactic: Tactic):
        if tactic.tactic_id in self._queues:
            del self._queues[tactic.tactic_id]
            messagebox.showinfo(
                APP_TITLE,
                f"Target queue for {tactic.name} stopped (no further targets "
                f"will start). A run already in progress is left running -- "
                f"use Send Ctrl+C / Force Kill to stop it.")
        else:
            messagebox.showinfo(APP_TITLE, "No target queue running in this tab.")

    # -- report bundling (v3 NEW) ------------------------------------------
    def _bundle_report(self, tactic: Tactic):
        """Zip today's session log (full log, since it covers all tabs)
        together with every PNG snapshot taken for THIS tactic into one
        file under ~/mitre_toolkit_sessions/reports/."""
        snapshot_glob = f"{tactic.tactic_id}_*.png"
        snapshots = sorted(SNAPSHOT_DIR.glob(snapshot_glob)) if SNAPSHOT_DIR.exists() else []
        if not snapshots and not self.logger.path.exists():
            messagebox.showinfo(
                APP_TITLE,
                "Nothing to bundle yet -- no log entries or PNG snapshots "
                "for this tactic.",
            )
            return

        REPORT_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)
        stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        safe_name = self._safe(tactic.name)
        zip_path = REPORT_DIR / f"report_{tactic.tactic_id}_{safe_name}_{stamp}.zip"
        try:
            with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as zf:
                if self.logger.path.exists():
                    zf.write(self.logger.path, arcname=self.logger.path.name)
                for snap in snapshots:
                    zf.write(snap, arcname=f"snapshots/{snap.name}")
        except OSError as exc:
            messagebox.showerror(APP_TITLE, f"Could not write report zip: {exc}")
            return

        messagebox.showinfo(
            APP_TITLE,
            f"Report bundled ({len(snapshots)} snapshot(s) + the session "
            f"log):\n{zip_path}",
        )

    @staticmethod
    def _tk_event_to_bytes(event) -> bytes:
        """Translate a Tkinter key event on the embedded-terminal Text
        widget into the bytes a real terminal would send for that key."""
        special = {
            "Return": b"\r",
            "BackSpace": b"\x7f",
            "Tab": b"\t",
            "Escape": b"\x1b",
            "Up": b"\x1b[A",
            "Down": b"\x1b[B",
            "Right": b"\x1b[C",
            "Left": b"\x1b[D",
            "Home": b"\x1b[H",
            "End": b"\x1b[F",
            "Delete": b"\x1b[3~",
            # v5 NEW: keys v4 silently dropped.
            "Insert": b"\x1b[2~",
            "ISO_Left_Tab": b"\x1b[Z",          # Shift+Tab
            "F1": b"\x1bOP", "F2": b"\x1bOQ", "F3": b"\x1bOR", "F4": b"\x1bOS",
            "F5": b"\x1b[15~", "F6": b"\x1b[17~", "F7": b"\x1b[18~",
            "F8": b"\x1b[19~", "F9": b"\x1b[20~", "F10": b"\x1b[21~",
            "F11": b"\x1b[23~", "F12": b"\x1b[24~",
        }
        keysym = event.keysym
        if keysym in special:
            return special[keysym]
        ctrl, shift = bool(event.state & 0x4), bool(event.state & 0x1)
        # Ctrl+<letter> -> control code (Ctrl+C, Ctrl+D, etc.). v5: not when
        # Shift is also held -- Ctrl+Shift+<letter> is the terminal-app
        # shortcut space (copy/paste, handled by the caller), not ^<letter>.
        if ctrl and len(keysym) == 1 and keysym.isalpha():
            return b"" if shift else bytes([ord(keysym.upper()) - 64])
        if event.char:
            data = event.char.encode("utf-8", errors="ignore")
            # v5 NEW: Alt+<key> -> ESC prefix (readline's Alt+b/Alt+f/Alt+d,
            # msfconsole/bash word motion). state bit 0x8 = Mod1 (Alt).
            if event.state & 0x8:
                data = b"\x1b" + data
            return data
        return b""


def main():
    if sys.platform != "linux":
        print("This launcher targets Linux pentest-distro tool paths "
              "(Kali, Parrot, BlackArch, etc.); other platforms are "
              "unsupported.", file=sys.stderr)
    app = ToolkitApp()
    app.mainloop()


if __name__ == "__main__":
    main()
