#!/bin/sh
# html_js_obfuscator_v1.1.0.sh - Obfuscate inline <script> JavaScript inside an HTML file.
# Target shell : ash (busybox) on Alpine Linux. POSIX sh only, no bashisms.
# Obfuscator   : javascript-obfuscator (AST-based, npm) - installed on demand.
#
# Usage:
#   html_js_obfuscator_v1.1.0.sh [-h] input.html output.html
#
# Notes:
#   - Only inline <script>...</script> blocks WITHOUT a true src="..." attribute
#     are touched. v1.1.0 fixes a false-positive on attributes like data-src=.
#   - An unterminated inline <script> (no matching </script> before EOF) now
#     aborts with a clear error instead of silently emitting corrupted HTML.
#   - KNOWN LIMITATION: this is a regex/awk tokenizer, not a real HTML parser.
#     It does not model HTML5 "raw text" parsing contexts, so a literal
#     "<script>" appearing inside a <textarea> or <title> (where it is just
#     text, not a tag) would be misread as a real script start. This is rare
#     in practice but is a fundamental limit of this architecture - see the
#     changelog/suggestions for a parser-based alternative.
#   - This is code obfuscation for minification/IP-protection purposes, not
#     encryption - a determined reader can still deobfuscate the output.
#   - Requires root (or passwordless doas/sudo) the first time, to `apk add`
#     nodejs/npm if they are not already installed.
#
# Version: 1.1.0
# Changelog:
#   1.1.0 - Audit pass. Fixes:
#             * Whole-file (not line-based) tokenizing: correctly handles
#               multiple <script> blocks on one physical line, and a block's
#               closing tag followed by more markup on the same line
#               (previously split into a spurious extra output line).
#             * src= detection now requires a preceding whitespace boundary,
#               so data-src="..." no longer causes an inline script to be
#               wrongly treated as external and silently skipped.
#             * Tag matching is now case-insensitive (<SCRIPT> etc.).
#             * Unterminated <script> (no closing tag before EOF) now aborts
#               loudly instead of emitting silently-corrupted HTML.
#             * Reassembly is now a single linear pass over the file instead
#               of one full-file rewrite per block (was O(blocks * filesize);
#               now O(blocks + filesize)) - matters once a page has more
#               than a handful of inline scripts.
#             * A block that fails to obfuscate (syntax error, etc.) now
#               falls back to its original source with a warning, instead
#               of aborting the entire run.
#             * javascript-obfuscator version is now pinned (JSOBF_VERSION)
#               instead of floating on "latest".
#             * WORKDIR created under a restrictive umask.
#             * -h/--help, and output-directory existence/writability checks.
#   1.0.0 - Initial release: apk bootstrap, awk-based extraction/reinjection,
#           javascript-obfuscator with a conservative-but-strong preset.

set -eu

# Pin the obfuscator version so a silent upstream major-version bump can't
# change output characteristics (or introduce a supply-chain surprise) under
# you. Override with: JSOBF_VERSION=x.y.z ./html_js_obfuscator_v1.1.0.sh ...
# Bump this deliberately, after reviewing the new release's changelog.
JSOBF_VERSION="${JSOBF_VERSION:-4.1.1}"

usage() {
    echo "Usage: $0 input.html output.html" >&2
    echo "  Obfuscates inline <script> blocks in input.html, writes result to output.html." >&2
    echo "  Env: JSOBF_VERSION (default: $JSOBF_VERSION) pins the javascript-obfuscator npm version." >&2
    exit "${1:-1}"
}

if [ $# -eq 1 ] && { [ "$1" = "-h" ] || [ "$1" = "--help" ]; }; then
    usage 0
fi
if [ $# -ne 2 ]; then
    usage 1
fi

IN=$1
OUT=$2

# --- Input/output validation -------------------------------------------------

[ -f "$IN" ] || { echo "error: input file '$IN' not found" >&2; exit 1; }
[ -r "$IN" ] || { echo "error: input file '$IN' is not readable" >&2; exit 1; }

OUTDIR=$(dirname "$OUT")
[ -d "$OUTDIR" ] || { echo "error: output directory '$OUTDIR' does not exist" >&2; exit 1; }
[ -w "$OUTDIR" ] || { echo "error: output directory '$OUTDIR' is not writable" >&2; exit 1; }

# Restrict permissions on everything we create from here on - $IN may be
# proprietary source the caller doesn't want readable by other local users
# while it sits decomposed in a temp directory.
umask 077
WORKDIR=$(mktemp -d) || { echo "error: failed to create a temp directory" >&2; exit 1; }
trap 'rm -rf "$WORKDIR"' EXIT INT TERM

# --- 1. Ensure dependencies -------------------------------------------------

if ! command -v node >/dev/null 2>&1; then
    echo "[*] node not found - installing via apk..." >&2
    apk add --no-cache nodejs npm >&2
fi

if ! command -v javascript-obfuscator >/dev/null 2>&1; then
    echo "[*] javascript-obfuscator not found - installing javascript-obfuscator@${JSOBF_VERSION} globally via npm..." >&2
    npm install -g "javascript-obfuscator@${JSOBF_VERSION}" >&2
fi

# --- 2. Extract inline <script> blocks (no true src=) -----------------------
# The whole file is read into one string (not processed line-by-line) so that:
#   - a <script>...</script> block may span any number of lines
#   - more than one <script> block may appear on the same physical line
#   - markup following a block's closing tag on the same line is preserved
#     byte-for-byte instead of being pushed onto a synthetic new line
# Each kept block's body goes to $WORKDIR/<n>.js; the skeleton HTML keeps the
# original opening/closing tags and gets a __JSOBF_BLOCK_<n>__ marker between
# them in place of the body.

awk -v workdir="$WORKDIR" '
{ content = content $0 "\n" }
END {
    n = 0
    rest = content
    skeleton = ""
    while (1) {
        if (!match(rest, /<[Ss][Cc][Rr][Ii][Pp][Tt][^>]*>/)) {
            skeleton = skeleton rest
            break
        }
        tag   = substr(rest, RSTART, RLENGTH)
        pre   = substr(rest, 1, RSTART - 1)
        after = substr(rest, RSTART + RLENGTH)

        # Require a whitespace boundary before "src=" so attributes like
        # data-src="..." do not falsely mark an inline script as external.
        if (tag ~ /[ \t][Ss][Rr][Cc][ \t]*=/) {
            skeleton = skeleton pre tag
            rest = after
            continue
        }

        if (!match(after, /<\/[Ss][Cc][Rr][Ii][Pp][Tt][ \t]*>/)) {
            print "error: unterminated <script> tag (no matching </script> before EOF) - aborting" > "/dev/stderr"
            exit 1
        }
        body     = substr(after, 1, RSTART - 1)
        closetag = substr(after, RSTART, RLENGTH)
        rest     = substr(after, RSTART + RLENGTH)

        jsfile = workdir "/" n ".js"
        printf "%s", body > jsfile
        close(jsfile)

        skeleton = skeleton pre tag "__JSOBF_BLOCK_" n "__" closetag
        n++
    }
    print skeleton > (workdir "/skeleton.html")
    print n + 0 > (workdir "/count.txt")
    close(workdir "/skeleton.html")
    close(workdir "/count.txt")
}
' "$IN"

BLOCK_COUNT=$(cat "$WORKDIR/count.txt")
echo "[*] Found $BLOCK_COUNT inline script block(s)" >&2

# --- 3. Obfuscate each extracted block ---------------------------------------
# A block that fails to obfuscate (e.g. javascript-obfuscator can't parse it)
# falls back to its original source with a warning, rather than aborting the
# whole run and losing every other block's work to one bad block.

i=0
while [ "$i" -lt "$BLOCK_COUNT" ]; do
    src="$WORKDIR/$i.js"
    dst="$WORKDIR/$i.obf.js"
    if [ -s "$src" ]; then
        if ! javascript-obfuscator "$src" \
            --output "$dst" \
            --compact true \
            --control-flow-flattening true \
            --control-flow-flattening-threshold 0.75 \
            --dead-code-injection true \
            --dead-code-injection-threshold 0.4 \
            --string-array true \
            --string-array-encoding base64 \
            --string-array-threshold 0.75 \
            --rename-globals false \
            --self-defending true \
            --disable-console-output false >&2
        then
            echo "[!] warning: block $i failed to obfuscate - keeping its original source" >&2
            cp "$src" "$dst"
        fi
    else
        : > "$dst"
    fi
    i=$((i + 1))
done

# --- 4. Reassemble HTML in a single linear pass ------------------------------
# One pass over the original skeleton, substituting every marker as it's
# found, instead of one full-file rewrite per block (was O(blocks*filesize),
# now O(blocks+filesize)).

awk -v workdir="$WORKDIR" -v count="$BLOCK_COUNT" '
BEGIN {
    for (i = 0; i < count; i++) {
        jsfile = workdir "/" i ".obf.js"
        js = ""
        while ((getline l < jsfile) > 0) {
            js = js l "\n"
        }
        close(jsfile)
        block[i] = js
    }
}
{ content = content $0 "\n" }
END {
    rest = content
    out = ""
    while (match(rest, /__JSOBF_BLOCK_[0-9]+__/)) {
        marker = substr(rest, RSTART, RLENGTH)
        idx = marker
        gsub(/[^0-9]/, "", idx)
        out = out substr(rest, 1, RSTART - 1) block[idx + 0]
        rest = substr(rest, RSTART + RLENGTH)
    }
    out = out rest
    printf "%s", out
}
' "$WORKDIR/skeleton.html" > "$OUT.tmp"

mv "$OUT.tmp" "$OUT"
echo "[*] Obfuscated HTML written to $OUT" >&2
