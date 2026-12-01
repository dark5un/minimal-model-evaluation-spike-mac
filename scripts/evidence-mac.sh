#!/usr/bin/env bash
# evidence-mac.sh — per-run sandbox-deny evidence window for the seatbelt-v1
# cage (the squid-window.log analogue from the Linux spike).
#
# Usage:
#   scripts/evidence-mac.sh capture <output-file> -- <command...>
#       Runs <command...> while streaming kernel sandbox deny events for the
#       whole window into <output-file> (raw, unscrubbed).
#   scripts/evidence-mac.sh scrub <input-file> <output-file>
#       Replaces /Users/<name> path prefixes with <HOME> so the window can
#       be quoted in committed documents (repo hygiene: no user paths in git).
#
# Measured on macOS 27.2.1 (build 26B131), why this design:
# - Deny events are logged by the kernel with category (Sandbox), level E:
#     Sandbox: <proc>(<pid>) deny(<n>) <op> <target>
#   The working predicate is: eventMessage CONTAINS "Sandbox: "
#   (subsystem "com.apple.sandbox reporting" returns nothing — first-attempt
#   finding from docs/investigations/cage-seatbelt-probes-2026-12-01.md).
# - `log stream` sees every deny line live. `log show` with a past window
#   returned 0 lines seconds after the events and only partially caught up
#   after ~1 minute: retroactive query is not a reliable per-run window.
#   Hence capture streams around the run.
# - Kernel dedups: repeated identical denies appear as
#   "N duplicate reports for Sandbox: ..." — expected, not a gap.
set -uo pipefail

SUBCMD="${1:?usage: evidence-mac.sh capture|scrub ...}"; shift || true

PREDICATE='eventMessage CONTAINS "Sandbox:" OR eventMessage CONTAINS "denied lookup"'
# "denied lookup" adds launchd lines for mach lookups blocked by sandbox:
#   [gui/501:] denied lookup: name = X, requestor = Y[pid], error = 159: Sandbox restriction

case "$SUBCMD" in
  capture)
    OUT="${1:?capture: output file}"; shift
    [ "${1:-}" = "--" ] && shift
    mkdir -p "$(dirname "$OUT")"
    : > "$OUT"
    log stream --style compact --predicate "$PREDICATE" > "$OUT" 2>&1 &
    STREAM_PID=$!
    # give streamer ~0.5s to attach, and after the command a settle gap so
    # the last kernel log entries flush into the window before we kill it
    sleep 1
    "$@"
    RC=$?
    sleep 2
    kill "$STREAM_PID" 2>/dev/null
    wait "$STREAM_PID" 2>/dev/null
    exit $RC
    ;;
  scrub)
    IN="${1:?scrub: input file}"; OUT="${2:?scrub: output file}"
    # redact any /Users/<name> prefix (this machine's home and any other)
    sed -E 's|/Users/[^/ "'"'"']+|<HOME>|g' "$IN" > "$OUT"
    ;;
  *)
    echo "evidence-mac.sh: unknown subcommand '$SUBCMD'" >&2
    exit 64
    ;;
esac
