#!/usr/bin/env bash
# run-batch-mac.sh — resumable batch driver (mac twin of the Linux
# tools/run-batch.sh): one command line per line in a commands file, run
# sequentially, stopping on the FIRST failure with a pointer to the log.
# Resumable: 05 drivers skip task lines that already have a committed
# evidence bundle (GLOSSARY: "drivers resume by evidence presence";
# append-only bundles), and 00-newcard (gate card) is itself idempotent.
# Plumbing first: scripts/08-harness-selftest-mac.sh PART=evidence runs
# before any model time is spent; a failure there aborts the batch (it is
# never a model verdict).
#
# Commands-file line forms understood for resume-skipping:
#   [VAR=... ...] scripts/05-task-mac.sh <taskNN>   (CARD/IFACE set as env
#   prefixes on the line — same line the shell will run)
# Any other line (00-newcard etc.) is executed as-is; its own script owns
# idempotency.
set -u
R="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CMDS="$R/${1:-candidates/mac-batch.commands.txt}"
[ -f "$CMDS" ] || { echo "no command file: $CMDS" >&2; exit 1; }
NAME="$(basename "$CMDS" .commands.txt)"
mkdir -p "$R/logs"
LOG="$R/logs/$NAME-run.log"
cd "$R" || exit 1

if [ ! -x "$R/scripts/bootstrap.sh" ]; then echo "ABORT: scripts/bootstrap.sh missing" >&2; exit 1; fi
if ! PART=evidence "$R/scripts/08-harness-selftest-mac.sh" >> "logs/$(basename "$0" .sh)-selftest.log" 2>&1; then
  echo "ABORT: 08-harness-selftest-mac PART=evidence FAILED — plumbing problem, not a model issue; see logs/*selftest.log" | tee -a "$LOG"
  exit 1
fi

total=$(grep -c . "$CMDS"); n=0; done_n=0
while IFS= read -r cmd; do
  [ -n "$cmd" ] || continue
  n=$((n+1))
  # resume: already-committed 05 task line?
  key=""
  if printf '%s' "$cmd" | grep -qE 'scripts/05-task-mac.sh[[:space:]]+task[0-9]+'; then
    task=$(printf '%s\n' "$cmd" | sed -nE 's|.*scripts/05-task-mac.sh[[:space:]]+(task[0-9]+).*|\1|p')
    card=$(printf '%s\n' "$cmd" | sed -nE 's|.*CARD=([A-Za-z0-9_-]+).*|\1|p')
    iface=$(printf '%s\n' "$cmd" | sed -nE 's|.*IFACE=([a-z]+).*|\1|p')
    ipt=""; [ "$iface" = native ] && ipt="-native"
    key="$card-$task$ipt"
    if [ -n "$card" ] && ls -d "results/evidence/$key"/run* >/dev/null 2>&1; then
      echo "[$(date -u +%FT%TZ)] ($n/$total) SKIP $key — evidence bundle already committed (resume rule)" | tee -a "$LOG"
      done_n=$((done_n+1)); continue
    fi
  fi
  label="$key"
  [ -n "$label" ] || label="${cmd:0:72}"
  echo "[$(date -u +%FT%TZ)] ($n/$total) START $label" | tee -a "$LOG"
  if bash -c "$cmd" >> "$LOG" 2>&1; then
    echo "[$(date -u +%FT%TZ)] ($n/$total) OK $label" | tee -a "$LOG"
    done_n=$((done_n+1))
  else
    echo "[$(date -u +%FT%TZ)] ($n/$total) FAILED $label — full output in $LOG; fix cause, rerun this script to resume" | tee -a "$LOG"
    exit 1
  fi
done < "$CMDS"
echo "[$(date -u +%FT%TZ)] batch complete: $done_n/$total" | tee -a "$LOG"
