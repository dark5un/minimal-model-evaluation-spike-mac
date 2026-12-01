#!/usr/bin/env python3
"""cage-spawn-mac.py — start a sandbox-exec tree in its OWN session.

Runner rule 3 (PLAN): the seatbelt profile's signal rule is
(allow signal (target pgrp)); everything sharing the run's process group
is signalable by the caged agent. This helper forks, calls os.setsid() in
the child (new session AND new process group, pgid = child pid), optionally
chdir's for runner rule 2 (cwd inside the readable tree; python puts '' on
sys.path), then execs:

    /usr/bin/sandbox-exec -f <profile> <cmd...>

The child pid (== pgid of the whole caged tree) is written to --pgidfile so
the caller's process-tree sampler and 06 attribution can use it. The exit
code of the caged tree is propagated.

Why not a shell: no setsid(1) exists on macOS, and backgrounding from a
script leaves the tree in the invoking terminal's process group.
"""
import argparse
import os
import sys

p = argparse.ArgumentParser()
p.add_argument("--pgidfile", help="write the new session leader pid here")
p.add_argument("--cwd", help="child chdir before exec (must be inside the profile's readable tree)")
p.add_argument("profile", help="rendered seatbelt profile file")
p.add_argument("cmd", nargs="+", help="command after '--' (argparse convention)")
a = p.parse_args()
if a.cmd and a.cmd[0] == "--":
    a.cmd = a.cmd[1:]

child = os.fork()
if child == 0:
    if a.cwd:
        os.chdir(a.cwd)
    os.setsid()
    try:
        os.execv("/usr/bin/sandbox-exec",
                 ["/usr/bin/sandbox-exec", "-f", a.profile] + a.cmd)
    except OSError as e:
        print(f"cage-spawn-mac.py: exec failed: {e}", file=sys.stderr)
        os._exit(127)

if a.pgidfile:
    with open(a.pgidfile, "w") as f:
        f.write(f"{child}\n")

_, status = os.waitpid(child, 0)
sys.exit(os.waitstatus_to_exitcode(status))
