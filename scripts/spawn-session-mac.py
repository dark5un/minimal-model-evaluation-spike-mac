#!/usr/bin/env python3
"""spawn-session-mac.py — start a host process in its OWN session (runner rule 3).

Used by 02-serve-mac.sh for the model server: the seatbelt profile allows
signals only to the sender's own process group, so a server sharing the
agent's group would be killable by the caged agent. Fork + os.setsid() is
the only portable way on macOS (no setsid(1) binary).

Stdout/stderr of the child go to --log; the child pid (== new pgid) goes to
--pidfile. The parent exits 0 immediately after writing the pidfile.
"""
import argparse
import os
import sys

p = argparse.ArgumentParser()
p.add_argument("--log", required=True)
p.add_argument("--pidfile", required=True)
p.add_argument("cmd", nargs="+")
a = p.parse_args()
if a.cmd and a.cmd[0] == "--":
    a.cmd = a.cmd[1:]

child = os.fork()
if child == 0:
    os.setsid()
    fd = os.open(a.log, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
    os.dup2(fd, 1)
    os.dup2(fd, 2)
    try:
        os.execv(a.cmd[0], a.cmd)
    except OSError as e:
        print(f"spawn-session-mac.py: exec failed: {e}", file=sys.stderr)
        os._exit(127)

with open(a.pidfile, "w") as f:
    f.write(f"{child}\n")
