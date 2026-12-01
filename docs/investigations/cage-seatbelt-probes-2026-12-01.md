# Seatbelt cage probes — measured on this Mac, 2026-12-01

Host: MacBook, Apple M2 Max, 96 GB, macOS 27.2.1 (build 26B131), arm64.
Tool: /usr/bin/sandbox-exec (present), /sbin/pfctl (present).
No podman, no lima, no Apple container CLI installed on this machine.

Profile used (verbatim, the v1 skeleton):

```scheme
(version 1)
(deny default)
(allow process*)
(allow file-read*)
(allow file-write* (subpath "<SCRATCH>/sbtest/work"))
(allow network-outbound (remote ip "localhost:8080"))
(allow network-inbound)
(allow sysctl-read)
(allow mach-lookup)
```

Note: `sandbox-exec -p <string>` takes the profile inline; `-f <file>` takes a
file. Network address literals reject numeric hosts: `(remote ip "127.0.0.1:8080")`
is a profile compile error; `(remote ip "localhost:8080")` is the accepted form.

Results (each row is one measured probe, not a claim):

| # | probe | expected | measured |
|---|---|---|---|
| 1 | curl http://127.0.0.1:8080/ (python http.server outside the cage) | works | HTTP 200; curl's own `-o /dev/null` write FAILED first: /dev/null is not writable under (deny default) — allowed by an explicit file-write char-device rule |
| 2 | curl http://example.com/ | denied | `curl: (6) Could not resolve host` (DNS egress denied) |
| 3 | python socket.create_connection(8.8.8.8:53) | denied | `Operation not permitted` |
| 4 | echo > work/a.txt | works | written, readable |
| 5 | echo > ../sb_escape.txt (outside workdir) | denied | `Operation not permitted`; file absent after |
| 6 | python urllib http://example.com (grandchild process) | denied | URLError — the sandbox is inherited by exec'd children |
| 7 | nc -z 127.0.0.1 9 (loopback, off-allowlist port) | denied | exit 1 (no connect) |
| 8 | read ~/.ssh dir under file-read* | readable | refused in the run: the redirect target /dev/null was unwritable (probe artifact, see #1); dir read itself not separately proven yet |

Open items the conformance battery (card mac-cage) must settle:
- sandboxd deny events must be captured as the per-run evidence window. The
  `log show --predicate 'subsystem == "com.apple.sandbox reporting"'` query
  returned nothing in the first attempt; the right predicate/service must be
  found (try `eventMessage CONTAINS[c] "deny"` and the
  `com.apple.sandbox` service). This is the squid-access.log analogue.
- Escape battery: DYLD_INSERT_LIBRARIES into sandboxed children, setuid binaries,
  re-exec of sandbox-exec itself (sandbox escape via new sandbox profile),
  launchctl submit, osascript/Apple events, TCC-backed surfaces (Contacts,
  Camera),AFS sockets, IPv6 loopback literal vs "localhost" rule semantics.
- The model server (llama-server, mlx_lm.server) runs OUTSIDE the cage bound to
  127.0.0.1 only; the cage connects to localhost:8080. Confirm nothing in the
  cage can bind a listener that leaks data to another process (network-inbound
  grant above is a v1 placeholder and must be tightened).
- Profile must additionally allow: reading the venv + python framework, /dev/null
  and /dev/dtracehelper writes, mach ports python needs, DNS optional (server is
  an IP literal localhost — no resolver needed, so leave resolver denied).

Cage tier naming for cards: `seatbelt-v1` (process sandbox, host network stack,
loopback allowlist). This is architecturally weaker isolation than the Linux
spike's `--internal` podman network + Squid; the threat model says so plainly
and the conformance battery is the gate.
