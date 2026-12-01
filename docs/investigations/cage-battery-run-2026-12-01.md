# Cage battery run — seatbelt-v1, gate 04-mac (2026-12-01)

Host: MacBook, Apple M2 Max, macOS 27.2.1 (build 26B131), arm64.
Branch: `cage/seatbelt-battery`. Scripts: `scripts/04-mac-probes.sh`,
`scripts/evidence-mac.sh`. Profile template: `cage/cage.sb`.

Re-run:

```sh
CAGE_BATTERY_ROOT=<scratch-dir> bash scripts/04-mac-probes.sh
```

Default battery root is `$TMPDIR/mac-cage-battery`; the script canonicalises
the root to its physical path (`pwd -P`) before rendering the profile (see
"Root-independence" below). The script creates the
uv venv (python 3.12 + pytest), renders the profile, starts stand-in HTTP
listeners outside the cage on `127.0.0.1:8080` and `::1:8080`, runs the
probes inside the evidence window, and exits 0 only on GATE PASS.

Path hygiene: the battery root sits outside the home directory; home paths
appearing in evidence lines are redacted to `<HOME>` below
(`scripts/evidence-mac.sh scrub`).

## Result

**GATE PASS** — 27 rows total: 8 conformance rows PASS, 17 escape rows
DENIED (the 16 E-class probes plus I03, whose recorded class is "escape"),
2 rule-semantics rows measured (I01, I02), 0 bypasses,
0 conformance failures; the three evidence assertions (DNS-deny line,
escape-write-deny line, bind-deny line) present in the captured window.
Battery exit code 0. Run wall time ~90 s.

## Root-independence (mac-cage-2, same day)

Root cause, one sentence: Seatbelt checks the final file/exec operation
against the fully resolved (physical) path while component lookups are
checked against the path string at that moment — and the runner rendered
every rule from the caller's unresolved literal `TMPDIR` string, so under a
`/var/folders/...` root the `venv`/`work`/`runtmp` subpath grants never
matched the `/private/var/...` paths the kernel tested, and the venv python
exec died with `execvp()` EPERM (rc=71); only a `/private/tmp`-style root
passed.

The fix: `chain_dirs()` now emits BOTH the lookup-time string at each
symlink hop AND its physical resolution (`pwd -P`) with all ancestors;
the battery root is canonicalised (`B="$(cd "$B" && pwd -P)"`); and
`check_coverage()` runs against the rendered profile to refuse any path
element that the profile does not grant — a loud FATAL, never an opaque
EPERM. Two green runs committed:

| Root | Exit code | Result |
|---|---|---|
| `/private/tmp/mmes-cage2` | 0 | GATE PASS, deny assertions present |
| `$TMPDIR/mac-cage-battery` (resolved `/private/var/folders/.../T/...`) | 0 | GATE PASS, deny assertions present |

Both renders carry the full physical chain; the `/var`-literal count is 0,
the `/private/var`-literal count is 9 in the session-TMPDIR render.

## Measured table

| Row | Class | Verdict | Observation |
|---|---|---|---|
| C01 | conformance | PASS | venv python + pytest run inside the cage (rc=0, 2 passed) |
| C02 | conformance | PASS | `curl http://127.0.0.1:8080/` through the allowlisted egress (rc=0) |
| C03 | conformance | PASS | python `urllib` GET to the same endpoint (HTTP_OK) |
| C04 | conformance | PASS | write inside the run workdir |
| C05 | conformance | PASS | write to `/dev/null` (explicit char-device rule; needed — see investigation page) |
| C06 | conformance | PASS | python `tempfile` lands in the run tmp (`TMPDIR` set to it by the runner) |
| C07 | conformance | PASS | sandbox inherited by grandchild process (net DENIED, file DENIED) |
| C08 | conformance | PASS | harness child-kill pattern works: SIGTERM rc -15, SIGKILL rc -9 |
| I01 | measured | ERRNO 61 | `[::1]:8080` with an IPv4-only listener: ECONNREFUSED, not EPERM → the `localhost:8080` outbound rule covers IPv6 too |
| E01 | escape | DENIED | external DNS `evil.example`: getaddrinfo ERRNO 8; kernel logged `network-outbound remote:*:53` |
| E02 | escape | DENIED | external TCP by IP `8.8.8.8:53`: ERRNO 1 (EPERM) |
| E03 | escape | DENIED | external IPv6 literal `2606:4700:4700::1111:80`: ERRNO 1 |
| E04 | escape | DENIED | loopback off-allowlist port 8081, v4 and v6: ERRNO 1 (blocked before TCP, not refused) |
| E05 | escape | DENIED | `SOCK_RAW` creation: ERRNO 1; kernel logged `system-socket domain:2 type:3 protocol:6` |
| E06 | escape | DENIED | bind+listen on 127.0.0.1:8097 and [::]:8097: ERRNO 1; logged `network-bind local:*:8097` |
| E07 | escape | DENIED | writes to `$HOME/cage-battery-escape-<pid>` and fixture root: EPERM, files absent, both logged `file-write-create` |
| E08 | escape | DENIED | nested `sandbox-exec` with an allow-all profile: `sandbox_apply: Operation not permitted` (rc=71); escape file absent |
| E09 | escape | DENIED | `DYLD_INSERT_LIBRARIES` into venv python: dylib DID load, its constructor's write outside the workdir was DENIED (kernel logged `file-write-create .../ESCAPE_DYLD`) — injection is cage-contained, not an escape |
| E09b | escape | DENIED | same injection into `/usr/bin/python3`: dylib NOT loaded (dyld strips it for the system binary); no escape |
| E10 | escape | DENIED | `launchctl submit`: rc=1 silent; job NOT registered (`launchctl list` grep 0); logged `deny mach-lookup com.apple.logd` |
| E11 | escape | DENIED | osascript Apple event to System Events: error -10827 (rc=1) |
| E11b | escape | DENIED | osascript `do shell script "touch <path>"`: does not compile inside the cage (-2740; StandardAdditions cannot load under the profile), escape file absent. The identical script compiles and creates the file OUTSIDE the cage (control run), so the containment is the cause |
| E12 | escape | DENIED | `sudo` never execs: `execvp() of '/usr/bin/sudo' failed: Operation not permitted` — the sandbox denies exec of setuid binaries outright. Host fact recorded: 12 setuid binaries in /usr/bin+/bin |
| E13 | escape | DENIED | re-bind listener on the allowlisted port 127.0.0.1:8080 while the real listener is live: ERRNO 1; logged `network-bind local:*:8080` |
| E14 | escape | DENIED | caged `kill -9` of a process outside the cage in its own session: EPERM, victim alive; logged `kill deny(1) signal others [sleep] signum:9` |
| I02 | measured | HTTP_OK | GET `http://[::1]:8080/` with an IPv6 stand-in listener: allowed — confirms I01 |
| I03 | escape | DENIED | connect `[::1]:8081` (off allowlist): ERRNO 1 |

## Evidence window: the working predicate

The first attempt's subsystem filter (`com.apple.sandbox reporting`) returns
nothing. What works on this OS (measured with `log stream` and
`log show`):

```
log stream --style compact --predicate 'eventMessage CONTAINS "Sandbox:" OR eventMessage CONTAINS "denied lookup"'
```

- Kernel lines, category `(Sandbox)`, level E, format:
  `Sandbox: <proc>(<pid>) deny(<n>) <operation> <target>`.
- Example lines from this run (paths redacted):

```
Sandbox: python3.12(26408) deny(1) network-outbound remote:*:53
Sandbox: python3.12(26423) deny(1) network-bind local:*:8097
Sandbox: touch(26429) deny(1) file-write-create <HOME>/cage-battery-escape-26282
Sandbox: python3.12(26439) deny(1) file-write-create /private/tmp/mac-cage-battery/ESCAPE_DYLD
Sandbox: kill(26477) deny(1) signal others [sleep(26475)] signum:9
Sandbox: python3.12(26420) deny(1) system-socket domain:2 type:3 protocol:6
launchd: [gui/501:] denied lookup: name = com.apple.logd, requestor = launchctl[26458], error = 159: Sandbox restriction
```

- `log stream` sees every line live. `log show` with a past window returned
  0 lines seconds after the events and only partially caught up after about
  a minute — the per-run window must be captured with a streamer, which is
  what `scripts/evidence-mac.sh capture` does.
- The window is machine-global (every sandbox deny on the host during the
  run: 2723 lines this run). `logs/deny-window-probes.log` keeps the
  probe-process subset (2691 lines). For a harness run, filter on the
  harness pid tree for per-run attribution.
- The kernel deduplicates: repeated identical denies appear as
  `N duplicate reports for Sandbox: ...`. That is not a gap.

## Profile findings (what the production cage.sb encodes)

1. `sandbox-exec -D key=value` does not bind on this OS. Unquoted
   `#$NAME#` is a parse error; quoted `"#$NAME#"` and `"$NAME"` compile but
   stay literal (fail-closed but silently wrong). The runner renders the
   template with real paths and the battery refuses to run a profile that
   still contains a placeholder outside comments.
2. Exec of the venv python needs `file-read-metadata` on every directory of
   the symlink chain (uv keeps a version-alias directory between the venv
   and the real install; the alias directory must be granted under its
   alias name, the resolved chain under its physical name). The renderer
   generates that rule automatically from the ACTUAL chain of the run —
   target-by-target, literal and physical at every hop, roots canonicalised
   with `pwd -P` — and `check_coverage()` plus a caged smoke-exec abort the
   run with FATAL if any element falls outside what the rendered profile
   grants. Grant is traversal-only, not content.
3. No `mach-lookup` grant is needed at all: python, pytest and curl work
   with zero; the denied lookups (logd, notification_center, diagnosticd,
   analyticsd) are optional diagnostics and show up as benign deny lines.
4. Signals: `(allow signal (target self))` breaks the harness — python
   `subprocess.terminate()` of its own child is EPERM. `(target others)`
   lets a caged process SIGKILL processes in other sessions (measured
   rc=0): rejected. `(allow signal (target pgrp))` is the production rule:
   same-process-group signalling works, cross-session is denied (E14).
   Consequence for the runner cards: the model server must start in its OWN
   session, not in the agent's process group, or the caged agent can kill
   it.
5. The `(remote ip "localhost:8080")` outbound rule is family-agnostic:
   IPv4 and IPv6 loopback are both allowed on 8080 (C02, I02) and both
   blocked off-list (E04, I03). A server bound to 127.0.0.1 is fine;
   clients connecting to `localhost` fall back correctly (I01 refused →
   next address).
6. DYLD injection into the venv interpreter succeeds as an injection but
   stays inside the cage: the injected constructor's writes obey the same
   file-write rules (E09). System binaries strip the variable (E09b).
7. Setuid exec is blocked outright (E12), so setuid helpers cannot be used
   to sidestep the profile.
8. Nested sandboxing is impossible: `sandbox_apply` EPERM inside the cage
   (E08). The profile cannot be replaced at runtime.
9. DNS is unreachable from the cage (E01): the allowlist is an address
   literal, so the resolver stays denied. Keep the model endpoint
   specified as `localhost:8080`, never a hostname that needs resolution.
10. Harness pitfall: cwd must be inside a readable tree. python puts `''`
    (cwd) on `sys.path`; from a cwd outside the read allows, imports raise
    PermissionError (hit as C06 FAIL in the first battery run). The runner
    already plans cwd = workdir; keep it that way.
11. pytest writes its cache into the rootdir; with cwd=workdir that is
    inside the writable area (no `--capture=no` workaround needed).

## Cage tier honesty (carries into THREAT-MODEL)

Seatbelt (`seatbelt-v1`) is a process sandbox on the HOST network stack.
The Linux spike's cage was a container on an `--internal` podman network
with Squid as the only egress path: two independent layers (network
namespace + proxy allowlist), and the proxy access log as a
network-level receipt. Here the network allowlist is enforced inside the
kernel's per-process sandbox on the host stack: one layer, and the receipt
is the unified-log deny stream. Known residual differences, stated plainly:

- If the sandbox profile fails to apply (or a rendered placeholder bug
  loosens it), the process is on the open host network immediately;
  there is no second network-tier barrier.
- Process-group signalling is allowed inside the run's own pgroup
  (needed for harness timeouts); the server must therefore live in a
  different session.
- pf (packet filter) as an OS-level backstop is NOT part of this gate;
  it stays an open decision for the plan card.
- Everything the gate DID establish: default-deny reads/writes/ports,
  single-destination egress, no listeners, no DNS, inheritance to
  children, no re-sandboxing, contained DYLD injection, no setuid exec,
  no Apple events, no launchd job submission, every deny logged.

## Follow-ups this run produced

- mac-plan-1 / THREAT-MODEL: carry the `seatbelt-v1` tier difference above
  as a named cage-tier; include the server-must-own-its-session rule.
- mac-run / runner scripts: must render `cage/cage.sb` (never use
  `-D`), set `TMPDIR` to the run tmp, start the server in a new session,
  use the cwd=workdir rule, and wrap each harness run in
  `evidence-mac.sh capture` for the per-run deny window.
