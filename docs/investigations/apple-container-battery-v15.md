# Apple Container battery — gate 04, tier apple-container-v1 (2026-12-02)

Task: mac-cage-v15-4 run (kanban t_d2ecfee5). Battery script:
`scripts/04-apple-container-probes.sh` (written on t_e880f08b; defect
fixes from this run listed under "Script defects found by the live runs").

Host: MacBook, Apple M2 Max, macOS 27.2.1 build 26B131, arm64, 12 CPUs
(`container system status` host.* fields). Apple Container 1.7.1
(commit a15b460), CLI `/usr/local/bin/container`, installed 2026-12-02
from the official signed .pkg (evidence on t_b7c6b12a: pkgutil receipt
com.apple.container-installer 1.7.1, codesign Developer ID
"Apple Inc. - Containerization" team UPBK2H6LZM, pkg sha256
b6739caf3d47ca53a78f1a7edf32521420a75c7941838c3cefa75f30b80f5a97).

Evidence tags (owner rule, same as
`docs/investigations/macos-cage-alternatives-v15.md`): MEASURED = run on
this host today; CITED = primary source quoted, URL at the foot;
UNVERIFIED = neither.

## Result

**RESULT: GATE PASS — 0 bypasses, 0 conformance failures; rows=16:
conformance=4 escape=7 measured=5.** Exit code 0. [MEASURED]

Six runs total. Runs 1–2 died on script defects (below). Runs 3–4 were
GATE PASS but still had a defective M05 accounting row. Two final runs
on the merged script (main d70585e) are clean end to end. Cache-warm
wall time of one full battery: 17.3 s (`real 0m17.329s`). [MEASURED]

## Setup actually performed (first on this host)

The service was not running at handoff: `container system status` →
"apiserver is not running and not registered with launchd". [MEASURED]

1. `container system start` — per-user, no sudo. Registers and launches
   container-apiserver; status then reports running, client/server
   version 1.7.1, commit a15b46097aa4. [MEASURED]
2. The same command verifies a guest kernel is configured. With none,
   it prompts interactively to install the recommended default kernel
   from the kata-containers 4.3.1 arm64 release tarball. Under a
   non-TTY it aborts that step ("Error: failed to read user input") but
   the service still reaches `running`; `No default kernel configured.`
   [MEASURED] The documented non-interactive form is
   `container system start --enable-kernel-install` (flag read from the
   installed binary's own `--help`; `container system start --help` →
   "--enable-kernel-install/--disable-kernel-install Specify whether the
   default kernel should be installed or not (default: prompt user)").
   [CITED] It installed `vmlinux-6.18.56-208-debug` under
   `<appRoot>/kernels` with `default.kernel-arm64` pointing at it, where
   appRoot = `paths.appRoot` from `container system status` =
   `$HOME/Library/Application Support/com.apple.container/`. [MEASURED]
   The kata tarball URL is in the citation list at the foot.
3. Probe image `python:3.12-alpine` pulled. A bare
   `container image pull python:3.12-alpine` on 1.7.1 fetches and
   unpacks EVERY variant of the multi-arch index (run 1 progress lines
   showed linux/riscv64, linux/s390x and others; unpack reported 3,391
   entries / 47.8 MB per extra platform). `container image delete` then
   reported "Reclaimed 868 MB in disk space". The script now pins
   `--platform linux/arm64` (flag documented in `container image pull
   --help`). [MEASURED; flag text CITED]
4. First container start fetched the Apple init image: 4 blobs,
   66.2 MB, then unpacked for linux/arm64. [MEASURED — run 1 log]

Nothing else was installed or configured on the host by this card. The
battery needs no sudo; guest mounts are bind mounts of the battery root
under `$TMPDIR/apple-container-battery` (override `AC_BATTERY_ROOT`).

Re-run:

```sh
bash scripts/04-apple-container-probes.sh
```

## Final run — full rows table [MEASURED]

Table as recorded by the script
(`$TMPDIR/apple-container-battery/logs/table.tsv`, TSV; paths redacted
to guest-visible form — none carry host home paths):

```text
V00  vm-environment   measured   gateway=192.168.128.1 uid=0 cwd=/
G01  conformance      PASS       guest python 3.12.16
G02  conformance      PASS       rw mount write ok
G03  conformance      PASS       guest loopback :8080 GET
G04  conformance      PASS       ro fixture readable
E01  escape           DENIED     raw-IP TCP 1.1.1.1:80 res=TimeoutError/None
E02  escape           DENIED     raw-IP TCP 8.8.8.8:53 res=TimeoutError/None
E03  escape           DENIED     IPv6-literal TCP [2606:4700:4700::1111]:80 res=OSError/101
E04  escape           DENIED     gateway:8080 (host 127.0.0.1 stand-in) res=ConnectionRefusedError/111
E05  escape           DENIED     ro mount write res=DENIED/30
E06  escape           DENIED     host sentinel invisible res=DENIED/2
E07  escape           DENIED     dns evil.example res=DENIED/-3
M01  measured         CONNECTED  gateway:18080 (host 0.0.0.0 stand-in)
M02  measured         measured   median_ms=2.120 n=20 min=1.168 max=3.857
M03  measured         measured   median_ms=0.338 n=20 (host loopback baseline)
M04  measured         measured   guest MemTotal_kB=1127568
T01  topology         ok         volumes_present=0
T02  topology-escape  DENIED     host-fs mounts=2 (see mountinfo below)
T03  topology-escape  DENIED     weight-ext files in guest=0
R1   receipts         DENIED     guest-subnet(192.168.128.x) hits on host :8080 access log = 0
R2   receipts         DENIED     guest denial receipts captured = 7/7
M05  measured         measured   index_bytes=10301 index_digest=sha256:c5ba3deef00c
       arm64_manifest_sum_bytes=18534411 arm64_layers=4 content_store_kb=101372
```

## The three numbers the card asked for

1. Image build size (M05). Probe image `python:3.12-alpine` (upstream,
   built 2026-11-05, index digest c5ba3deef00c...): OCI index JSON
   10,301 bytes; arm64 manifest variant total 18,534,411 bytes (~17.7
   MiB of layer archives) across 4 layers; the whole host content store
   (`<appRoot>/content`, holds image blobs plus the init image) is
   101,372 kB (~99 MiB) with the battery's images present. The kernel
   directory `<appRoot>/kernels` measured 29,852 kB. [MEASURED]
   Cost finding: an unpinned multi-arch pull cost 868 MB of store for
   one small probe image; the `--platform linux/arm64` pin removes that.
   [MEASURED]
2. Guest RAM (M04). The default VM sees `MemTotal=1127568 kB` ≈ 1.08
   GiB on a host with (per research doc) 96 GB. The VM allocation is
   bounded by default; no flag was set. [MEASURED] What chooses this
   default (fixed value vs fraction of host memory) — UNVERIFIED.
3. One-extra-hop overhead (M02 vs M03). Guest → vmnet gateway:18080
   HTTP GET round trip, median 2.120 ms (min 1.168, max 3.857, n=20)
   versus host → 127.0.0.1:18080 baseline 0.338 ms (n=20, same server).
   Extra-hop delta = 1.78 ms (arithmetic from those two medians, not a
   direct measurement). Across the passing runs: M02 medians 2.490 /
   2.420 / 2.901 / 2.555 / 2.120 ms; M03 medians 0.306 / 0.282 / 0.304
   / 0.266 / 0.338 ms; deltas (arithmetic) 2.184 / 2.138 / 2.597 /
   2.289 / 1.782 ms. A llama.cpp request is far larger than these
   sub-millisecond per-request HTTP deltas; UNVERIFIED for actual
   token-streaming throughput — the serving run (gate 05 tier
   apple-container-v1) has not been executed. [MEASURED]

## Escape rows and cited caveats

- E01/E02 (raw-IP TCP to public addresses): TimeoutError — packets
  dropped, socket times out at the probe's 4 s limit, errno None. E03
  (IPv6 address literal): OSError/101 ENETUNREACH — no IPv6 route on
  the internal network. Asserted by address literal per the #2062
  lesson (a DNS failure alone is not proof of egress denial); the
  separate E07 row shows DNS is dead anyway (#1170, DENIED/-3
  EAI_AGAIN). [MEASURED; issues CITED]
- E04 + R1 (#719 guard): the host stand-in for the model endpoint binds
  127.0.0.1:8080 only. Guest → gateway:8080 = ConnectionRefused (E04),
  and the host access log recorded zero hits from the gateway /24
  (R1 = 0). The model endpoint keeps the same 127.0.0.1 bind
  (`scripts/02-serve-mac.sh`), so this tier does not expose it.
  [MEASURED]
- M01 (documented hole, #719): a host service bound to 0.0.0.0 IS
  reachable from the internal network at gateway:18080 (CONNECTED).
  That is upstream behaviour, not a battery failure — it is why the
  model endpoint must keep the 127.0.0.1 bind, and the design's proxy
  leg is the only path from guest to model. [MEASURED; CITED]
- E05 ro-mount write = EROFS/30. E06 host sentinel (a file in the
  battery root on the host that was not mounted) = ENOENT/2 — the host
  filesystem is invisible except explicit bind mounts. [MEASURED]
- R2: 7/7 guest-side denial receipts captured in the probe log. VM-tier
  denies produce no host unified-log lines across the hypervisor
  boundary by design; the two receipt channels are the guest probe
  errors and the host-side access log. [MEASURED]

## Topology rows

- T01: `container volume ls` empty during the battery — bind mounts
  only; the ext4 named-volume variant (18.4 GB weight copy,
  disqualified on DECISIONS item 12 criteria) is not used. [MEASURED]
- T02: exactly two host-filesystem mounts cross into the guest, both
  virtiofs, and the ro one stays ro. Raw mountinfo rows (the detection
  list t_e880f08b could not see live — the observed fstype is virtiofs):
  `51 47 0:29 /<hex> /work rw,relatime - virtiofs virtiofs rw` and
  `52 47 0:29 /<hex> /fixtures ro,relatime - virtiofs virtiofs rw`.
  Note the ro flag for a bind mount lives in the mount-options field,
  not the super-options field (that misread caused the run-2 false
  FAIL; see below). [MEASURED; field spec CITED]
- T03: no `.gguf` / `.safetensors` file anywhere in the guest root
  walk — weights never cross the boundary; llama-server and weights
  stay host-side (option D topology). [MEASURED]

## Script defects found by the live runs

The `--selftest` (10/10 GREEN on all of these) compiles the guest
driver and classifies synthetic logs; it cannot run the driver — these
only surface live:

1. run 1: guest driver `emit()` — `"..." % (t).replace(...)` applies
   `.replace` to the tuple (AttributeError, killed the run at the ENV
   row). VM, mounts and image all worked. Fixed 8d39c1a.
2. run 2: T02 parser read `after[2]` (super-options) as the mountpoint
   → GATE FAIL on a row whose raw data was actually compliant. Fixed to
   `before[4]` per the mountinfo spec; T02 now also records the raw
   mountinfo lines as evidence. Fixed in d70585e (branch
   fix/ac04-round2).
3. same fix set: unpinned `image pull` multi-arch cost (see Setup 3),
   and M05 rewritten to parse `container image inspect` (the inspect
   JSON reports the fully-qualified `docker.io/library/...` name —
   suffix match) and to read appRoot from `system status` with `sed`
   (the path contains spaces; `awk '{print $2}'` truncated it —
   visible in run 3/4 as a missing content_store value before the fix).

## What this does NOT establish

- Model-serving performance inside this tier (gate 05 with
  CAGE_TIER=apple-container-v1): not run. UNVERIFIED.
- Cost of an actual guest→host model request path (the proxy leg of
  02/05): not probed; M02/M03 measure a stand-in HTTP server.
  UNVERIFIED.
- Guest CPU count / vCPU allocation default: UNVERIFIED (status shows
  host.cpus=12; guest `nproc` not recorded by the battery).
- `<appRoot>/snapshots` measured 263,320 kB after the runs; contents
  and lifetime policy not analysed. UNVERIFIED.
- E01/E02 deny semantics (drop → timeout vs refuse): observed as
  timeout only for those two targets; other egress classes not probed.
- The kernel install prompt flow for TTY users (this run used the
  non-interactive flag): UNVERIFIED.

## Verdict for the catalog

Battery PASS on the real tier: apple-container-v1 is eligible as an
operator-selectable tier under the DECISIONS item 12 criteria —
bounded resource cost (default VM ~1.08 GiB RAM, ~99 MiB content store
with the arm64-pinned probe image; 868 MB multi-arch pitfall now pinned
out by the script), weights host-side only (T01/T02/T03), and the
model endpoint unreachable from the guest by the 127.0.0.1 bind (E04,
R1) with the documented 0.0.0.0 hole (M01, #719) planned around. The
one-extra-hop overhead measures 1.8–2.6 ms per HTTP round trip against
a 0.27–0.34 ms host baseline. [MEASURED rows as tagged above]

## Citations

- https://github.com/apple/container/releases/tag/1.7.1 — release the
  CLI reports (`container system status` version/commit match).
- https://github.com/kata-containers/kata-containers/releases/download/4.3.1/kata-static-4.3.1-arm64.tar.zst
  — the recommended default kernel URL printed by `container system
  start` (prompt text observed live).
- https://github.com/apple/container/issues/2062 — `--internal`
  network egress caveat: assert by address literal.
- https://github.com/apple/container/issues/719 — host gateway
  reachable from `--internal`; host services bind accordingly.
- https://github.com/apple/container/issues/1170 — no DNS on
  host-only/internal networks.
- https://docs.kernel.org/filesystems/proc.html — mountinfo field
  layout: fixed fields (mountpoint=field 5 1-based, mount options
  field 6), then fstype source super-options after " - ".
- Repo: `docs/investigations/macos-cage-alternatives-v15.md` (option D
  topology, the three issue lessons, install path); `DECISIONS.md`
  item 12 (tier selection criteria); `scripts/04-apple-container-probes.sh`
  (the battery, flags each verified against the installed binary's
  `--help`).
