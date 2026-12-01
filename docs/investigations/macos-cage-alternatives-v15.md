# macOS cage tiers stronger than seatbelt-v1 — research for v1.5 (2026-12-01)

Task: mac-cage-v15-1. Owner directive: seatbelt-v1 stays the default cage
tier; the operator may pick a stronger tier per card. Research only: this
doc changes no gate, no runner script, no system config.

Host: MacBook, Apple M2 Max, 96 GB (measured `hw.memsize` 103,079,215,104),
macOS 27.2.1 build 26B131, arm64. Xcode SDK present: MacOSX27.2.sdk.
Constraints honoured: read-only probes and doc/API checks only; no pf rules,
no launchd, no installs; the live v1 server on 127.0.0.1:8080 was not touched
(one probe read its `ps` row only).

Evidence tags (owner rule): MEASURED = run on this host today; CITED = primary
source quoted, URL at the foot; UNVERIFIED = neither.

## What seatbelt-v1 does not isolate (the gaps a stronger tier must close)

Named in THREAT-MODEL.md, restated here only as the target list:

1. One network layer. A profile-rendering failure puts the process on the
   open host network; no second barrier stands behind it.
2. The model server runs outside the cage (v1). A loader parse-bug
   compromise (attack class 6) lands on the open host, not in a sandbox.
3. Same-kernel, same-user blast radius: seatbelt is a same-user process
   sandbox; a sandboxd/kernel bug escapes it. It is not a VM boundary.
4. Shared host network stack and mach services: no netns equivalent;
   filesystem visibility is bounded by the profile, not by a disk image.

## Options table

Tier ids below are research labels. The binding tier names live in the
compiled allowed set (`docs/cage-tier-interface.md` §2): `seatbelt-v1` and
the reserved `apple-container-v1`; every other tier needs a code + battery +
operator admission cycle before its name exists in the runner.

| id | tier | adds over seatbelt-v1 | costs | install friction | verdict |
|---|---|---|---|---|---|
| A | `seatbelt-v1+pf-v1` | second network barrier that survives a seatbelt failure; pf can log denied packets (pflog) | ~none at runtime | admin/root: every pf change needs it (MEASURED: `/dev/pf` is `crw------- root wheel`, `pfctl -s info` as uid 501 → Permission denied); needs a dedicated cage user (see A2) | keep as the documented opt-in defense-in-depth tier; plan already left it open at this level |
| B | `dual-seatbelt-v1` | the server gets its own rendered profile too: loader compromise lands in a cage, not on the open host; still one network layer | near zero (MEASURED: pinned llama-server b12833 runs `--version` and `--help` under `(deny default)` + `process-exec/fork` + `file-read*` + `sysctl-read`, rc=0, zero mach-lookup, zero write grants — full serve battery still owed) | none: no sudo, reuses the validated renderer (`scripts/cage-mac.sh`) | ship first: closes gap 2 at almost no cost; the card tuple already carries the cage tier |
| C | per-user account (`uid-v1`) | uid separation: the agent cannot signal/ptrace/read the operator's processes or home even with no profile; makes A's `user` filter usable | login session, re-pinned venv/weights readable by that uid | one-time admin to create the user; every later run is user-level | an enabler, not a cage tier of its own; pair with A |
| D | `agent-vm-v1` (Apple `container`) | VM boundary: separate Linux kernel, virtual network, no host fs visibility except explicit mounts — closes gaps 1–4 for the harness; closest to the Linux netns+proxy posture | per-container VM (boot + RAM); harness must be installed inside a Linux image; server MUST stay on the host (see Weight cost) | one-time signed .pkg → `/usr/local` asks for admin password; runtime is user-level; requires macOS 26+ (host is 27.2.1); NOT installed here (MEASURED: no `container` CLI) | the strong option, with two named upstream caveats (issue #2062, #719) that its own docs track |
| E | Lima / UTM / Docker Desktop VMs | same VM class as D | Lima: user-level VM, virtiofs mounts; Docker: full engine in a Linux VM | Lima: brew user-level, but vmnet host/shared networks need a root helper (`socket_vmnet` runs as root); UTM: GUI-centric app; Docker Desktop: license gate for professional use (≥250 employees or ≥$10M revenue), VM default since 4.88 needs no admin | not needed: D is the same isolation, Apple-native, better documented for our shape (owner rule: Apple-native first) |
| F | newer Apple sandbox surfaces (checked on THIS OS, not guessed) | none usable as a per-process tier: the 27.2 SDK adds vmnet network-object APIs (macOS 26) and scripted macOS-guest provisioning (macOS 27) — both feed D/VM designs, not a seatbelt successor; App Sandbox is entitlement-based for `.app` bundles, its network entitlements are boolean (no port allowlist), and Apple marks `sandbox-exec` DEPRECATED in its own man page | — | App Sandbox would need re-signed bundles for python/uv/venv: rejected | watch item: `sandbox-exec` deprecation is a standing risk on every seatbelt tier; re-test the battery after each OS update (the existing rule already covers it) |

## A — seatbelt-v1 + pf backstop

- pf runs in the kernel below the socket layer, so it holds even if the
  seatbelt profile failed to apply: this is the Linux cage's "proxy still
  denies" floor, and the only macOS equivalent short of a VM.
- pf can scope rules to the agent by user: `pf.conf(5)` supports the
  `user` filter qualifier — "This rule only applies to packets of sockets
  owned by the specified user", with the worked example
  `block out proto { tcp, udp } all` + `pass out ... user { <1000, dhartmei }`.
  Caveat from the same page: only TCP and UDP packets carry user/group
  association; other protocols ignore it (seatbelt E05 already denies
  raw-socket creation inside the cage).
- A2: `user` matching needs the caged processes to run under a uid the
  operator's own traffic does not use — the harness runs as uid 501 today,
  same as everything the operator does. A host-wide `block out` would break
  the operator's own network. So tier A bundles tier C: create a dedicated
  eval user (admin, once), run harness and server-side endpoints under it,
  and match pf rules on that uid.
- Root cost (MEASURED on this host): `/dev/pf` is `crw-------  root wheel`;
  `pfctl -s info` without root: "Permission denied". Installing, enabling,
  and even verifying the ruleset all need root. The battery for this tier
  must run its pf assertions under sudo (or a narrow sudoers line), which
  is a deliberate exception to the no-sudo install rule — the plan's v1
  decision text already anticipated exactly this ("pf becomes a documented
  optional step requiring admin").
- Receipts: pf rule `log` writes matching packets to `/var/log/pflog`
  (readable with `tcpdump -r`, root-owned); rule counters via `pfctl -s
  rules`. This gives a second deny record independent of the unified log.
- Persistence: a loaded ruleset does not survive reboot unless installed in
  `/etc/pf.conf` (system config change; out of scope here). So a session
  preflight for this tier must assert "anchor loaded, counters move" before
  serving — never serve on assumption.
- Do NOT confuse pf with the `--internal` leak below: the vmnet discussion
  (apple/container #719) reports pf rules do not filter vmnet-bridged
  traffic. pf scopes host-stack traffic; it does not police a VM's virtual
  switch.

## B — dual-seatbelt-v1 (cage the server too)

- Shape: render a second profile for `llama-server` from the same
  `cage/cage.sb` machinery: read-only grants (the model file's subpath,
  the binary's tree, system paths the loader maps), one `network-inbound`
  bind grant on `localhost:8080`, everything else default-deny, no
  outbound, no DNS, no exec of anything but itself if expressible.
- Why it is strong: attack class 6 (loader parser bug, CVE-precedented in
  THREAT-MODEL) currently lands on the open host. Under B the compromised
  loader sits in the same kernel sandbox family we already validated: no
  egress except the loopback endpoint, no writes, no setuid exec, no
  launchd.
- Measured today (see table row B): the exact pinned binary boots its
  `--version`/`--help` path with only `file-read*` and process grants.
  NOT yet measured: the full serve path under a profile — Metal needs
  mach/IOKit ports, mmap of the 18.4 GB file, accept() on the loopback
  listener. UNVERIFIED until its battery runs. That battery is the gate
  for this tier (deny-everything-else probes + a working preflight GET).
- Friction: zero sudo; the renderer already canonicalises paths and refuses
  placeholders. New rows in a 04-style battery, same evidence window.

## C — per-user login session

- What it adds: the Unix permission layer itself — same-uid isolation is
  why seatbelt is described as a same-user sandbox. A different uid means
  signals, debugging, and home-directory reads fail on permission grounds
  even if a profile never applied. TCC grants and the per-user launchd
  (gui/<uid>) domain are separate too.
- What it does NOT add: any network boundary (host stack shared), any
  kernel boundary. Alone it is weak; it is the enabler for A's `user`
  rules and for a cleaner B (server uid ≠ harness uid ≠ operator uid).
- Friction: creating a user needs admin (`sysadminctl` / System Settings
  unlock; CITED pattern: Apple provisioning exists only inside VMs for
  guests — on the host it is an admin operation). After creation everything
  runs user-level: `sudo -u` once, or a login/SSH session under that uid
  (Remote Login enable itself is admin). Data dir convention
  `~/.local/share/minimal-model-eval-mac/` must be group- or ACL-readable
  by the cage user (per-run decision, recorded in the tier manifest).

## D — agent-vm-v1: Apple `container` (Virtualization.framework VM per container)

- Identity: `container` runs each Linux container as its own lightweight
  VM via Virtualization.framework + vmnet + the open-source
  Containerization package; OCI images; "Each container has the isolation
  properties of a full VM" (CITED: README + technical-overview).
- Requirements (CITED: README): Apple silicon, macOS 26 or later. This
  host qualifies (27.2.1, MEASURED). Install: signed installer package,
  admin password once, files under `/usr/local`; then
  `container system start` runs the user-level service. No port of the
  tool exists pre-installed here (MEASURED: not present).
- Isolation gained: separate kernel (the v1 gap "not a VM boundary"
  closes for whatever runs inside), virtual network via vmnet, host
  filesystem invisible except explicit mounts (`--volume` bind = virtiofs;
  named volumes = ext4 block images; `--tmpfs` = guest RAM — CITED:
  volumes.md).
- Network shape for the twin: create one isolated internal network
  (`container network create --internal`, macOS 26 feature; networks are
  isolated from one another — CITED: networking.md); put the harness
  container on it only; put a dual-homed Squid container on internal +
  default (NAT) networks. That is the Linux posture restated: netns
  boundary + single egress proxy. This exact pattern is the maintainers'
  guidance (CITED: discussion #1170: host-only network + proxy container
  "dual homed"; also #719 and the third-party `cozy` toolkit that ships
  this cage on Apple container).
- Three named caveats, current at research time (all CITED, all upstream
  issues we would inherit):
  1. `--internal` egress hole: issue #2062 (open; fix PR #2509 pending) —
     on a host with `net.inet.ip.forwarding=1` and a broad pf NAT rule,
     hostOnly containers got full TCP egress by IP; the isolation test
     passed because only DNS (UDP) failed. Commenters narrowed it: on a
     clean setup (vmnet's own pf anchor only) the traffic dies unrouted —
     confirmed on macOS 27.3. This host currently measures
     `net.inet.ip.forwarding: 0` (MEASURED), but the battery for tier D
     MUST probe raw-IP TCP egress, not hostname curl — the lesson from
     #2062's broken test: DNS failure is not proof.
  2. Host gateway reachable: #719 — from an `--internal` network the vmnet
     gateway IP is routable, so any host service bound to `0.0.0.0` is
     reachable beside the proxy. Our server binds `127.0.0.1` only (the
     02 script sets `--host 127.0.0.1`), so the model endpoint stays
     unreachable from the guest; but this tier's battery must assert it
     (guest → 192.168.x.1:8080 must fail, and other host ports must be
     probed).
  3. No DNS on host-only networks (#1170): plan around it exactly like
     `cozy` does — client `--no-dns`, resolve-at-proxy by hostname.
     Our egress allowlist is one literal anyway (GLOSSARY "seatbelt-v1"
     twin rule): the address literal `localhost:8080` becomes the gateway
     literal, e.g. `192.168.<subnet>.1:8080` — and reaching that gateway
     is caveat 2, the one hole that is deliberate. Decide at design time
     whether the server also binds the vmnet host-gateway IP (then the
     harness-in-VM talks to it) while the operator's seatbelt-v1 runs keep
     loopback — the endpoint literal is a card-tuple member either way.
- Weight/serve placement: keep llama-server on the host, Metal, outside
  the VM; only harness+agent live in the VM. See "Weight cost" next.
- Runner-side cost: the harness (uv venv, mini-swe-agent 2.4.6, pytest,
  fixtures, workdir) must exist inside the Linux image. Build a pinned OCI
  image once (Dockerfile hashed into the tier manifest); mount the workdir
  read-write (virtiofs) and the fixtures read-only. Receipts change: the
  run window becomes guest-side nftables/log lines + the Squid access log
  (the true squid-access.log twin), exported to the evidence bundle.
- RAM/CPU: a VM reserves its guest RAM on the host (Virtualization
  framework; exact allocator behaviour UNVERIFIED). The 96 GB host absorbs
  a small guest: the server (≈21.3 GiB RSS measured, see below) stays
  outside; the harness guest needs ~4-8 GB (design choice, not measured).

## E — Lima / UTM / Docker Desktop (same class, skipped for cause)

- Lima (CITED: docs): user-level VMs; default vmType `vz` (macOS 13.5+)
  with `virtiofs` mounts; default networking is userspace (SLIRP/vzNAT) —
  rootful `socket_vmnet` is required only for vmnet shared/host/bridged
  networks ("socket_vmnet itself has to run as the root, in most cases").
  Lima 2.1+ experimentally supports macOS guests.
- UTM (CITED): GUI app over QEMU and Apple Virtualization.framework; fine
  for humans, not a scripted harness boundary for this repo.
- Docker Desktop (CITED: docs.docker.com mac-install + permission-requirements):
  engine runs in a Docker-managed Linux VM; default install needs no admin
  (4.88+: tools under `$HOME/.docker/bin`); license requires a paid
  subscription for professional use above 250 employees / $10M revenue.
  Owner rule (Apple-native first, license friction) → skip; D covers the
  need.
- None of E changes the analysis; they are the same VM tier with worse
  fit. If the owner ever wants one VM that also runs Linux-GPU-less llama
  for comparison numbers, Lima is the pick among E.

## F — what THIS OS actually ships for sandboxing (SDK-verified, not guessed)

- `sandbox-exec`: present and working on 27.2.1 (all seatbelt batteries),
  but Apple's own man page marks it "execute within a sandbox
  (DEPRECATED)" (page dated 2017) and points app developers to App Sandbox.
  Every seatbelt tier therefore carries a maintenance-risk flag: mitigate
  by re-running the 04 battery after every OS update (already the rule)
  and by keeping tier D as the path that does not depend on seatbelt.
- App Sandbox (CITED: developer docs): entitlement-based, for `.app`
  bundles; network client/server entitlements are Booleans — no port or
  address allowlist; there is a documented path to embed CLI tools in a
  sandboxed app, but re-signing the whole uv/python/venv tree and running
  agents out of an app bundle is a different product shape. Rejected as a
  tier for v1.5; noted for the v2 SwiftUI front end, where App Sandbox +
  Containerization inside the app is the Apple-shaped direction.
- Virtualization.framework 27.2 SDK (MEASURED headers): `VZMacGuestProvisioningOptions`
  — `API_AVAILABLE(macos(27.0))`, "requires guest macOS 27 or later" —
  creates the guest user, auto-login, and Remote Login (SSH) during first
  boot of a macOS VM, no Setup Assistant clicking (CITED also: Apple
  sample "Running macOS in a virtual machine on Apple silicon" + WWDC26
  session 224). This makes a scripted throwaway macOS-VM tier possible
  (run everything — server, harness, even the operator UI — in a
  disposable VM). Heavier than D (guest macOS 27 image, restore logic,
  ~2× RAM), and inside a macOS VM Metal IS available (VZ paravirtual
  GPU), so the server could follow the agent. Marked as a future option,
  not a v1.5 tier: it changes the runner host, not the cage.
- vmnet 27.2 SDK (MEASURED header `vmnet.h`): modes host ("unable to
  communicate with the outside network"), shared (NAT + host), bridged
  (physical NIC); macOS 26 C API adds named network objects with
  `disable_nat44 / disable_nat66 / disable_dhcp / disable_dns_proxy`
  knobs and port-forwarding rules — the machinery tier D stands on.

## Weight cost across the boundary (the 18.4 GB question)

Measured host baseline: the v1 serve (Caveling-2-Mini-Q4_K_M, `-c 16384`)
holds RSS 22,302,896 KB ≈ 21.3 GiB on the host (MEASURED `ps`, one read;
not disturbed otherwise).

- Tier A/B/C: weights and server stay exactly as v1 has them: one file on
  host APFS, `mmap`, Metal unified memory. Zero boundary crossing. The
  cage only narrows the harness's read grants (already does).
- Tier D recommended shape (server on host, harness in VM): weights NEVER
  cross the boundary — the VM only carries HTTP tokens over the virtual
  NIC. Weight access keeps the v1 performance profile unchanged; the
  boundary costs one extra network hop (loopback → vmnet gateway), latency
  small for one POST per step (magnitude UNVERIFIED until the spike).
- Tier D wrong shape (server inside the Linux VM): two hard costs.
  (1) GPU: llama.cpp's Metal backend is enabled only on APPLE builds
  (`ggml/CMakeLists.txt`: `if (APPLE) GGML_METAL_DEFAULT ON ... else
  OFF`; CITED) — a Linux guest on Apple silicon has no Metal; the server
  would run CPU-only, and a different loader build makes the card a
  DIFFERENT card (tuple rule: loader version/runner identity), so the
  numbers stop comparing to the v1 baseline and to the Linux twin's
  served path. (2) Weights cross a filesystem boundary: `--volume` virtiofs
  (host mmap visible in guest — cache mode default `on` per apple/container
  Filesystem.swift notes), or an ext4 named volume (virtio-blk) needing a
  one-time 18.4 GB copy, or the guest reading over HTTP. Throughput impact
  of each on this host: UNVERIFIED (no VM installed today; a measurement
  belongs in the tier-D battery spike, with a `sha256` match before/after
  the boundary). Do not put the server in the VM for card measurements.
  The 18.4 GB copy variant also trips the operator's tier admission
  criterion "no weight double-copy" (docs/cage-tier-interface.md §3):
  disqualified for card runs by that rule alone.
- Future macOS-VM tier: Metal works inside (paravirtualized), weights
  shared via virtiofs `VZVirtioFileSystemDeviceConfiguration` (macOS 12+
  header, `macOSGuestAutomountTag` 13+; MEASURED headers) — cost UNVERIFIED.

Status of the DECISIONS item 12 condition ("research measures Apple
Container reads the pinned weights across the VM boundary and serves with
acceptable overhead"): this card's constraints (read-only probes, no
installs; nothing VM-capable is installed on this host — MEASURED) make
that exact measurement impossible here. What the research establishes
instead: the condition is satisfiable WITHOUT any weights crossing the
boundary — the recommended tier-D shape keeps the server (and its weights)
on the host, so no double-copy and no virtiofs throughput risk exists by
construction, and the host serving path stays byte-identical to v1 (Metal,
mmap; RSS 21.3 GiB baseline measured). The open quantity is then only the
VM harness's own costs (image build, guest RAM, one extra network hop per
step) plus the tier battery's isolation rows. The live in-VM numbers belong
in the implementation spike (install `container` from the official pkg with
operator consent, then its battery). Apple Container is NOT disqualified by
this research; its condition converts into a pre-serve battery record,
which is exactly how docs/cage-tier-interface.md §3 already treats it
(provisional tier, fails closed until measured).

## Runner interface: making the tier selectable without touching gates or harness

The card tuple already contains "cage tier" (GLOSSARY, binding: changing it
makes a different card, not a re-measurement). So selectability is plumbing
around the existing tuple, and per-tier batteries are the gate.

The BINDING design is `docs/cage-tier-interface.md` (on main): the allowed
tier set is a compiled list in `scripts/cage-mac.sh`, not a user-editable
config; a `cage-tier-battery` catalog record (tied to the OS build) must
exist and the tier battery must re-run before every serve; `CAGE_TIER`
defaults to `seatbelt-v1`; unknown or unvalidated tiers refuse fail-closed.
That spec makes the hard rule "never serve behind an unvalidated cage"
mechanical. This research section keeps only what the spec does not fix:
what each tier's battery must contain, and the receipts adapter.

1. Per-tier battery content (the spec names the record, not the rows):
   seatbelt-v1 → existing 04-mac-probes (26 rows, PASS history);
   dual-seatbelt (server-caged variant) → 04 rows + a server-profile
   battery (bind-only on the endpoint, no writes, no outbound, preflight
   GET still succeeds — the serve-path measurement owed per section B);
   seatbelt-v1+pf → 04 rows + pf assertions under sudo (anchor loaded,
   raw-IP egress DENIED for the cage uid, loopback allowlist works, pflog
   line present); agent-vm (`apple-container-v1`) → guest-side battery:
   raw-IP TCP egress probe (the #2062 lesson: never test isolation by
   hostname — DNS failure is not proof), DNS dead on the internal net,
   host-gateway port probes per caveat 2, proxy allow round-trip, canary
   contact visible in the Squid log, plus the weights/serving measurement
   DECISIONS item 12 makes the tier admission condition.
2. Receipts adapter: the evidence bundle keeps its shape; only the stream
   changes (`evidence-mac.sh` already isolates capture; guest logs and the
   Squid access log land in the same `deny-window.log` slot with the tier
   named in `meta.json`).
3. Endpoint literal: stays a per-tier recorded value (the interface spec
   carries it; for the VM tier it becomes the vmnet gateway address, see
   caveat 2 — an address change is an egress-implementation tuple change,
   hence its own card row).
4. Untouched by all of this: gates 1b/1c (file content), harness pin,
   fixtures, verdict axes.

## Linux-twin comparability (netns + proxy, restated)

| Linux v1 spike | macOS twin, tier D (agent-vm-v1) | maps? |
|---|---|---|
| podman container (shared Linux kernel, namespaces) | full Linux VM (own kernel; hypervisor boundary) | posture: yes; mechanism stronger than Linux (D has no shared-kernel escape with the container) |
| `--internal` netns, no route | vmnet host-only network, no NAT | yes, but only after #2509-style fix or a battery-proven raw-IP deny (caveat 1) |
| Squid dual-homed, one-host allowlist | Squid container dual-homed (internal + default) — maintainers' own recipe (#1170) | yes |
| squid access.log per-request receipt | same Squid log from the guest (plus pflog on A) | yes |
| loader in its own container, pinned binary | loader on host outside the VM (Metal requirement) | NO — never maps cleanly: the VM tier keeps the loader OUT of the same boundary; pair it with tier B's caged-server profile to cover class 6 as best macOS allows |
| `--host`-network degrade floor (proxy denies anyway) | A's pf floor (uid rule) or D's no-route floor | yes |
| per-run pid attribution | same unified-log + pid-tree rule (seatbelt tiers) or guest logs (D) | different mechanism, same evidence shape |

Never maps, stated honestly:

- Seatbelt is one kernel layer (same uid, same XNU): tiers A/B/C cannot
  reach container-grade isolation no matter how the profile is written;
  only D-class VMs change that.
- Mach services have no netns analogue: the seatbelt profile can deny
  mach-lookup (it does, by default) but there is no per-session mach
  namespace like a container's network namespace.
- The loader binary is a Darwin/Metal build: even tier D's guest runs a
  different serving stack if the server moves inside; keep it on the host
  and compare the AGENT side, which is what the twin measures.

## Sources (all fetched or read on 2026-12-01)

Local, primary (MEASURED / read on host):
- `/usr/share/man/man1/sandbox-exec.1` — "(DEPRECATED)", pointer to App
  Sandbox Design Guide.
- `/usr/share/man/man5/pf.conf.5` — `user`/`group` filter qualifiers +
  example; `log` keyword; TCP/UDP-only caveat.
- `/dev/pf` permissions (`crw------- root wheel`); `pfctl -s info` EACCES
  as uid 501; `sysctl net.inet.ip.forwarding` = 0; `ps` RSS of the live
  llama-server; `llama-server --version`/`--help` under
  sandbox-exec minimal profiles (rc=0).
- `MacOSX27.2.sdk/.../Virtualization.framework/Headers/` —
  `VZMacGuestProvisioningOptions.h` (`API_AVAILABLE(macos(27.0))`, guest
  macOS 27 note), `VZMacOSVirtualMachineStartOptions.h`,
  `VZVirtioFileSystemDeviceConfiguration.h` (macOS 12+),
  `vmnet.framework/Headers/vmnet.h` (modes; macos(26.0) network API).

Web, primary:
- https://github.com/apple/container/ — README (Apple silicon, macOS 26+,
  .pkg install to /usr/local with admin password, `container system start`).
- https://github.com/apple/container/blob/main/docs/technical-overview.md —
  per-container VMs, Virtualization+vmnet integration.
- https://github.com/apple/container/blob/main/docs/volumes.md — bind =
  virtiofs; named volumes ext4 (sparse, 512 GiB default); tmpfs.
- https://github.com/apple/container/blob/main/docs/networking.md —
  default vmnet network; isolated networks (macOS 26+); `--publish`.
- https://github.com/apple/container/blob/main/docs/host-integration.md —
  host-service access needs `sudo container system dns create ...
  --localhost ...`; "Due to macOS security constraints around packet
  filter rules, this feature has limited functionality".
- https://github.com/apple/container/discussions/1170 — maintainer recipe:
  `--internal` host-only network + dual-homed proxy; "DNS resolution
  doesn't work in a host only network".
- https://github.com/apple/container/issues/2062 — `--internal` TCP egress
  leak + narrowing (clean setup drops unrouted; broad NAT rule enables
  egress); fix PR #2509 open; test lesson: assert raw IP, not hostname.
- https://github.com/apple/container/issues/719 — host gateway reachable
  from `--internal`; pf does not filter vmnet-bridged traffic.
- https://lima-vm.io/docs/config/mount/ and https://lima-vm.io/docs/faq/ —
  vz+virtiofs defaults; macOS guests experimental (2.1).
- https://github.com/lima-vm/socket_vmnet/blob/master/README.md — vmnet
  helper "has to run as the root, in most cases"; QEMU-builtin vmnet needs
  rootful QEMU.
- https://docs.docker.com/desktop/setup/install/mac-install/ and
  .../mac-permission-requirements/ — VM boundary, no-admin default (4.88+),
  commercial license thresholds.
- https://developer.apple.com/documentation/virtualization/vzmacguestprovisioningoptions ,
  https://developer.apple.com/documentation/virtualization/running-macos-in-a-virtual-machine-on-apple-silicon.md ,
  https://developer.apple.com/videos/play/wwdc2026/224/ — scripted macOS
  guest provisioning (user, auto-login, SSH).
- https://developer.apple.com/documentation/security/app-sandbox — boolean
  network entitlements; CLI-tool embedding path.
- https://github.com/ggml-org/llama.cpp/blob/HEAD/docs/build.md and
  `ggml/CMakeLists.txt` — Metal default ON only on APPLE builds.
- https://github.com/nushell-prophet/cozy — third-party, but documents the
  identical apple/container+Squid cage pattern and its verification rows
  (`egress:` rows require a canary refusal AND no route beside the proxy);
  secondary evidence only.

Not installed on this host today (MEASURED): container, lima, docker,
orbstack, utm, colima — so no live VM/throughput measurements exist;
tier D's numbers are design claims plus upstream quotes, marked as such.
