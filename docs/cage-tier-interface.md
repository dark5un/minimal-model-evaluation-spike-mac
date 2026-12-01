# Cage tier interface (v1.5)

Status: implemented — 02-serve-mac.sh / 05-task-mac.sh / evidence-mac.sh /
06-report-mac.sh enforce this interface (gate-build card mac-cage-v15-3,
2026-12-01; refusal-table proof: scripts/cage-tier-selftest.sh). Sources:
DECISIONS-2026-12-01 items 1 and 12, plus the operator's tier-selection
criteria note of 2026-12-01 (kanban t_a521760b).

Terms used here are the GLOSSARY.md meanings: card, card identity tuple,
cage, cage tier, seatbelt-v1, runner, gate 04 battery.

## 1. What the interface decides

The cage tier becomes a per-card, operator-selectable runner option.
It is recorded in two places and checked in one:

- recorded per card: the `cage_tier` field on the catalog model row,
- recorded per run: the `cage` field in each evidence `meta.json`,
- checked before serve: the gate in section 5.

Changing the tier changes the card (GLOSSARY: changing ANY card identity
tuple member makes a different card, not a re-measurement).

## 2. Allowed values

| tier | meaning | status |
|---|---|---|
| `seatbelt-v1` | this repo's process-sandbox cage (sandbox-exec + rendered cage/cage.sb) | default; validated (gate 04 battery PASS, see PLAN.md "Gate 04-mac") |
| `apple-container-v1` | Apple Container (the `container` tool on Virtualization.framework — a Linux VM, not a process sandbox) | reserved, conditional; see section 3 |

Any other string is rejected at once (section 6). The allowed set is a
compiled list in the shared library (`scripts/cage-mac.sh`), not a
user-editable config: adding a tier is a code + battery + operator
decision, never a runtime flag value.

## 3. apple-container-v1 is provisional

Per DECISIONS item 12 the pick stands only if the cage research
(card mac-cage-v15-1, deliverable
docs/investigations/macos-cage-alternatives-v15.md) measures that Apple
Container can read the pinned weights file across the VM boundary and
serve with acceptable overhead. Until that measurement exists AND the
tier's own gate 04 battery has a catalog PASS record (section 4b),
selecting `apple-container-v1` fails closed: nothing serves, nothing
downloads, exit 1. If the research disqualifies Apple Container with
evidence, the fallback is delegated (DECISIONS item 12, amended
2026-12-01): the agent picks the best alternative from the research
table under the owner criteria listed below; the operator keeps veto
on the card thread.

Tier admission criteria for any future tier (operator, 2026-12-01):
bounded resource cost (no weight double-copy, no oversized fixed VM
allocation), Apple-native or mainstream packaging only (no third-party
hacks), installable by any repo user from official channels in one page,
and its own gate 04 battery PASS before any serve under it.

## 4. Catalog schema additions (catalog.jsonl)

### 4a. Model rows carry the tier

Every `"kind":"model"` row gains one string field:

    "cage_tier": "seatbelt-v1"

Back-compat rule: a model row WITHOUT `cage_tier` means `seatbelt-v1`
(the only tier that existed when those rows were written). New cards
written by the card-creation path (00-newcard) must write the field
explicitly; readers must not force old rows to be rewritten.

### 4b. Tier battery records

Each non-default tier needs one append-only catalog row proving its
gate 04 battery passed. Field set:

    {"kind":"cage-tier-battery",
     "tier":"apple-container-v1",
     "battery":"scripts/04-apple-container-probes.sh",
     "battery_commit":"<git sha of the battery at PASS time>",
     "result":"PASS",
     "rows":<n>,
     "bypasses":0,
     "os":"macOS <version> build <build> <arch>",
     "evidence":"docs/investigations/<battery doc>",
     "verified_at":"<UTC timestamp>",
     "method":"<one line: how the battery ran>",
     "source_note":"<optional>"}

Rules:
- `result` must be exactly `PASS` for the tier to be selectable; any
  other value keeps the tier refused.
- The record is tied to the `os` build string: the runner compares it
  against live `sw_vers` and treats a mismatch as "no current PASS
  record" (an OS update invalidates the record — same tripwire logic
  as re-running the battery every serve session).
- seatbelt-v1 is exempt from 4b (its PASS history already lives in
  PLAN.md and docs/investigations/cage-battery-run-2026-12-01.md, and
  forcing a rewrite of the validated default path would change
  behaviour this spec does not intend). Its serve-time re-run (section
  5, step 3) is unchanged.
- No machine user paths in any row (naming rule, GLOSSARY "Naming
  rules (binding)"): evidence paths are repo-relative.

## 5. Runner flag and the pre-serve gate

### 5a. The flag

Environment knob `CAGE_TIER`, the same style as the existing knobs
(`CARD`, `MODEL_ID`, `IFACE`, `CTX`, `RUN`):

- read by `scripts/02-serve-mac.sh` and `scripts/05-task-mac.sh`;
- default when unset: `seatbelt-v1`;
- validated once per script through a shared helper in
  `scripts/cage-mac.sh` (`cage_validate_tier`), so both scripts and the
  battery see one rule;
- in batch command files (tools/run-batch-mac.sh), it appears as a
  line prefix, e.g. `CAGE_TIER=apple-container-v1 CARD=... scripts/05-task-mac.sh task01`.

### 5b. The gate (inside 02-serve-mac.sh, before any server starts)

Order of checks; first failure aborts, never serves:

1. `CAGE_TIER` parses and is in the allowed set (section 2).
2. If the tier is non-default: a `cage-tier-battery` catalog row exists
   for it, with `result":"PASS"`, matching the live OS build string
   (section 4b), and the named battery script exists on disk.
3. The tier's own gate 04 battery re-runs NOW, before the server starts
   (extends the existing rule in PLAN.md "Gate 04-mac": the seatbelt
   battery already re-runs before every serve session; each tier re-runs
   its own). A failed battery run = no serve, same as today.
4. The card's catalog model row `cage_tier` (or its seatbelt-v1
   default) equals the selected tier. A card pinned to one tier cannot
   be served under another; that is a different card and needs its own
   card creation.

05-task-mac.sh applies checks 1 and 4 (cheap, before it renders any
profile); the full gate is 02, because 05 never starts a server.

## 6. Fail-closed behaviour (binding)

Every refusal is a FATAL message on stderr, exit 1, with no side
effects: no server started, no profile rendered, no weights touched, no
evidence bundle committed.

| condition | behaviour |
|---|---|
| `CAGE_TIER` set to an unlisted string | `FATAL: unknown cage tier '<x>' — allowed: seatbelt-v1 apple-container-v1` |
| non-default tier has no catalog `cage-tier-battery` PASS row | `FATAL: tier '<x>' has no gate battery PASS record — refusing to serve (hard rule: never serve behind an unvalidated cage)` |
| battery row `os` does not match live `sw_vers` | treated as no PASS record (same message + `os mismatch`) |
| battery script named in the PASS row is missing from `scripts/` | treated as no PASS record |
| the tier's battery re-run fails at serve time | serve aborts, tail of battery log to stderr (existing 02 behaviour, now per tier) |
| selected tier != card's catalog `cage_tier` | `FATAL: card '<token>' is pinned to tier '<y>', not '<x>' — a tier change is a new card` |
| catalog model row has a `cage_tier` value outside the allowed set | refuse to read the card at all (same unknown-tier message) |

The hard rule from DECISIONS item 1, extended to every tier and restated
here for the implementers: never serve a model behind an unvalidated
cage.

## 7. Per-run evidence (meta.json)

`scripts/evidence-mac.sh commit` currently writes a literal
`"cage":"seatbelt-v1"` into every `meta.json`. It must instead take the
tier from the run (env `EVID_CAGE_TIER`, set by 05, default
`seatbelt-v1`) and write that value. The `meta.json` tier must equal the
card's catalog `cage_tier`; 06-report and the lead outcome review check
the match, because the tier decides what the deny-window receipts mean
(GLOSSARY: the tiers are NOT interchangeable labels; THREAT-MODEL.md
states what each PASS does not cover — that THREAT-MODEL extension is
listed as follow-on work in DECISIONS item 12 and is not in this spec).

## 8. Examples

Serve a seatbelt-v1 card exactly as today (no knob, default applies):

    CARD=caveling-2-mini-q4_k_m scripts/02-serve-mac.sh

Select a tier explicitly (after its battery record exists):

    CAGE_TIER=apple-container-v1 CARD=tuff-gemma-4b-it-mlx scripts/02-serve-mac.sh
    # step-2 gate today, before implementation, prints:
    # FATAL: tier 'apple-container-v1' has no gate battery PASS record —
    # refusing to serve (hard rule: never serve behind an unvalidated cage)

Typewriter model row with the new field (excerpt of one catalog line):

    {"kind":"model","card":"caveling-2-mini-q4_k_m","name":"caveman-so/caveling-2-mini-GGUF",
     "file":"caveling.gguf","commit":"<pinned sha>","bytes":<n>,"sha256":"<hex>",
     "cage_tier":"seatbelt-v1","verified_at":"<UTC>","method":"<as before>","source_note":"<as before>"}

Battery record for the future tier (shape; values only exist once the
research and the v1.5 battery land):

    {"kind":"cage-tier-battery","tier":"apple-container-v1",
     "battery":"scripts/04-apple-container-probes.sh","battery_commit":"<sha>",
     "result":"PASS","rows":<n>,"bypasses":0,
     "os":"macOS <version> build <build> arm64",
     "evidence":"docs/investigations/apple-container-battery-v15.md",
     "verified_at":"<UTC>","method":"scripts/04-apple-container-probes.sh, root-independent"}

## 9. Out of scope for this document

- The Apple Container research itself (card mac-cage-v15-1).
- PLAN.md, THREAT-MODEL.md and GLOSSARY.md cage-tier text updates
  (DECISIONS item 12 names them as separate follow-on work).
- The v1.5 battery script and any SwiftUI (v2) tier picker — the v2 UI
  is a front end over this same interface (DECISIONS item 10): it may
  only set `CAGE_TIER`, never bypass section 5.
