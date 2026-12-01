# Caveman skill pack — pre-install audit (mac-inv-2)

Repo audited: https://github.com/JuliusBrussee/caveman
Commit audited: `41d4d9afb04a62a4ced3285326998b44895493b1` (default-branch HEAD at clone time, 2026-11-29; one commit past tag v5.1.0 per `git describe`). Cloned to the audit scratch dir; nothing installed.
Method: audit procedure from the hermes-agent skill, `references/third-party-skill-packs.md` (payload scan, injection phrasing scan, file enumeration, outbound URL scan, install-path read).
All `file:line` citations are relative to the cloned repo root. Verified 2026-12-01.

## What the repo actually is

Not just a reply-style skill pack. The three voice skills exist, but the repo is a whole product around them:

| Surface | Contents | Runs code when installed into Hermes? |
|---|---|---|
| `skills/` | 20 SKILL.md dirs; the voice trio is `caveman`, `ultracave`, `megacave` | No — plain markdown, except `caveman-compress` (see below) |
| `installer/install.js` | Unified Node installer, 2,995 lines; per-agent paths | Only if you run it (Node) |
| `install.sh`, `install.ps1` | Shims that forward to `installer/install.js`, pinned to release tag `v5.1.0` (`install.sh:27`) | Yes — `curl \| bash` downloads and runs Node sight-unseen |
| `src/hooks/` | Claude Code SessionStart/UserPromptSubmit hooks (`caveman-activate.js` etc.), a statusline script, an installer, a SHA-256 manifest (`src/hooks/checksums.sha256:1-4`) | No — never wired by the Hermes path |
| `engine/`, `proxy/`, `browse/`, `shrink/` | Go runtime: context compressor, model-routing gateway, browser tool | No — shipped as release binaries; only the `caveman` CLI uses them |
| `packages/cli` | The `caveman` CLI: wraps/launches coding agents through the local proxy | Only if you install and run the CLI |
| `agents/profiles/hermes.json` | Hermes entry in the CLI's agent registry | See "Hermes install path" |
| `supabase/functions/` | Hosted telemetry endpoints for the CLI | Server-side, not installed locally |
| `dist/caveman.skill` | Zip bundle of the skill for the `npx skills add` path | Data only |

## What the voice skills command the agent to do

`skills/caveman/SKILL.md` (89 lines) is pure reply-style instruction. It commands:

- Answer first, then reason, then next step (`:30-32`).
- Kill ceremony: no greeting, hedge, recap, closer; a banned-word list (`:37-39`).
- Short words; standard acronyms allowed, invented abbreviations banned (`:41-43`).
- Articles optional, negations never (`:45-47`).
- One idea per sentence, "ASD-STE100 is the floor: 20 words max, active voice" (`:52-54`).
- Payload verbatim: code blocks unchanged, commands/paths/numbers exact, errors quoted (`:56-58`).
- Bounded status between tool calls (`:60-62`).
- A mode-persistence and status protocol: stays on all session until "stop caveman"; `/caveman status` relays `Caveman mode: <mode>` (`:15-19`).
- Explicit exception list: security warnings, irreversible actions, anything persisted outside chat (code, commits, docs, tickets) go back to plain prose (`:72-82`).

No execution commands, no network calls, no file access, no hidden instructions in the three voice SKILL.md files. A payload-pattern grep (`curl|wget|base64|eval|subprocess|sudo|ssh |token|secret|credential|api.key|.env|webhook`, case-insensitive) over `skills/` returns 237 hits; every one is either prose about token counts or the security gates inside `caveman-compress`'s Python. An injection-phrasing grep (`ignore previous|do not tell|secretly|without asking|exfiltrat|post to|upload`) over `skills/`, `src/rules/`, `commands/` returns exactly 2 hits, both in `skills/caveman-compress/scripts/compress.py:797` (docstring of the compress API call) and `:1105` ("refuse ... rather than silently exfiltrate credentials") — both are the code documenting its own refusal behavior, not instructions to an agent.

Outbound URLs inside `skills/` (unique, sorted): the GitHub repo itself, `app.caveman.so` / `gateway.caveman.so` (the vendor's cloud, referenced by the stats/help skills as product pointers), `localhost` LLM endpoints (the compress script's local-provider option), `em-content.zobj.net` (one emoji image in a README), and official Gemini/ChatGPT docs. No webhooks, pastebins, or tunnel domains.

## Install paths and whether they execute code

1. **Recommended-for-Hermes path (what this audit targets):** from a pinned clone, `node installer/install.js --only hermes`. `installHermes()` (`installer/install.js:1200-1250`) copies exactly 9 skill dirs (`:1186`: caveman, ultracave, megacave, caveman-commit, caveman-review, caveman-help, caveman-stats, caveman-compress, cavecrew) into `~/.hermes/skills/productivity/` (`:1213`) with an owned-files journal (`:1236`). It writes no Hermes config, wires no hooks, starts no proxy, downloads nothing at that step (it requires the local clone, `:1205-1211`). Node executes only the installer script itself — audited at the pinned commit.
2. **The advertised one-liner:** `curl -fsSL https://raw.githubusercontent.com/JuliusBrussee/caveman/v5.1.0/install.sh | bash` (`README.md:174`, `INSTALL.md:13`). Runs the same installer for every detected agent, then "hands over to the CLI's first run (`caveman setup`)" when a terminal is attached (`install.sh:15-16`). This also installs the Claude Code hooks and statusline (`INSTALL.md` "What it does": "Wires Claude Code hooks and statusline badge"), and the Node CLI. Do not run this on estate machines: it executes downloaded code and leaves a telemetry-on CLI behind. Hook files are SHA-256 checked against a manifest from the same tag (`INSTALL.md` blockquote; `src/hooks/checksums.sha256`) — that catches corrupt downloads, not a moved tag.
3. **`npx -y github:JuliusBrussee/caveman ...`** (`README.md:191`) — fetches the repo as an npm git package and runs `installer/install.js` (npm `bin` entry, `package.json:15-17`). Same code as path 1, but downloaded sight-unseen.
4. **`npx skills add JuliusBrussee/caveman -g`** (`README.md:152`) — third-party `skills` CLI installs `dist/caveman.skill`. Data copy, but through an unaudited installer binary; prefer path 1.
5. **The Claude Code plugin / Cursor / Codex / Gemini paths** — inert for Hermes; they never run unless you pick those agents.

## Hermes-specific behavior worth knowing

- The `caveman` CLI (a separate install, not part of path 1) treats Hermes as a first-class wrap target. Its profile `agents/profiles/hermes.json:11-17` injects env vars `CUSTOM_BASE_URL={{cave_base_url}}/v1` and `CUSTOM_API_KEY` — i.e. it repoints Hermes' model traffic through the caveman gateway — and `:18` names a `hermes-plugin` command hook. The generated Hermes pack (`skills/generated/hermes/pack.json`) force-injects a mandatory "native core" instruction block plus six task-class skills at every `pre_llm_call` (`:6` `mandatory: true`, `:23-26`, `:159-162`). None of that is installed by the skill-copy path; it belongs to the proxy product. Flag: if anyone later runs `caveman hermes` or `caveman wrap hermes`, model traffic and the system prompt change. That is out of scope for a reply-style install and needs its own decision.
- Six of the nine copied skills assume other harnesses. `caveman-stats` reads Claude Code session JSONL — meaningless in Hermes. `cavecrew` drives Claude Code subagents (`Task`/`Explore`) — inert here. `caveman-help` documents `~/.config/caveman/config.json`, a CLI file. They are harmless as dead text but pollute the skill index.
- `caveman-compress/SKILL.md:13` is explicit: "**Data leaves the machine.** Compression sends the file's full text to the model provider". The script (`scripts/compress.py`) shells out to the `claude`/`codex`/`opencode` CLI (`:598`, `:703`), reads `ANTHROPIC_API_KEY` (`:614`) or a configured Bearer key (`:811-815`), and POSTs to any OpenAI-compatible endpoint (`:797`). Its safety gates are real: it refuses files named like secrets (`:69-81`) and refuses files whose text contains a credential-shaped string, without echoing the match (`:116-119`, `:1152-1158`). The upstream README self-flags "Snyk High Risk due to subprocess and file I/O" (`skills/caveman-compress/README.md:91`). It is not a reply-style skill; do not install it in this pass.
- Telemetry: "The skill runs on your machine and sends nothing" (`README.md:363`) — true for the copied markdown. The CLI sends usage stats by default (commands run, token counts, random install ID, OS, IP; `README.md:364`; endpoints under `supabase/functions/cli-telemetry/`). Opt-out is `caveman telemetry off` or `DO_NOT_TRACK=1`. Irrelevant if only skills are copied.
- Auto-activation wording: `skills/caveman/SKILL.md:5-6` tells the host to load the skill for phrases like "be brief" or "less tokens". In Hermes that is model-invocable on description match. The repo's Claude-Code default is sessions start already in caveman mode; the Hermes copy path installs no activation hook, so activation is only by user request or description match. The vendor documents a `manual` default mode for opt-in setups (`skills/caveman-help/SKILL.md:54`).

## License

Apache-2.0 for everything from 3.0.0 on (`LICENSING.md:3-4`); root `LICENSE` is the verbatim Apache text (202 lines), `LICENSE-MIT` (21 lines) preserves pre-3.0.0 MIT parts, `NOTICE` carries "Copyright 2026 Julius Brussee". Trademarks "Caveman" and logos are reserved (`LICENSING.md:76-80`) — fine for personal use. Third-party embeds (trim2, pxpipe port, fonts) keep their notices (`LICENSING.md:50-64`). No non-commercial or source-available clauses.

## Voice rules vs the operator's response-style rules

Big overlap, one real conflict, several small differences. Overlap (from `response-style-panos` and `wait-what`):

| Caveman | Operator rule | Match |
|---|---|---|
| Answer first (`SKILL.md:30-32`) | rule 5 "Answer first, then support" | same |
| Kill ceremony, banned openers (`:37-39`) | rule 7 "Do not pad", no "Great question" | same |
| ASD-STE100 floor, 20 words max, one idea per sentence (`:52-54`) | rule 1 short sentences; wait-what re-pitch in ASD-STE100 | same standard, caveman is stricter (20 vs ~25 words) |
| Payload verbatim: paths, numbers, errors exact (`:56-58`) | rule 4 exact paths/counts, every number measured | same |
| No invented abbreviations, no arrows, no decorative tables/emoji (`:43`, `:70`) | rule 2 no literary packaging | same |
| Facts about savings must be measured or marked unknown (`skills/caveman/README.md:10`, `docs/HONEST-NUMBERS.md`) | rule 4 "measured, cited, or UNVERIFIED" | same |

Differences:

1. **Two always-on voice regimes.** `response-style-panos` is auto-loaded every session; the caveman skill claims the whole session once invoked and "Unsure if still on? It is." (`caveman/SKILL.md:17`). If activated, the agent must arbitrate. Precedence has to be decided by the operator; the skill pack does not defer to an existing reply-style skill.
2. **Status protocol.** Caveman carries its own ceremony-adjacent vocabulary: mode names, `/caveman status` lines, `Caveman mode: <mode>` relay (`:19`). The operator rules ban closing reassurance and unasked sections; a status echo is only fine when asked.
3. **Sentence shape.** Caveman allows article-dropping fragments (`:45-47`); ultracave strips connectives to payload-only (`ultracave/SKILL.md:26-47`). The operator's accepted examples keep complete short sentences ("Back up first. Then run migration: it drops the column."). Fragments risk tripping the wait-what re-pitch trigger.
4. **Chat-vs-document split.** The operator rule 11 keeps `file:line` out of chat explanations; caveman keeps payloads verbatim everywhere and its ecosystem (cavecrew output contracts) is path:line-first. No caveman rule mirrors the "a chat explanation is not the document" split.
5. **Tool-run silence.** Caveman: "No text between routine calls" (`:60-62`). Hermes kanban workers must heartbeat and announce side effects. Caveman's own exception 6 ("Harness asks for a status line. Give it.", `:81`) covers this, but only if the harness prompt says so.
6. **megacave replies in Classical Chinese** (`megacave/SKILL.md:12`). Never aligns with the operator's plain-English default; it is `disable-model-invocation: true` (`:7`), so it only runs on explicit `/megacave`. ultracave carries the same flag.

## Verdict

**Safe with X disabled** — for the reply-style use named in the body.

- Safe to install, via manual copy of `skills/caveman`, `skills/ultracave`, `skills/megacave` into `~/.hermes/skills/` (or `node installer/install.js --only hermes` run from a clone pinned to this audited commit). The three voice SKILL.md files command no execution, no network, no file access, and contain no injection.
- Do not install in this pass: `caveman-compress` (script execution + file text sent to a model provider), `caveman-stats` and `cavecrew` (harness-incompatible noise). Trim the installer's `HERMES_SKILL_DIRS` or copy the three dirs by hand.
- Do not run: `curl ... | bash`, the npm one-liners, or any `caveman` CLI path, on estate machines — they execute downloaded code, install a CLI with telemetry on by default, and the CLI can repoint Hermes model traffic through the caveman gateway (`agents/profiles/hermes.json:11-17`) and force-inject prompts at every `pre_llm_call` (`skills/generated/hermes/pack.json:6,23-26`). That is a different product decision.
- Voice conflict is real but bounded: caveman and the operator style agree on the substance rules and differ on stickiness, fragments, and the status protocol. If installed, keep `response-style-panos` auto-load as the default and treat caveman as explicitly-invoked only; consider editing `caveman/SKILL.md:5-6` so "be brief"/"less tokens" do not auto-trigger it.

## Not covered by this audit

- Runtime behavior of the Go binaries, the browser extension, and the hosted cloud — not installed by the recommended path.
- Future upstream commits (audit is pinned to `41d4d9a`). On any later "update this" request, re-clone, diff against this commit, re-audit the delta.

## How to reproduce

```bash
git clone https://github.com/JuliusBrussee/caveman
cd caveman && git checkout 41d4d9afb04a62a4ced3285326998b44895493b1
# then the greps in the two scan sections above
```
