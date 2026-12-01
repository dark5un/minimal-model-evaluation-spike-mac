#!/usr/bin/env python3
"""effort-overlay-mac.py — build a mini-swe-agent overlay config that appends the
vendor's reasoning-effort line to the ACTIVE system message (card mac-run-1).

Vendor rule (docs/investigations/target-caveling-2-mini-2026-12-01.md): the
Inkling-2/Caveling-2 effort control lives in the SYSTEM message:
`Thinking effort level: <value>` (0.99 = xhigh, 0.2 = low). The same doc
records that the GGUF cards additionally use a `reasoning_effort` request
extra-body param — the overlay sets BOTH (server accepts it; b12833
libllama-common carries the reasoning_effort protocol strings).

This script re-loads the exact config chain scripts/05-task-mac.sh will pass
(the pinned package's own loader + merge semantics), takes the effective
agent.system_template, appends the effort line, and writes an overlay yaml
that 05 passes LAST on the -c chain, so it overrides ONLY agent.system_template.
Empty EFFORT never invokes this script: the chain stays byte-identical to the
Linux twin shape. No invented machinery: the text lives where the vendor puts
it (system message) and the template is the package's own, never retyped.

usage: effort-overlay-mac.py <effort-value> <out.yaml> <cfg-name-or-path>...
"""
import sys

import yaml

from minisweagent.config import get_config_from_spec
from minisweagent.utils.serialize import recursive_merge


def main() -> int:
    if len(sys.argv) < 4:
        print("usage: effort-overlay-mac.py <effort> <out.yaml> <cfg>...", file=sys.stderr)
        return 2
    effort, out = sys.argv[1], sys.argv[2]
    cfg: dict = {}
    for spec in sys.argv[3:]:
        cfg = recursive_merge(cfg, get_config_from_spec(spec))
    tpl = (cfg.get("agent") or {}).get("system_template")
    if not isinstance(tpl, str) or not tpl.strip():
        print("effort-overlay: no agent.system_template in the config chain — refusing (fail-closed)",
              file=sys.stderr)
        return 1
    tpl2 = tpl.rstrip("\n") + f"\n\nThinking effort level: {effort}\n"
    overlay = {
        "agent": {"system_template": tpl2},
        "model": {"model_kwargs": {"extra_body": {"reasoning_effort": float(effort)}}},
    }
    with open(out, "w", encoding="utf-8") as f:
        yaml.safe_dump(overlay, f)
    return 0


if __name__ == "__main__":
    sys.exit(main())
