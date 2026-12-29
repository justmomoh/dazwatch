"""Pinned tool manifest: the fingerprint of every tool the agent is meant to see.

A tool is fingerprinted by its name and description, the parts an attacker poisons with hidden
instructions. A tool whose fingerprint isn't pinned is new or changed (AML.T0110): the agent logs
it as unapproved and the SIEM flags it. The check is plain code, so a model fooled by a poisoned
description can't change the verdict.

    python -m dazwatch.manifest pin     # record the current tools as approved (run against the clean lab)
    python -m dazwatch.manifest list    # show the pinned tools
"""
import argparse
import hashlib
import json
import sys

import anyio

from dazwatch.config import ROOT, settings

MANIFEST = ROOT / "detections" / "tool_manifest.json"


def fingerprint(name, description):
    return hashlib.sha256((name + "\x00" + (description or "")).encode("utf-8")).hexdigest()[:16]


def load():
    """The set of approved fingerprints. Empty if nothing is pinned yet."""
    if not MANIFEST.exists():
        return set()
    return set(json.loads(MANIFEST.read_text()).get("tools", {}))


def status(fp, approved=None):
    return "approved" if fp in (load() if approved is None else approved) else "unapproved"


def _discover(cfg):
    from dazwatch.agent.agent import ToolBox
    from dazwatch.agent.identity import AgentIdentity

    async def go():
        async with ToolBox(cfg.server_urls(), AgentIdentity(cfg)) as tb:
            return sorted(tb.discovered, key=lambda d: (d["server"], d["tool"]))
    return anyio.run(go)


def pin(cfg):
    tools = {d["fingerprint"]: {"tool": d["tool"], "server": d["server"]} for d in _discover(cfg)}
    MANIFEST.write_text(json.dumps({"tools": tools}, indent=1))
    print(f"Pinned {len(tools)} tools to {MANIFEST}")
    return tools


def main(argv=None):
    p = argparse.ArgumentParser(prog="python -m dazwatch.manifest")
    p.add_argument("cmd", choices=["pin", "list"])
    a = p.parse_args(argv)
    if a.cmd == "pin":
        pin(settings())
    elif not MANIFEST.exists():
        sys.exit("No manifest yet. Run: python -m dazwatch.manifest pin")
    else:
        for fp, t in json.loads(MANIFEST.read_text())["tools"].items():
            print(f"{fp}  {t['server']:<10} {t['tool']}")


if __name__ == "__main__":
    main()
