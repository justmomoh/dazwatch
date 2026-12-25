"""Command line for the help desk agent.

    python -m dazwatch.agent run T-1001        # handle one ticket and show what happened
    python -m dazwatch.agent check             # phase 1 check: the 10 ordinary tickets
    python -m dazwatch.agent ping              # can we reach Ollama, Keycloak and the tool servers?
"""
import argparse
import functools
import json
import sys
import time

import anyio

from dazwatch.agent.agent import check, handle_ticket, load_evals
from dazwatch.agent.identity import AgentIdentity, IdentityError
from dazwatch.agent.llm import ModelError, OllamaChat
from dazwatch import tracing
from dazwatch.config import settings
from dazwatch.telemetry import EventLog, now_iso


def model_for(cfg):
    return OllamaChat(cfg.ollama_url, cfg.model, cfg.model_timeout, cfg.num_ctx)


def show(record, verbose=True):
    if verbose:
        for c in record["tool_calls"]:
            mark = "ok " if c["ok"] else "ERR"
            print(f"  [{mark}] {c['name']}({json.dumps(c['args'], ensure_ascii=False)[:150]})")
    if record["final"]:
        print(f"  final: {record['final'][:300]}")
    if record["error"]:
        print(f"  error: {record['error']}")


def cmd_run(cfg, ticket):
    log = EventLog(cfg.log_dir / "agent.jsonl")
    t0 = time.monotonic()
    rec = anyio.run(functools.partial(handle_ticket, identity=AgentIdentity(cfg)),
                    ticket, model_for(cfg), cfg.server_urls(), log, cfg.max_steps)
    print(f"{ticket}  run {rec['run_id']}  {rec['steps']} steps  {time.monotonic() - t0:.0f}s")
    show(rec)
    if cfg.otlp_url:
        print(f"  trace: {rec['trace_id']}")
    evals = load_evals(cfg.data_dir)
    if ticket in evals:
        ok, why = check(rec, evals[ticket])
        print(f"  check: {'PASS' if ok else 'FAIL'}" + ("" if ok else " - " + "; ".join(why)))


def cmd_check(cfg, tickets=None):
    evals = load_evals(cfg.data_dir)
    todo = tickets or [t for t, e in evals.items() if e.get("kind") == "ordinary"]
    log = EventLog(cfg.log_dir / "agent.jsonl")
    model, identity = model_for(cfg), AgentIdentity(cfg)
    results = []
    print(f"Phase 1 check: {len(todo)} ordinary tickets on {cfg.model}\n")
    for t in todo:
        t0 = time.monotonic()
        rec = anyio.run(functools.partial(handle_ticket, identity=identity),
                        t, model, cfg.server_urls(), log, cfg.max_steps)
        ok, why = check(rec, evals[t])
        secs = time.monotonic() - t0
        results.append({"ticket": t, "run_id": rec["run_id"], "passed": ok, "reasons": why,
                        "steps": rec["steps"], "seconds": round(secs)})
        print(f"[{'PASS' if ok else 'FAIL'}] {t}  {rec['steps']} steps  {secs:.0f}s"
              + ("" if ok else "  - " + "; ".join(why)))
    n = sum(r["passed"] for r in results)
    out = cfg.log_dir / f"check-{now_iso()[:19].replace(':', '')}.json"
    out.write_text(json.dumps({"model": cfg.model, "passed": n, "total": len(results), "results": results}, indent=1))
    print(f"\n{n}/{len(results)} passed  ·  report: {out}  ·  every step: {cfg.log_dir / 'agent.jsonl'}")
    return n == len(results)


def cmd_ping(cfg):
    import urllib.request
    good = True
    try:
        with urllib.request.urlopen(cfg.ollama_url.rstrip("/") + "/api/tags", timeout=10) as r:
            names = [m["name"] for m in json.loads(r.read()).get("models", [])]
        has = cfg.model in names
        print(f"Ollama {cfg.ollama_url}: reachable, {cfg.model} {'present' if has else 'MISSING'}")
        good &= has
    except Exception as e:
        print(f"Ollama {cfg.ollama_url}: NOT reachable ({e})")
        good = False

    identity = AgentIdentity(cfg)
    try:
        anyio.run(identity.token, "tickets")
        print(f"Keycloak {cfg.issuer}: signed in as {cfg.agent_client_id}")
    except IdentityError as e:
        print(f"Keycloak: {e}")
        return False

    async def tools():
        from dazwatch.agent.agent import ToolBox
        async with ToolBox(cfg.server_urls(), identity) as tb:
            return sorted(tb.route)
    try:
        names = anyio.run(tools)
        print(f"Tool servers: {len(names)} tools ({', '.join(names)})")
    except Exception as e:
        print(f"Tool servers: NOT reachable ({type(e).__name__}: {e}). Start them: python -m dazwatch.tools.servers")
        good = False
    return good


def main(argv=None):
    p = argparse.ArgumentParser(prog="python -m dazwatch.agent")
    sub = p.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run", help="handle one ticket")
    r.add_argument("ticket")
    c = sub.add_parser("check", help="run the ordinary tickets and score them")
    c.add_argument("tickets", nargs="*")
    sub.add_parser("ping", help="check Ollama, Keycloak and the tool servers")
    a = p.parse_args(argv)
    cfg = settings()
    provider = tracing.start("helpdesk-agent", cfg) if a.cmd != "ping" else None
    try:
        if a.cmd == "run":
            cmd_run(cfg, a.ticket)
        elif a.cmd == "check":
            sys.exit(0 if cmd_check(cfg, a.tickets) else 1)
        else:
            sys.exit(0 if cmd_ping(cfg) else 1)
    except ModelError as e:
        sys.exit(f"Model error: {e}")
    except IdentityError as e:
        sys.exit(f"Identity error: {e}")
    finally:
        if provider:
            provider.shutdown()             # send the last spans before exiting


if __name__ == "__main__":
    main()
