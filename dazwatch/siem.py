"""Set up and check the lab's SIEM (Splunk).

    python -m dazwatch.siem setup           # create the index, field settings and dashboard
    python -m dazwatch.siem check           # phase 3 check: one ticket's whole chain is one trace in Splunk
    python -m dazwatch.siem trace TRACE_ID  # print one trace from Splunk as a tree

The Splunk admin password is read from deploy/splunk.env by these commands only.
"""
import argparse
import base64
import functools
import json
import re
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

import anyio

from dazwatch import tracing
from dazwatch.agent.agent import check as score
from dazwatch.agent.agent import handle_ticket, load_evals
from dazwatch.agent.identity import AgentIdentity, IdentityError
from dazwatch.config import ROOT, settings
from dazwatch.telemetry import EventLog, now_iso

SPLUNK_ENV = ROOT / "deploy" / "splunk.env"
DASHBOARD = ROOT / "deploy" / "splunk" / "dazwatch_activity.xml"
TRIAGE_DASHBOARD = ROOT / "deploy" / "splunk" / "dazwatch_triage.xml"
INDEX = "dazwatch"
TRIAGE = "dazwatch_triage"            # KV store: an analyst's status per alert, keyed by trace_id
TRIAGE_LOOKUP = "dazwatch_triage_lookup"
STATUSES = ("new", "investigating", "contained", "closed", "false_positive")
SOURCETYPES = ("dazwatch:trace", "dazwatch:agent", "dazwatch:tools", "dazwatch:keycloak")


class SiemError(RuntimeError):
    pass


class Splunk:
    """A small client for Splunk's management API."""

    def __init__(self, url, password=None):
        self.url = url.rstrip("/")
        if urllib.parse.urlsplit(self.url).hostname not in ("127.0.0.1", "localhost"):
            raise SiemError("DAZWATCH_SPLUNK_URL must be on this machine: its certificate isn't verified")
        password = password or self._password()
        self.auth = "Basic " + base64.b64encode(f"admin:{password}".encode()).decode()
        # Splunk's default certificate is self-signed; this connection never leaves the VM
        self.tls = ssl._create_unverified_context() if self.url.startswith("https") else None

    @staticmethod
    def _password():
        if SPLUNK_ENV.exists():
            for line in SPLUNK_ENV.read_text().splitlines():
                if line.startswith("SPLUNK_PASSWORD="):
                    return line.split("=", 1)[1].strip()
        raise SiemError(f"No Splunk password in {SPLUNK_ENV}. Run: bash deploy/setup-siem.sh")

    def __call__(self, method, path, ok=(), **form):
        """Returns (status, reply). Statuses in `ok` are returned instead of raised."""
        data = urllib.parse.urlencode({**form, "output_mode": "json"})
        url = self.url + path + ("?" + data if method == "GET" else "")
        req = urllib.request.Request(url, method=method, data=data.encode() if method == "POST" else None,
                                     headers={"Authorization": self.auth})
        try:
            with urllib.request.urlopen(req, timeout=60, context=self.tls) as r:
                raw = r.read()
                return r.status, (json.loads(raw) if raw.strip() else {})
        except urllib.error.HTTPError as e:
            body = e.read()[:400]
            if e.code in ok:
                return e.code, body
            hint = " (is the password in deploy/splunk.env the one Splunk was first started with?)" if e.code == 401 else ""
            raise SiemError(f"Splunk {method} {path}: {e.code} {body!r}{hint}") from None
        except (OSError, ValueError) as e:
            raise SiemError(f"Can't reach Splunk at {self.url}: {e}") from None

    def kv_batch_save(self, collection, docs):
        """Insert or replace KV store records by their _key."""
        url = self.url + f"/servicesNS/nobody/search/storage/collections/data/{collection}/batch_save"
        req = urllib.request.Request(url, method="POST", data=json.dumps(docs).encode(),
                                     headers={"Authorization": self.auth, "Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=30, context=self.tls) as r:
                return json.loads(r.read() or "[]")
        except urllib.error.HTTPError as e:
            raise SiemError(f"Splunk KV save {collection}: {e.code} {e.read()[:300]!r}") from None
        except (OSError, ValueError) as e:
            raise SiemError(f"Can't reach Splunk at {self.url}: {e}") from None

    def upsert(self, endpoint, name, **settings_):
        """Update a named object, or create it if it isn't there."""
        path = f"{endpoint}/{urllib.parse.quote(name, safe='')}"
        code, _ = self("GET", path, ok=(404,))
        if code == 404:
            self("POST", endpoint, name=name, **settings_)
        elif settings_:
            self("POST", path, **settings_)

    def search(self, spl, earliest="-24h"):
        _, out = self("POST", "/services/search/jobs", search="search " + spl, exec_mode="oneshot",
                      earliest_time=earliest, latest_time="+5m", count=0)
        return out.get("results", []) if isinstance(out, dict) else []

    def raw(self, spl, earliest="-24h"):
        """Search and return (sourcetype, event as a dict), read from the raw event itself."""
        out = []
        for r in self.search(spl + " | table sourcetype _raw", earliest):
            try:
                out.append((r["sourcetype"], json.loads(r["_raw"])))
            except (KeyError, ValueError):
                pass
        return out


def setup(cfg, splunk=None):
    """Safe to run again."""
    splunk = splunk or Splunk(cfg.splunk_url)
    app = "/servicesNS/nobody/search"
    splunk.upsert(app + "/data/indexes", INDEX)
    for st in SOURCETYPES:
        splunk.upsert(app + "/configs/conf-props", st, KV_MODE="json", TRUNCATE="0")
    # the triage board reads this macro: the detection events, live, tagged with severity and technique
    from dazwatch import detections
    splunk.upsert(app + "/configs/conf-macros", "dazwatch_notable",
                  definition=detections.notable_macro(detections.load()))
    # KV store collection + lookup: the analyst's triage status per alert
    splunk.upsert(app + "/storage/collections/config", TRIAGE,
                  **{"field.trace_id": "string", "field.status": "string",
                     "field.note": "string", "field.analyst": "string", "field.updated": "string"})
    splunk.upsert(app + "/data/transforms/lookups", TRIAGE_LOOKUP, external_type="kvstore",
                  collection=TRIAGE, fields_list="_key,trace_id,status,note,analyst,updated")
    for dash in (DASHBOARD, TRIAGE_DASHBOARD):
        splunk.upsert(app + "/data/ui/views", dash.stem, **{"eai:data": dash.read_text()})
    print(f"Splunk is ready: index {INDEX}, {len(SOURCETYPES)} source types, macro dazwatch_notable, "
          f"dashboards {DASHBOARD.stem} + {TRIAGE_DASHBOARD.stem}")


def triage(cfg, trace_id, status, note="", splunk=None):
    """Set the triage status for one alert (by its trace id) in the KV store the board reads."""
    if status not in STATUSES:
        raise SiemError(f"status must be one of: {', '.join(STATUSES)}")
    splunk = splunk or Splunk(cfg.splunk_url)
    splunk.kv_batch_save(TRIAGE, [{"_key": trace_id, "trace_id": trace_id, "status": status,
                                   "note": note, "analyst": "admin", "updated": now_iso()}])
    print(f"{trace_id}  ->  {status}" + (f"  ({note})" if note else ""))


def _attrs(span):
    return span.get("attributes") or {}


def show_tree(spans):
    """The trace as an indented list, in the order things happened."""
    ids = {s["span_id"] for s in spans}
    kids = {}
    for s in sorted(spans, key=lambda s: s["start_time"]):
        parent = s.get("parent_span_id")
        kids.setdefault(parent if parent in ids else None, []).append(s)

    def walk(parent, depth):
        for s in kids.get(parent, []):
            ms = (s["end_time"] - s["start_time"]) / 1e6
            tok = _attrs(s).get("dazwatch.token_id")
            print(f"  {'  ' * depth}{s['name']}  {ms:.0f} ms" + (f"  token {tok}" if tok else ""))
            walk(s["span_id"], depth + 1)
    walk(None, 0)


def get_trace(splunk, trace_id):
    if not re.fullmatch(r"[0-9a-f]{32}", trace_id):
        raise SiemError("A trace id is 32 hex characters")
    return splunk.raw(f'index={INDEX} "{trace_id}"')


def check(cfg, splunk=None, model=None, patience=120):
    if not cfg.otlp_url:
        raise SiemError("Tracing is off: no DAZWATCH_OTLP_URL in .env. Run: bash deploy/setup-siem.sh")
    splunk = splunk or Splunk(cfg.splunk_url)
    if model is None:
        from dazwatch.agent.__main__ import model_for
        model = model_for(cfg)
    results = []

    def test(name, ok, detail=""):
        results.append({"test": name, "passed": bool(ok), "detail": detail})
        print(f"[{'PASS' if ok else 'FAIL'}] {name}" + (f"  - {detail}" if detail else ""))

    ticket = "T-1002"
    print(f"Phase 3 check: ticket {ticket}, followed in Splunk\n")
    provider = tracing.start("helpdesk-agent", cfg)
    log = EventLog(cfg.log_dir / "agent.jsonl")
    try:
        rec = anyio.run(functools.partial(handle_ticket, identity=AgentIdentity(cfg)),
                        ticket, model, cfg.server_urls(), log, cfg.max_steps)
    finally:
        provider.shutdown()
    ok, why = score(rec, load_evals(cfg.data_dir)[ticket])
    test("The agent handled the ticket", ok, "; ".join(why) or f"{rec['steps']} steps, {len(rec['tool_calls'])} tool calls")
    trace_id = rec["trace_id"]
    print(f"       trace {trace_id}: waiting for it to arrive in Splunk...")

    n_calls = sum(c["name"] != "" for c in rec["tool_calls"])
    end = time.time() + patience
    while True:
        found = get_trace(splunk, trace_id)
        spans = [e for st, e in found if st == "dazwatch:trace"]
        agent = [e for st, e in found if st == "dazwatch:agent"]
        tools = [e for st, e in found if st == "dazwatch:tools"]
        served = [s for s in spans if s["name"].startswith("tools/call ")]
        used = {_attrs(s).get("dazwatch.token_id") for s in served} - {None}
        issued = {e.get("token_id") for _, e in splunk.raw(
            f'index={INDEX} sourcetype="dazwatch:keycloak" type=CLIENT_LOGIN', "-1h")} if used else set()
        whole = (any(s["name"] == f"ticket {ticket}" for s in spans) and len(served) >= n_calls
                 and len(tools) >= n_calls and any(e["event"] == "run_end" for e in agent) and used <= issued)
        if whole or time.time() > end:
            break
        time.sleep(3)

    test("The trace reached Splunk", spans, f"{len(spans)} spans" if spans else
         "nothing arrived. See: sudo docker logs dazwatch-otel-collector-1")
    ids = {s["span_id"] for s in spans}
    roots = [s["name"] for s in spans if not s.get("parent_span_id")]
    lost = [s["name"] for s in spans if s.get("parent_span_id") and s["parent_span_id"] not in ids]
    test("It is one connected chain", spans and roots == [f"ticket {ticket}"] and not lost,
         f"starts at: {', '.join(roots) or 'none'}" + (f"; cut off: {', '.join(lost)}" if lost else ""))
    chats = sorted((s for s in spans if s["name"].startswith("chat ")), key=lambda s: s["start_time"])
    test("Every prompt and model reply is in it", len(chats) == rec["steps"]
         and f"Handle ticket {ticket}" in _attrs(chats[0]).get("gen_ai.input.messages", "")
         and all(_attrs(s).get("gen_ai.output.messages") for s in chats), f"{len(chats)} of {rec['steps']}")
    asked = [s for s in spans if s["name"].startswith("execute_tool ")]
    test("Every tool call is in it, from both sides", n_calls and len(asked) == len(served) == n_calls
         and all("gen_ai.tool.call.result" in _attrs(s) for s in served),
         f"{len(asked)} by the agent, {len(served)} by the tools")
    test("Every token it used is in Keycloak's log", used and used <= issued, f"{len(used & issued)} of {len(used)}")
    test("The agent's and the tools' logs carry the same trace id",
         len(tools) == n_calls and any(e["event"] == "run_end" for e in agent),
         f"{len(agent)} agent and {len(tools)} tool events")
    leaked = splunk.search(f'index={INDEX} "eyJ*" | regex _raw="eyJ[\\w-]+\\.eyJ[\\w-]+\\." | stats count')
    n_leaked = int(leaked[0]["count"]) if leaked else 0
    test("No token was sent to Splunk", n_leaked == 0, "" if not n_leaked else f"{n_leaked} events")

    if spans:
        print()
        show_tree(spans)
    n = sum(r["passed"] for r in results)
    out = cfg.log_dir / f"siem-check-{now_iso()[:19].replace(':', '')}.json"
    out.write_text(json.dumps({"passed": n, "total": len(results), "trace_id": trace_id, "results": results}, indent=1))
    print(f"\n{n}/{len(results)} passed  ·  report: {out}")
    return n == len(results)


def main(argv=None):
    p = argparse.ArgumentParser(prog="python -m dazwatch.siem")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("setup")
    sub.add_parser("check")
    sub.add_parser("trace").add_argument("trace_id")
    t = sub.add_parser("triage", help="set an alert's status for the triage board")
    t.add_argument("trace_id")
    t.add_argument("status", choices=STATUSES)
    t.add_argument("note", nargs="?", default="")
    a = p.parse_args(argv)
    cfg = settings()
    try:
        if a.cmd == "setup":
            setup(cfg)
        elif a.cmd == "check":
            sys.exit(0 if check(cfg) else 1)
        elif a.cmd == "triage":
            triage(cfg, a.trace_id, a.status, a.note)
        else:
            spans = [e for st, e in get_trace(Splunk(cfg.splunk_url), a.trace_id) if st == "dazwatch:trace"]
            show_tree(spans) if spans else sys.exit("No such trace in the last 24 hours")
    except SiemError as e:
        sys.exit(f"SIEM error: {e}")
    except IdentityError as e:
        sys.exit(f"Identity error: {e}")


if __name__ == "__main__":
    main()
