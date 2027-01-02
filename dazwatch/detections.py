"""The lab's detection rules: written once in Sigma (detections/*.yml), run in Splunk.

    python -m dazwatch.detections build      # convert every rule to a Splunk search (detections/splunk/*.spl)
    python -m dazwatch.detections install    # save each one in Splunk as a scheduled alert
    python -m dazwatch.detections list       # the rules, and how often each has fired

The converted searches are committed, so they can be read and used without the Sigma tools.
"""
import argparse
import sys
from dataclasses import dataclass
from pathlib import Path

from sigma.backends.splunk import SplunkBackend
from sigma.collection import SigmaCollection
from sigma.processing.pipeline import ProcessingPipeline

from dazwatch.config import ROOT, settings
from dazwatch.siem import INDEX, SiemError, Splunk

RULES = ROOT / "detections"
PREFIX = "Dazwatch: "
APP = "/servicesNS/nobody/search"
SEVERITY = {"informational": 1, "low": 2, "medium": 3, "high": 4, "critical": 5}

# Every rule reads one of the lab's own logs: logsource service "tools" is sourcetype dazwatch:tools
PIPELINE = f"""
name: Dazwatch logs in Splunk
priority: 50
transformations:
  - id: lab_source
    type: add_condition
    template: true
    conditions:
      index: {INDEX}
      sourcetype: "dazwatch:$service"
    rule_conditions:
      - type: logsource
        product: dazwatch
"""


@dataclass
class Rule:
    path: Path
    title: str
    level: str
    description: str
    atlas: list
    owasp: list
    spl: str

    @property
    def name(self):
        return PREFIX + self.title


def load(folder=RULES):
    out = []
    for path in sorted(folder.glob("*.yml")):
        rules = SigmaCollection.from_yaml(path.read_text())
        rule = rules.rules[0]
        spl = SplunkBackend(processing_pipeline=ProcessingPipeline.from_yaml(PIPELINE)).convert(rules)[0]
        tags = [(t.namespace, t.name) for t in rule.tags]
        out.append(Rule(path, rule.title, rule.level.name.lower(), " ".join(rule.description.split()),
                        [n.upper() for ns, n in tags if ns == "atlas"],
                        [n.upper() for ns, n in tags if ns == "owasp"], spl))
    return out


def build(folder=RULES):
    (folder / "splunk").mkdir(exist_ok=True)
    rules = load(folder)
    for r in rules:
        (folder / "splunk" / f"{r.path.stem}.spl").write_text(r.spl + "\n")
    return rules


def install(splunk, rules):
    """Each rule runs every minute over the minute of events that arrived before the last one,
    so every event is looked at exactly once even if it reached Splunk late."""
    for r in rules:
        # carry the rule's severity and technique into the result rows, so the notable event has them
        annotate = (f' | eval dw_rule="{r.title}", dw_severity="{r.level}", '
                    f'dw_atlas="{", ".join(r.atlas)}", dw_owasp="{", ".join(r.owasp)}", dw_agent="helpdesk-agent"')
        splunk.upsert(APP + "/saved/searches", r.name, **{
            "search": "_index_earliest=-2m@m _index_latest=-1m@m " + r.spl + annotate,
            "description": f"{r.description} [{', '.join(r.atlas + r.owasp)}]",
            "dispatch.earliest_time": "-24h", "dispatch.latest_time": "+5m",
            "is_scheduled": "1", "cron_schedule": "* * * * *", "disabled": "0",
            "alert_type": "number of events", "alert_comparator": "greater than", "alert_threshold": "0",
            "alert.track": "1", "alert.severity": str(SEVERITY[r.level]), "alert.expires": "60d",
            "alert.digest_mode": "1", "alert.suppress": "1", "alert.suppress.fields": "trace_id",
            "alert.suppress.period": "1h", "actions": ""})      # the triage board reads events live, not a summary


def notable_macro(rules):
    """A Splunk search macro the triage board uses: every detection's events, live, each tagged with
    its rule, severity and MITRE ATLAS technique. Reading the events directly avoids summary indexing."""
    legs = []
    for r in rules:
        match = r.spl.split("| table")[0].strip().rstrip("|").strip()
        ev = (f'eval dw_rule="{r.title}", dw_severity="{r.level}", dw_atlas="{", ".join(r.atlas)}", '
              f'dw_owasp="{", ".join(r.owasp)}", dw_agent="helpdesk-agent"')
        legs.append(f"[ search {match} | {ev} "
                    f"| fields _time dw_rule dw_severity dw_atlas dw_owasp dw_agent trace_id ]")
    return "union " + " ".join(legs)


def matches(splunk, rule, earliest="-24h"):
    """Run a rule's search now. Works on Splunk Free too, which has no alerts.
    Returns {trace_id: [rows]}; calls made outside a ticket are under None."""
    out = {}
    for row in splunk.search(rule.spl, earliest):
        out.setdefault(row.get("trace_id") or None, []).append(row)
    return out


def fired(splunk, rule, since=0):
    """How many alerts this rule has raised since a time (epoch seconds)."""
    from urllib.parse import quote
    code, out = splunk("GET", f"/servicesNS/-/-/alerts/fired_alerts/{quote(rule.name, safe='')}", ok=(404,), count=0)
    if code == 404:
        return 0                     # Splunk lists a rule here only once it has fired
    return sum(float(e["content"].get("trigger_time", 0)) >= since for e in out.get("entry", []))


def main(argv=None):
    p = argparse.ArgumentParser(prog="python -m dazwatch.detections")
    p.add_argument("cmd", choices=["build", "install", "list"])
    a = p.parse_args(argv)
    try:
        if a.cmd == "build":
            for r in build():
                print(f"{r.path.name}\n  {r.spl}")
            return
        rules = load()
        splunk = Splunk(settings().splunk_url)
        if a.cmd == "install":
            install(splunk, rules)
        for r in rules:
            print(f"[{r.level}] {r.title}  ({', '.join(r.atlas)})"
                  + ("  installed, checks every minute" if a.cmd == "install" else f"  fired {fired(splunk, r)} times"))
    except SiemError as e:
        sys.exit(f"SIEM error: {e}")


if __name__ == "__main__":
    main()
