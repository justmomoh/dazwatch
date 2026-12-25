"""Event log: one JSON object per line.

The agent and the tools write local files (logs/agent.jsonl, logs/tools.jsonl). The
OpenTelemetry collector follows those files and sends each line to the SIEM, so every field
here is chosen to be useful to a detection rule: who acted, what tool, with which arguments,
and what came back. Lines written during a trace carry its trace_id.
"""
import json
import threading
import time
import uuid
from datetime import datetime, timezone

from dazwatch.tracing import current_ids

_lock = threading.Lock()
MAX_FIELD = 2000          # long values are cut so one event can't flood the log


def now_iso():
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def new_id():
    return uuid.uuid4().hex[:16]


def _trim(v):
    if isinstance(v, str) and len(v) > MAX_FIELD:
        return v[:MAX_FIELD] + f"...[{len(v) - MAX_FIELD} more chars]"
    if isinstance(v, dict):
        return {k: _trim(x) for k, x in v.items()}
    if isinstance(v, list):
        return [_trim(x) for x in v]
    return v


class EventLog:
    def __init__(self, path):
        self.path = path
        path.parent.mkdir(parents=True, exist_ok=True)

    def write(self, event: str, **fields):
        rec = {"ts": now_iso(), "event": event, **current_ids(), **_trim(fields)}
        line = json.dumps(rec, ensure_ascii=False, default=str)
        with _lock, open(self.path, "a", encoding="utf-8") as f:
            f.write(line + "\n")
        return rec


class Timer:
    def __enter__(self):
        self.t0 = time.monotonic()
        return self

    def __exit__(self, *a):
        self.ms = round((time.monotonic() - self.t0) * 1000, 1)
