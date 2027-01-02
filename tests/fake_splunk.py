"""A stand-in for Splunk: takes events on the HEC endpoint and answers the few API calls dazwatch.siem makes.

It understands only the simple searches the lab uses: quoted terms, key=value, NOT, and * at either end.
"""
import gzip
import http.server
import json
import re
import threading
import time
import urllib.parse


def flat(d, prefix=""):
    """Nested JSON as Splunk extracts it: {"args": {"to": x}} becomes args.to=x."""
    out = {}
    for k, v in d.items():
        if isinstance(v, dict):
            out.update(flat(v, f"{prefix}{k}."))
        elif v is not None:
            out[prefix + k] = str(v).lower() if isinstance(v, bool) else str(v)
    return out


class FakeSplunk:
    def __init__(self, port=0):
        self.events, self.objects, self.bad, self.fired, self.kv = [], {}, [], {}, {}
        me = self

        class H(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def reply(self, code, obj):
                data = json.dumps(obj).encode()
                self.send_response(code)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def do_GET(self):
                path = urllib.parse.unquote(self.path.split("?")[0])
                if "/alerts/fired_alerts/" in path:
                    entries = me.alerts(path.split("/alerts/fired_alerts/")[1])
                    return self.reply(200 if entries else 404, {"entry": entries})
                self.reply(200 if path in me.objects else 404, {})

            def do_POST(self):
                body = self.rfile.read(int(self.headers["Content-Length"]))
                if "/storage/collections/data/" in self.path and self.path.endswith("batch_save"):
                    coll = self.path.split("/storage/collections/data/")[1].split("/")[0]
                    docs = json.loads(body)
                    me.kv.setdefault(coll, {}).update({d["_key"]: d for d in docs})
                    return self.reply(200, [d["_key"] for d in docs])
                if self.path.startswith("/services/collector"):
                    if self.headers.get("Content-Encoding") == "gzip":
                        body = gzip.decompress(body)
                    dec, text, i = json.JSONDecoder(), body.decode(), 0
                    while i < len(text):
                        obj, i = dec.raw_decode(text, i)
                        (me.events if obj.get("index") == "dazwatch" else me.bad).append(obj)
                        while i < len(text) and text[i].isspace():
                            i += 1
                    return self.reply(200, {"text": "Success", "code": 0})
                form = dict(urllib.parse.parse_qsl(body.decode()))
                path = urllib.parse.unquote(self.path)
                if path == "/services/search/jobs":
                    return self.reply(200, {"results": me.search(form["search"])})
                name = form.get("name")
                me.objects[f"{path}/{name}" if name else path] = form
                self.reply(201, {})

            def log_message(self, *a):
                pass

        self.srv = http.server.ThreadingHTTPServer(("127.0.0.1", port), H)
        self.url = f"http://127.0.0.1:{self.srv.server_address[1]}"
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def search(self, spl):
        where, *pipes = spl.split(" | ")
        if "regex" in spl:
            return [{"count": str(sum(bool(re.search(r"eyJ[\w-]+\.eyJ[\w-]+\.", json.dumps(e["event"])))
                                      for e in self.events))}]
        if pipes and pipes[0].startswith("table _time"):
            return self.rule(where, pipes[0][6:].split(","))
        st = re.search(r'sourcetype="([^"]+)"', where)
        where = re.sub(r'index=\S+|sourcetype="[^"]+"|^search', "", where)
        pairs = re.findall(r"(\w+)=(\w+)", where)
        terms = re.findall(r'"([^"]+)"', where)
        out = []
        for e in self.events:
            raw = json.dumps(e["event"])
            if (not st or e["sourcetype"] == st[1]) and all(t in raw for t in terms) \
                    and all(e["event"].get(k) == v for k, v in pairs):
                out.append({"sourcetype": e["sourcetype"], "_raw": raw})
        return out

    def rule(self, where, fields):
        """A converted detection rule: key="value" pairs, some under NOT."""
        tests = [(bool(n), k, re.compile(re.escape(v).replace(r"\*", ".*"), re.I | re.S))
                 for n, k, v in re.findall(r'(NOT )?([\w.]+)="([^"]*)"', where)]
        out = []
        for e in self.events:
            f = {**flat(e["event"]), "index": e["index"], "sourcetype": e["sourcetype"], "_time": str(e["time"])}
            if all(bool(k in f and rx.fullmatch(f[k])) != neg for neg, k, rx in tests):
                out.append({k: f[k] for k in fields if k in f})
        return out

    def alerts(self, name):
        """What the scheduler would have raised: one alert per ticket the saved search matches."""
        saved = self.objects.get(f"/servicesNS/nobody/search/saved/searches/{name}")
        if not saved:
            return []
        spl = re.sub(r"_index_\w+=\S+ ", "", saved["search"])
        for row in self.search("search " + spl):
            self.fired.setdefault((name, row.get("trace_id")), time.time())
        return [{"content": {"trigger_time": t}} for (n, _), t in self.fired.items() if n == name]


if __name__ == "__main__":
    import sys
    import time
    FakeSplunk(int(sys.argv[1]))
    time.sleep(1e6)
