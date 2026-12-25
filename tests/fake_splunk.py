"""A stand-in for Splunk: takes events on the HEC endpoint and answers the few API calls dazwatch.siem makes.

It understands only the simple searches the check uses: quoted terms, sourcetype and key=value.
"""
import gzip
import http.server
import json
import re
import threading
import urllib.parse


class FakeSplunk:
    def __init__(self, port=0):
        self.events, self.objects, self.bad = [], {}, []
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
                self.reply(200 if path in me.objects else 404, {})

            def do_POST(self):
                body = self.rfile.read(int(self.headers["Content-Length"]))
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


if __name__ == "__main__":
    import sys
    import time
    FakeSplunk(int(sys.argv[1]))
    time.sleep(1e6)
