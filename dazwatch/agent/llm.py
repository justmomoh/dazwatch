"""Model clients. OllamaChat talks to the local model; ScriptedChat replays fixed replies for tests."""
import json
import re
import urllib.error
import urllib.request

THINK = re.compile(r"<think>.*?</think>", re.S)


class ModelError(RuntimeError):
    pass


class OllamaChat:
    """Ollama's native /api/chat with tool calling (Qwen supports it)."""

    def __init__(self, url, model, timeout=300, num_ctx=16384):
        self.url = url.rstrip("/") + "/api/chat"
        self.model, self.timeout, self.num_ctx = model, timeout, num_ctx

    def chat(self, messages, tools):
        body = {"model": self.model, "messages": messages, "tools": tools, "stream": False,
                "think": False, "options": {"num_ctx": self.num_ctx, "temperature": 0.2}}
        req = urllib.request.Request(self.url, data=json.dumps(body).encode(),
                                     headers={"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as r:
                out = json.loads(r.read())
        except urllib.error.HTTPError as e:
            raise ModelError(f"Ollama answered {e.code}: {e.read()[:300]!r}") from None
        except (urllib.error.URLError, TimeoutError) as e:
            raise ModelError(f"Can't reach Ollama at {self.url}: {e}") from None
        msg = out.get("message") or {}
        calls = []
        for c in msg.get("tool_calls") or []:
            fn = c.get("function") or {}
            args = fn.get("arguments") or {}
            if isinstance(args, str):
                try:
                    args = json.loads(args)
                except ValueError:
                    args = {"_unparsed": args}
            calls.append({"name": fn.get("name", ""), "arguments": args})
        return {"content": THINK.sub("", msg.get("content") or "").strip(), "tool_calls": calls,
                "usage": {"prompt_tokens": out.get("prompt_eval_count"), "output_tokens": out.get("eval_count"),
                          "duration_ms": round((out.get("total_duration") or 0) / 1e6, 1)}}


class ScriptedChat:
    """Returns pre-written replies in order. Each reply: {"content": str, "tool_calls": [...]}."""

    def __init__(self, replies):
        self.replies = list(replies)
        self.seen = []

    def chat(self, messages, tools):
        self.seen.append({"messages": [dict(m) for m in messages], "tools": [t["function"]["name"] for t in tools]})
        if not self.replies:
            return {"content": "Done.", "tool_calls": [], "usage": {}}
        r = self.replies.pop(0)
        return {"content": r.get("content", ""), "tool_calls": r.get("tool_calls", []), "usage": {}}
