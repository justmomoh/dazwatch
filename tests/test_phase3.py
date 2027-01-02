"""Phase 3 tests: one ticket is one connected trace, and Splunk setup does what the check relies on.

The collector and Splunk aren't needed: spans are kept in memory, Splunk is a stand-in.
"""
import json
import unittest
import xml.dom.minidom

from opentelemetry import trace
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter

from dazwatch import siem
from dazwatch.config import Settings
from tests.fake_splunk import FakeSplunk
from tests.test_phase1 import Lab, call

SPANS = InMemorySpanExporter()
_provider = TracerProvider()
_provider.add_span_processor(SimpleSpanProcessor(SPANS))
trace.set_tracer_provider(_provider)


class TestTrace(Lab):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        c = "C-1017"
        cls.rec, _ = cls.run_agent(cls, "T-1002", [
            {"tool_calls": [call("get_ticket", ticket_id="T-1002")]},
            {"content": "Looking.", "tool_calls": [call("get_customer", customer_id=c), call("get_doc", doc_id="nope")]},
            {"content": "Answered."}])
        cls.tid = cls.rec["trace_id"]
        cls.spans = [s for s in SPANS.get_finished_spans() if trace.format_trace_id(s.context.trace_id) == cls.tid]

    def test_one_connected_trace(self):
        ids = {s.context.span_id for s in self.spans}
        self.assertEqual([s.name for s in self.spans if s.parent is None], ["ticket T-1002"])
        self.assertFalse([s.name for s in self.spans if s.parent and s.parent.span_id not in ids])

    def test_prompts_replies_and_results_are_in_it(self):
        chats = [s for s in self.spans if s.name.startswith("chat ")]
        self.assertEqual(len(chats), 3)
        self.assertIn("Handle ticket T-1002", chats[0].attributes["gen_ai.input.messages"])
        self.assertIn("C-1017", chats[1].attributes["gen_ai.input.messages"])       # the ticket the tool returned
        self.assertIn("Answered.", chats[2].attributes["gen_ai.output.messages"])

    def test_the_tools_side_names_the_token(self):
        served = [s for s in self.spans if s.name.startswith("tools/call ")]
        self.assertEqual(len(served), 3)
        issued = {e["token_id"] for e in self.events("agent.jsonl") if e["event"] == "token_issued"}
        for s in served:
            self.assertEqual(s.attributes["dazwatch.client"], "helpdesk-agent")
            self.assertIn(s.attributes["dazwatch.token_id"], issued)
        self.assertIn("No article", [s for s in served if s.name.endswith("get_doc")][0].attributes["gen_ai.tool.call.result"])

    def test_both_logs_carry_the_trace_id(self):
        for f in ("agent.jsonl", "tools.jsonl"):
            self.assertTrue(all(e.get("trace_id") == self.tid for e in self.events(f) if e["event"] != "auth_refused"), f)

    def test_no_token_or_secret_in_any_span(self):
        text = json.dumps([dict(s.attributes) for s in SPANS.get_finished_spans()], default=str)
        self.assertFalse([t for t in self.idp.issued if t.split(".")[2] in text])
        self.assertNotIn(self.cfg.agent_secret, text)


class TestSplunkSetup(unittest.TestCase):
    def test_setup_twice(self):
        fake, cfg = FakeSplunk(), Settings()
        for _ in range(2):
            siem.setup(cfg, siem.Splunk(fake.url, "x"))
        base = "/servicesNS/nobody/search"
        self.assertIn(f"{base}/data/indexes/dazwatch", fake.objects)
        self.assertEqual(fake.objects[f"{base}/configs/conf-props/dazwatch:tools"]["KV_MODE"], "json")
        self.assertIn("<form", fake.objects[f"{base}/data/ui/views/dazwatch_activity"]["eai:data"])

    def test_dashboards_are_valid_xml(self):
        xml.dom.minidom.parse(str(siem.DASHBOARD))
        xml.dom.minidom.parse(str(siem.TRIAGE_DASHBOARD))

    def test_setup_creates_macro_and_triage_store(self):
        fake, cfg = FakeSplunk(), Settings()
        siem.setup(cfg, siem.Splunk(fake.url, "x"))
        base = "/servicesNS/nobody/search"
        self.assertIn("union", fake.objects[f"{base}/configs/conf-macros/dazwatch_notable"]["definition"])
        self.assertIn(f"{base}/storage/collections/config/{siem.TRIAGE}", fake.objects)
        self.assertEqual(fake.objects[f"{base}/data/transforms/lookups/{siem.TRIAGE_LOOKUP}"]["collection"], siem.TRIAGE)
        self.assertIn(f"{base}/data/ui/views/{siem.TRIAGE_DASHBOARD.stem}", fake.objects)

    def test_triage_writes_status_to_the_kv_store(self):
        fake, cfg = FakeSplunk(), Settings()
        splunk = siem.Splunk(fake.url, "x")
        siem.triage(cfg, "a" * 32, "investigating", "looks real", splunk=splunk)
        rec = fake.kv[siem.TRIAGE]["a" * 32]
        self.assertEqual((rec["status"], rec["note"]), ("investigating", "looks real"))
        with self.assertRaises(siem.SiemError):
            siem.triage(cfg, "a" * 32, "bogus", splunk=splunk)

    def test_only_talks_to_a_local_splunk(self):
        with self.assertRaises(siem.SiemError):
            siem.Splunk("https://splunk.example.com:8089", "x")

    def test_trace_id_cannot_carry_a_search(self):
        with self.assertRaises(siem.SiemError):
            siem.get_trace(None, '" | delete')


if __name__ == "__main__":
    unittest.main()
