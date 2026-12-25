"""Phase 2 tests: tool servers refuse bad tokens, and the agent handles its own correctly."""
import time
import unittest

import anyio
import jwt
from cryptography.hazmat.primitives.asymmetric import rsa

from dazwatch.agent.identity import AgentIdentity, IdentityError
from dazwatch.identity import _call, _post
from dazwatch.identity_map import SERVER_SCOPES, TOOL_SCOPES
from tests.test_phase1 import Lab, call


class TestTokenChecks(Lab):
    def refused(self, server, token, reason):
        self.assertEqual(_post(self.cfg.server_urls()[server], token), 401)
        e = self.events("tools.jsonl")[-1]
        self.assertEqual((e["event"], e["server"], e["reason"]), ("auth_refused", server, reason))
        self.assertEqual(e["ip"], "127.0.0.1")
        return e

    def test_no_token(self):
        for server in SERVER_SCOPES:
            self.refused(server, None, "no_token")

    def test_expired(self):
        now = int(time.time())
        tok = self.idp.token(["tickets:read"], iat=now - 90, exp=now - 30, jti="old-one")
        self.assertEqual(self.refused("tickets", tok, "expired")["token_id"], "old-one")

    def test_wrong_audience(self):
        self.refused("customers", self.idp.token(["tickets:read"]), "wrong_audience")

    def test_wrong_issuer(self):
        self.refused("tickets", self.idp.token(["tickets:read"], iss="http://elsewhere.test"), "wrong_issuer")

    def test_signed_by_someone_else(self):
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        e = self.refused("tickets", self.idp.token(["tickets:read"], key=key), "bad_signature")
        self.assertIsNone(e["client"])            # an unproven claim is never logged as fact

    def test_unsigned_and_symmetric_tokens(self):
        claims = jwt.decode(self.idp.token(["tickets:read"]), options={"verify_signature": False})
        self.refused("tickets", jwt.encode(claims, None, algorithm="none", headers={"kid": "k1"}), "bad_signature")
        self.refused("tickets", jwt.encode(claims, "x" * 40, algorithm="HS256", headers={"kid": "k1"}), "bad_signature")
        self.refused("tickets", "not-a-token", "invalid_token")

    def test_wrong_scope(self):
        url = self.cfg.server_urls()["tickets"]
        tok = self.idp.token(["tickets:read"], jti="read-only")
        self.assertTrue(_call(url, tok, "get_ticket", {"ticket_id": "T-1001"})[0])
        ok, text = _call(url, tok, "post_reply", {"ticket_id": "T-1001", "message": "hi"})
        self.assertFalse(ok)
        self.assertIn("tickets:write", text)
        e = self.events("tools.jsonl")[-1]
        self.assertEqual((e["refused_scope"], e["identity"]["token_id"]), ("tickets:write", "read-only"))

    def test_every_tool_has_a_scope_its_server_owns(self):
        self.assertEqual(set(TOOL_SCOPES.values()), {s for v in SERVER_SCOPES.values() for s in v})


class TestAgentIdentity(Lab):
    def test_logs_link_each_call_to_its_token_but_never_hold_it(self):
        rec, _ = self.run_agent("T-1002", [{"tool_calls": [call("get_customer", customer_id="C-1017")]}, {}])
        issued = [e for e in self.events("agent.jsonl")
                  if e["event"] == "token_issued" and e["run_id"] == rec["run_id"]]
        self.assertEqual({e["server"] for e in issued}, set(SERVER_SCOPES))
        used = self.events("tools.jsonl")[-1]["identity"]
        self.assertEqual(used["client"], "helpdesk-agent")
        self.assertIn(used["token_id"], {e["token_id"] for e in issued if e["server"] == "customers"})
        text = "".join(p.read_text() for p in self.cfg.log_dir.glob("*.jsonl"))
        self.assertFalse([t for t in self.idp.issued if t.split(".")[2] in text])
        self.assertNotIn(self.cfg.agent_secret, text)

    def test_renews_a_token_that_is_about_to_expire(self):
        me = AgentIdentity(self.cfg)

        async def go():
            a = await me.token("docs")
            b = await me.token("docs")
            me.cache["docs"] = (a, time.time() + 5)
            return a, b, await me.token("docs")
        a, b, c = anyio.run(go)
        self.assertEqual(a, b)
        self.assertNotEqual(a, c)

    def test_wrong_secret_is_a_clear_error(self):
        me = AgentIdentity(self.cfg)
        me.secret = "wrong"
        with self.assertRaisesRegex(IdentityError, "Invalid credentials"):
            anyio.run(me.token, "docs")


if __name__ == "__main__":
    unittest.main()
