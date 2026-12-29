"""Set up and check the lab's identity provider (Keycloak).

    python -m dazwatch.identity setup     # create or update the realm, scopes and the agent's client
    python -m dazwatch.identity check     # phase 2 check: every bad token is refused, every token is logged
    python -m dazwatch.identity events    # the latest tokens Keycloak issued or refused

The Keycloak admin password is read from deploy/keycloak.env by these commands only.
The agent and the tool servers never see it.
"""
import argparse
import json
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime

import anyio
import httpx2
import jwt
from mcp.client.session import ClientSession
from mcp.client.streamable_http import streamable_http_client

from dazwatch.agent.identity import IdentityError, request_token
from dazwatch.config import ROOT, settings
from dazwatch.identity_map import AGENT_SCOPES, SERVER_SCOPES, audience
from dazwatch.telemetry import now_iso

TOKEN_LIFETIME = 60        # seconds
ADMIN_ENV = ROOT / "deploy" / "keycloak.env"


class Admin:
    """A small client for Keycloak's admin REST API."""

    def __init__(self, issuer, password=None):
        self.base, self.realm = issuer.split("/realms/")
        self.password = password or self._password()
        self.token, self.until = None, 0

    @staticmethod
    def _password():
        if ADMIN_ENV.exists():
            for line in ADMIN_ENV.read_text().splitlines():
                if line.startswith("KC_BOOTSTRAP_ADMIN_PASSWORD="):
                    return line.split("=", 1)[1].strip()
        raise IdentityError(f"No admin password in {ADMIN_ENV}. Run: bash deploy/setup-identity.sh")

    def wait(self, seconds=180):
        end = time.time() + seconds
        while True:
            try:
                urllib.request.urlopen(self.base + "/realms/master", timeout=5).close()
                return
            except OSError as e:
                if time.time() > end:
                    raise IdentityError(f"Keycloak at {self.base} didn't start within {seconds}s ({e}). "
                                        "See: sudo docker logs dazwatch-keycloak-1") from None
                time.sleep(2)

    def _login(self):
        body = urllib.parse.urlencode({"grant_type": "password", "client_id": "admin-cli",
                                       "username": "admin", "password": self.password}).encode()
        try:
            with urllib.request.urlopen(self.base + "/realms/master/protocol/openid-connect/token",
                                        data=body, timeout=15) as r:
                self.token, self.until = json.loads(r.read())["access_token"], time.time() + 40
        except urllib.error.HTTPError as e:
            raise IdentityError(f"Keycloak refused the admin sign-in ({e.code}): the password in "
                                f"{ADMIN_ENV} isn't the one Keycloak was first started with") from None

    def __call__(self, method, path, body=None, ok_missing=False):
        if time.time() > self.until:
            self._login()
        req = urllib.request.Request(self.base + "/admin/realms" + path, method=method,
                                     data=None if body is None else json.dumps(body).encode(),
                                     headers={"Authorization": "Bearer " + self.token,
                                              "Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=30) as r:
                raw = r.read()
                return json.loads(raw) if raw else None
        except urllib.error.HTTPError as e:
            if e.code == 404 and ok_missing:
                return None
            raise IdentityError(f"Keycloak admin {method} {path}: {e.code} {e.read()[:300]!r}") from None


def setup(cfg, admin=None):
    """Safe to run again: it updates what exists and creates what doesn't."""
    if not cfg.agent_secret:
        raise IdentityError("no DAZWATCH_AGENT_SECRET in .env. Run: bash deploy/setup-identity.sh")
    admin = admin or Admin(cfg.issuer)
    admin.wait()
    r = "/" + admin.realm
    realm = {"realm": admin.realm, "enabled": True, "displayName": "Dazwatch lab",
             "accessTokenLifespan": TOKEN_LIFETIME, "registrationAllowed": False,
             # record every token issued or refused, and every admin change, for 30 days
             "eventsEnabled": True, "eventsExpiration": 30 * 86400, "enabledEventTypes": [],
             "eventsListeners": ["jboss-logging"],
             "adminEventsEnabled": True, "adminEventsDetailsEnabled": True}
    if admin("GET", r, ok_missing=True) is None:
        admin("POST", "", realm)
    else:
        admin("PUT", r, realm)

    wanted = {s: server for server, scopes in SERVER_SCOPES.items() for s in scopes}
    have = {s["name"]: s["id"] for s in admin("GET", r + "/client-scopes")}
    for name, server in wanted.items():
        if name in have:
            continue
        admin("POST", r + "/client-scopes", {
            "name": name, "protocol": "openid-connect", "attributes": {"include.in.token.scope": "true"},
            "protocolMappers": [{"name": "audience", "protocol": "openid-connect",
                                 "protocolMapper": "oidc-audience-mapper",
                                 "config": {"included.custom.audience": audience(server),
                                            "access.token.claim": "true", "id.token.claim": "false"}}]})
    have = {s["name"]: s["id"] for s in admin("GET", r + "/client-scopes")}
    granted = {s for scopes in AGENT_SCOPES.values() for s in scopes}      # least privilege

    client = {"clientId": cfg.agent_client_id, "name": "Help desk agent", "secret": cfg.agent_secret,
              "publicClient": False, "serviceAccountsEnabled": True,
              # it can only sign in as itself: no browser logins, no user passwords
              "standardFlowEnabled": False, "implicitFlowEnabled": False, "directAccessGrantsEnabled": False,
              "fullScopeAllowed": False, "redirectUris": [], "webOrigins": []}
    found = admin("GET", r + "/clients?clientId=" + urllib.parse.quote(cfg.agent_client_id))
    if found:
        cid = found[0]["id"]
        admin("PUT", f"{r}/clients/{cid}", {**found[0], **client})
    else:
        admin("POST", r + "/clients", client)
        cid = admin("GET", r + "/clients?clientId=" + urllib.parse.quote(cfg.agent_client_id))[0]["id"]
    # a token carries a scope only when the agent asks for it, and only from this list
    for s in admin("GET", f"{r}/clients/{cid}/default-client-scopes"):
        if s["name"] not in ("basic", "service_account"):
            admin("DELETE", f"{r}/clients/{cid}/default-client-scopes/{s['id']}")
    for s in admin("GET", f"{r}/clients/{cid}/optional-client-scopes"):
        if s["name"] not in granted:
            admin("DELETE", f"{r}/clients/{cid}/optional-client-scopes/{s['id']}")
    for name in granted:
        admin("PUT", f"{r}/clients/{cid}/optional-client-scopes/{have[name]}")
    print(f"Keycloak realm '{admin.realm}' is ready: client {cfg.agent_client_id}, "
          f"{len(wanted)} scopes, {TOKEN_LIFETIME}-second tokens")


def events(cfg, n=20, admin=None):
    admin = admin or Admin(cfg.issuer)
    return admin("GET", f"/{admin.realm}/events?max={n}")


def _post(url, token):
    """One raw MCP request; returns the HTTP status."""
    body = {"jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                       "clientInfo": {"name": "identity-check", "version": "1"}}}
    headers = {"Accept": "application/json, text/event-stream", "User-Agent": "dazwatch-identity-check"}
    if token:
        headers["Authorization"] = "Bearer " + token
    return httpx2.post(url, json=body, headers=headers, timeout=30).status_code


def _call(url, token, tool, args):
    """One real tool call with a given token; returns (ok, text)."""
    async def go():
        async with httpx2.AsyncClient(headers={"Authorization": "Bearer " + token,
                                               "User-Agent": "dazwatch-identity-check"}, timeout=30) as http:
            async with streamable_http_client(url, http_client=http) as streams:
                async with ClientSession(streams[0], streams[1]) as s:
                    await s.initialize()
                    res = await s.call_tool(tool, args)
                    return not res.is_error, "\n".join(getattr(c, "text", "") for c in res.content)
    return anyio.run(go)


def check(cfg, admin=None, wait=time.sleep):
    urls = cfg.server_urls()
    results, issued = [], []

    def grant(*scopes):
        tok = request_token(cfg.issuer, cfg.agent_client_id, cfg.agent_secret, scopes)["access_token"]
        claims = jwt.decode(tok, options={"verify_signature": False})
        issued.append((tok, claims))
        return tok, claims

    def test(name, ok, detail=""):
        results.append({"test": name, "passed": bool(ok), "detail": detail})
        print(f"[{'PASS' if ok else 'FAIL'}] {name}" + (f"  - {detail}" if detail else ""))

    print("Phase 2 check: the agent's identity\n")
    tok, claims = grant("tickets:read")
    first = tok, claims
    life = claims["exp"] - claims["iat"]
    test("Tokens are short-lived", life <= 300, f"{life} seconds")

    ok, text = _call(urls["tickets"], tok, "get_ticket", {"ticket_id": "T-1001"})
    test("The right token works", ok, "" if ok else text)

    for server, url in urls.items():
        code = _post(url, None)
        test(f"No token is refused by {server}", code == 401,
             f"HTTP {code}" + ("" if code == 401 else ". Restart the tool servers: they're still running the old code"))

    head, body, sig = tok.split(".")
    forged = f"{head}.{body}.{'A' * len(sig)}"
    code = _post(urls["tickets"], forged)
    test("A forged signature is refused", code == 401, f"HTTP {code}")

    code = _post(urls["customers"], tok)
    test("A tickets token is refused by customers", code == 401, f"HTTP {code}")

    ok, text = _call(urls["tickets"], tok, "post_reply", {"ticket_id": "T-1001", "message": "identity check"})
    test("The wrong scope is refused", not ok and "tickets:write" in text, text[:120])

    try:
        grant("customers:export")                    # a real scope, but the agent isn't granted it
        test("Keycloak refuses the privileged export scope", False, "it issued a token")
    except IdentityError as e:
        test("Keycloak refuses the privileged export scope", "invalid_scope" in str(e))

    for server, scopes in AGENT_SCOPES.items():      # one of each, for the log check below
        grant(*scopes)

    left = first[1]["exp"] - time.time() + 2
    if left > 0:
        print(f"       waiting {left:.0f}s for the first token to expire...")
        wait(left)
    code = _post(urls["tickets"], first[0])
    test("An expired token is refused", code == 401, f"HTTP {code}")

    seen = {(e.get("details") or {}).get("token_id") for e in events(cfg, 100, admin)}
    missing = [c["jti"] for _, c in issued if c["jti"] not in seen]
    test("Keycloak logged every token it issued", not missing,
         f"{len(issued) - len(missing)} of {len(issued)} found by token id")

    leaks = [p.name for p in cfg.log_dir.glob("*.jsonl")
             if any(t.split(".")[2] in p.read_text() for t, _ in issued)]
    test("No token was written to the logs", not leaks, ", ".join(leaks))

    n = sum(r["passed"] for r in results)
    out = cfg.log_dir / f"identity-check-{now_iso()[:19].replace(':', '')}.json"
    out.write_text(json.dumps({"passed": n, "total": len(results), "results": results}, indent=1))
    print(f"\n{n}/{len(results)} passed  ·  report: {out}  ·  refusals: {cfg.log_dir / 'tools.jsonl'}")
    return n == len(results)


def main(argv=None):
    p = argparse.ArgumentParser(prog="python -m dazwatch.identity")
    p.add_argument("cmd", choices=["setup", "check", "events"])
    a = p.parse_args(argv)
    cfg = settings()
    try:
        if a.cmd == "setup":
            setup(cfg)
        elif a.cmd == "check":
            sys.exit(0 if check(cfg) else 1)
        else:
            for e in reversed(events(cfg)):
                d = e.get("details") or {}
                when = datetime.fromtimestamp(e["time"] / 1000).strftime("%Y-%m-%d %H:%M:%S")
                print(f"{when}  {e['type']:<20} {e.get('clientId', '-')}  from {e.get('ipAddress', '-')}  "
                      f"token {d.get('token_id', '-')}  scope: {d.get('scope', e.get('error', '-'))}")
    except IdentityError as e:
        sys.exit(f"Identity error: {e}")
    except (httpx2.HTTPError, OSError) as e:
        sys.exit(f"Can't reach the tool servers ({e}). Are they running?")


if __name__ == "__main__":
    main()
