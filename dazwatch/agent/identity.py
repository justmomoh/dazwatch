"""The agent's own identity: it signs in to Keycloak as `helpdesk-agent` and asks for one
short-lived token per tool server, carrying only that server's scopes.

Tokens live in memory only. Logs get the token's id, scopes and expiry, never the token.
"""
import json
import time
import urllib.error
import urllib.parse
import urllib.request

import anyio
import httpx2
import jwt

from dazwatch.identity_map import SERVER_SCOPES
from dazwatch.tracing import tracer

RENEW_BEFORE = 10          # seconds of life left at which a token is replaced


class IdentityError(RuntimeError):
    pass


def request_token(issuer, client_id, secret, scopes):
    """OAuth client-credentials grant. Returns Keycloak's reply, or raises IdentityError with its reason."""
    if not secret:
        raise IdentityError("no DAZWATCH_AGENT_SECRET in .env. Run: bash deploy/setup-identity.sh")
    body = urllib.parse.urlencode({"grant_type": "client_credentials", "client_id": client_id,
                                   "client_secret": secret, "scope": " ".join(scopes)}).encode()
    try:
        with urllib.request.urlopen(issuer + "/protocol/openid-connect/token", data=body, timeout=15) as r:
            return json.loads(r.read())
    except urllib.error.HTTPError as e:
        try:
            err = json.loads(e.read())
        except ValueError:
            err = {}
        raise IdentityError(f"Keycloak refused the token request ({e.code}): "
                            f"{err.get('error', '?')} {err.get('error_description', '')}".strip()) from None
    except (OSError, ValueError) as e:
        raise IdentityError(f"Can't get a token from Keycloak at {issuer}: {e}") from None


class AgentIdentity:
    def __init__(self, cfg):
        self.issuer, self.client_id, self.secret = cfg.issuer, cfg.agent_client_id, cfg.agent_secret
        self.cache = {}

    async def token(self, server, on_issue=None):
        tok, exp = self.cache.get(server, (None, 0))
        if exp - time.time() > RENEW_BEFORE:
            return tok
        scopes = SERVER_SCOPES[server]
        with tracer.start_as_current_span(f"get_token {server}") as span:
            out = await anyio.to_thread.run_sync(request_token, self.issuer, self.client_id, self.secret, scopes)
            tok = out["access_token"]
            # read (not verified) only to log the id; the tool servers do the verifying
            claims = jwt.decode(tok, options={"verify_signature": False})
            self.cache[server] = (tok, claims["exp"])
            span.set_attributes({"dazwatch.server": server, "dazwatch.client": self.client_id,
                                 "dazwatch.token_id": claims["jti"], "dazwatch.scope": claims.get("scope", "")})
            if on_issue:
                on_issue(server=server, token_id=claims["jti"], scopes=claims.get("scope", "").split(),
                         lifetime_s=claims["exp"] - claims["iat"])
        return tok

    def auth_for(self, server, on_issue=None):
        return _Bearer(self, server, on_issue)


class _Bearer(httpx2.Auth):
    """Puts a current token on every request to one tool server."""

    def __init__(self, identity, server, on_issue):
        self.identity, self.server, self.on_issue = identity, server, on_issue

    async def async_auth_flow(self, request):
        request.headers["Authorization"] = "Bearer " + await self.identity.token(self.server, self.on_issue)
        yield request
