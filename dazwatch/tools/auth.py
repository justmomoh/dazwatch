"""Token checks for the tool servers.

Every request must carry a Keycloak access token that is signed by the lab realm, not expired,
and issued for this server (audience). Each tool then checks its own scope. Refusals are logged
with a reason and the caller's address; the token itself is never logged, only its id (jti),
which is the same id Keycloak records when it issues the token.
"""
import contextvars

import anyio
import jwt
from mcp.server.auth.middleware.auth_context import get_access_token
from mcp.server.auth.provider import AccessToken

from dazwatch.identity_map import TOOL_SCOPES, audience

_caller = contextvars.ContextVar("dazwatch_caller", default={})


class CallerMiddleware:
    """Remember who is connecting, and log requests that bring no token at all."""

    def __init__(self, app, server, log):
        self.app, self.server, self.log = app, server, log

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        headers = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in scope["headers"]}
        caller = {"ip": (scope.get("client") or ("?",))[0], "user_agent": headers.get("user-agent", "")[:200]}
        reset = _caller.set(caller)
        try:
            if scope["path"] == "/mcp" and not headers.get("authorization", "").lower().startswith("bearer "):
                self.log.write("auth_refused", server=self.server, reason="no_token", **caller)
            await self.app(scope, receive, send)
        finally:
            _caller.reset(reset)


class KeycloakVerifier:
    """Implements the MCP SDK's TokenVerifier: returns the verified token, or None to refuse it (401)."""

    def __init__(self, server, issuer, log, keys=None):
        self.server, self.issuer, self.log = server, issuer, log
        self.keys = keys or jwt.PyJWKClient(issuer + "/protocol/openid-connect/certs", timeout=10)

    def _decode(self, token):
        """Returns (claims, reason). Claims come back only once the signature is proven."""
        try:
            key = self.keys.get_signing_key_from_jwt(token).key
        except jwt.PyJWKClientConnectionError:
            return {}, "idp_unreachable"            # can't check it, so refuse it
        except (jwt.PyJWKClientError, jwt.InvalidTokenError):
            return {}, "invalid_token"
        try:
            claims = jwt.decode(token, key, algorithms=["RS256"], options={
                "verify_aud": False, "verify_exp": False, "verify_nbf": False, "verify_iat": False})
        except jwt.InvalidTokenError:
            return {}, "bad_signature"
        try:
            jwt.decode(token, key, algorithms=["RS256"], issuer=self.issuer, audience=audience(self.server),
                       options={"require": ["exp", "iat", "iss", "aud", "azp", "jti"]})
        except jwt.ExpiredSignatureError:
            return claims, "expired"
        except (jwt.InvalidAudienceError,):
            return claims, "wrong_audience"
        except jwt.InvalidIssuerError:
            return claims, "wrong_issuer"
        except jwt.InvalidTokenError:
            return claims, "invalid_token"
        return claims, None

    async def verify_token(self, token):
        claims, reason = await anyio.to_thread.run_sync(self._decode, token)
        if reason:
            self.log.write("auth_refused", server=self.server, reason=reason, client=claims.get("azp"),
                           token_id=claims.get("jti"), token_aud=claims.get("aud"), **_caller.get())
            return None
        return AccessToken(token=token, client_id=claims["azp"], scopes=claims.get("scope", "").split(),
                           expires_at=claims["exp"], subject=claims.get("sub"), claims=claims)


def caller_identity():
    """The verified identity behind the current tool call, in the form every log event carries."""
    t = get_access_token()
    who = dict(_caller.get())
    if t is not None:
        who.update(client=t.client_id, token_id=t.claims["jti"], scopes=t.scopes)
    return who


def missing_scope(tool):
    """The scope this call lacks, or None. No verified token means no scopes."""
    need = TOOL_SCOPES[tool]
    t = get_access_token()
    return None if t is not None and need in t.scopes else need
