"""A stand-in for Keycloak, so the tests need no Docker: signs tokens and serves its public key."""
import base64
import http.server
import json
import threading
import time
import urllib.parse
import uuid

import jwt
from cryptography.hazmat.primitives.asymmetric import rsa

from dazwatch.identity_map import SERVER_SCOPES, audience

SECRET = "test-only-secret"


class FakeIdP:
    def __init__(self, lifetime=60):
        self.lifetime, self.issued = lifetime, []
        self.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        idp = self

        class H(http.server.BaseHTTPRequestHandler):
            def reply(self, code, obj):
                data = json.dumps(obj).encode()
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def do_GET(self):
                self.reply(200, {"keys": [idp.jwk()]})

            def do_POST(self):
                form = dict(urllib.parse.parse_qsl(self.rfile.read(int(self.headers["Content-Length"])).decode()))
                if form.get("client_secret") != SECRET:
                    return self.reply(401, {"error": "unauthorized_client", "error_description": "Invalid credentials"})
                scopes = form["scope"].split()
                known = {s for v in SERVER_SCOPES.values() for s in v}
                if not set(scopes) <= known:
                    return self.reply(400, {"error": "invalid_scope"})
                self.reply(200, {"access_token": idp.token(scopes), "expires_in": idp.lifetime})

            def log_message(self, *a):
                pass

        self.srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.issuer = f"http://127.0.0.1:{self.srv.server_address[1]}/realms/test"
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def jwk(self):
        n = self.key.public_key().public_numbers()
        def b64(i):
            return base64.urlsafe_b64encode(i.to_bytes((i.bit_length() + 7) // 8, "big")).rstrip(b"=").decode()
        return {"kty": "RSA", "kid": "k1", "alg": "RS256", "use": "sig", "n": b64(n.n), "e": b64(n.e)}

    def token(self, scopes, key=None, **override):
        now = int(time.time())
        claims = {"iss": self.issuer, "iat": now, "exp": now + self.lifetime, "jti": uuid.uuid4().hex,
                  "azp": "helpdesk-agent", "sub": "svc", "scope": " ".join(scopes),
                  "aud": [audience(s) for s, v in SERVER_SCOPES.items() if set(v) & set(scopes)], **override}
        tok = jwt.encode(claims, key or self.key, algorithm="RS256", headers={"kid": "k1"})
        self.issued.append(tok)
        return tok
