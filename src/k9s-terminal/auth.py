import functools
import math
import os
import re
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import jwt


class Verifier:
    def __init__(self, signer, issuer, client):
        match = re.fullmatch(
            r"arn:aws:elasticloadbalancing:([a-z0-9-]+):[0-9]{12}:loadbalancer/app/[A-Za-z0-9-]+/[a-f0-9]+",
            signer,
        )
        if not match or not issuer or not client:
            raise ValueError("ALB signer, OIDC issuer and client must be configured")
        self.signer = signer
        self.issuer = issuer
        self.client = client
        self.region = match.group(1)

    @functools.lru_cache(maxsize=32)
    def public_key(self, kid):
        url = f"https://public-keys.auth.elb.{self.region}.amazonaws.com/{kid}"
        with urllib.request.urlopen(url, timeout=5) as response:
            key = response.read(8193)
        if len(key) > 8192:
            raise ValueError("Invalid ALB public key")
        return key

    def verify(self, token):
        if not token or len(token) > 16384:
            raise jwt.InvalidTokenError("Missing or oversized token")
        header = jwt.get_unverified_header(token)
        kid = header.get("kid", "")
        if not isinstance(kid, str) or not re.fullmatch(r"[a-fA-F0-9-]{36}", kid):
            raise jwt.InvalidTokenError("Invalid key identifier")
        if (
            header.get("alg") != "ES256"
            or header.get("signer") != self.signer
            or header.get("iss") != self.issuer
            or header.get("client") != self.client
        ):
            raise jwt.InvalidTokenError("Unexpected ALB identity")
        jwt.decode(
            token,
            self.public_key(kid),
            algorithms=["ES256"],
            options={"verify_aud": False},
        )
        expires = header.get("exp")
        if (
            isinstance(expires, bool)
            or not isinstance(expires, (int, float))
            or not math.isfinite(expires)
            or expires <= time.time()
        ):
            raise jwt.InvalidTokenError("Expired or missing ALB expiry")


class AuthServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, address, verifier):
        self.verifier = verifier
        super().__init__(address, AuthHandler)

    def get_request(self):
        connection, address = super().get_request()
        connection.settimeout(10)
        return connection, address


class AuthHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/healthz":
            result = 200
        elif self.path != "/verify":
            result = 404
        else:
            try:
                self.server.verifier.verify(self.headers.get("X-Amzn-Oidc-Data", ""))
                result = 204
            except (jwt.InvalidTokenError, ValueError, TypeError):
                result = 401
            except (OSError, TimeoutError):
                result = 503
        self.send_response(result)
        self.send_header("Content-Length", "0")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()

    def log_message(self, format, *args):
        return


if __name__ == "__main__":
    verifier = Verifier(
        os.environ["EXPECTED_ALB_ARN"],
        os.environ["EXPECTED_OIDC_ISSUER"],
        os.environ["EXPECTED_OIDC_CLIENT"],
    )
    AuthServer(("127.0.0.1", 7682), verifier).serve_forever()