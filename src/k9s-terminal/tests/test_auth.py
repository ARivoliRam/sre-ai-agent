import base64
import os
from pathlib import Path
import socket
import subprocess
import threading
import time
import unittest
import urllib.error
import urllib.request
from unittest.mock import patch

import jwt
from cryptography.hazmat.primitives.asymmetric import ec

from auth import AuthServer, Verifier


class AuthTests(unittest.TestCase):
    def setUp(self):
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.signer = "arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/ask-ai/012345abcdef"
        self.issuer = "https://login.microsoftonline.com/tenant/v2.0"
        self.verifier = Verifier(self.signer, self.issuer, "client-id")
        self.key_patch = patch.object(self.verifier, "public_key", return_value=self.key.public_key())
        self.key_patch.start()
        self.addCleanup(self.key_patch.stop)

    def token(self, overrides=None, payload=None, key=None):
        header = {
            "kid": "12345678-abcd-abcd-abcd-123456789012",
            "signer": self.signer,
            "iss": self.issuer,
            "client": "client-id",
            "exp": int(time.time()) + 60,
        }
        header.update(overrides or {})
        return jwt.encode(payload or {"sub": "user-id"}, key or self.key, algorithm="ES256", headers=header)

    def test_valid_signed_alb_token(self):
        self.verifier.verify(self.token())

    def test_wrong_identity_and_expiry_rejected(self):
        for override in [
            {"signer": self.signer + "1"},
            {"iss": "https://untrusted.example"},
            {"client": "other-client"},
            {"exp": int(time.time()) - 1},
            {"exp": None},
            {"exp": True},
            {"exp": float("inf")},
            {"kid": "../../untrusted"},
        ]:
            with self.subTest(override=override), self.assertRaises(jwt.InvalidTokenError):
                self.verifier.verify(self.token(override))

    def test_forged_signature_rejected(self):
        with self.assertRaises(jwt.InvalidTokenError):
            self.verifier.verify(self.token(key=ec.generate_private_key(ec.SECP256R1())))

    def test_expired_payload_rejected(self):
        with self.assertRaises(jwt.InvalidTokenError):
            self.verifier.verify(self.token(payload={"sub": "user", "exp": int(time.time()) - 1}))

    def test_missing_malformed_and_oversized_tokens_rejected(self):
        for token in ["", "forged", "a" * 16385]:
            with self.subTest(token_length=len(token)), self.assertRaises(jwt.InvalidTokenError):
                self.verifier.verify(token)

    def test_wrong_algorithm_rejected(self):
        token = jwt.encode({"sub": "user"}, "not-a-real-key", algorithm="HS256")
        with self.assertRaises(jwt.InvalidTokenError):
            self.verifier.verify(token)

    def test_invalid_configuration_rejected(self):
        with self.assertRaises(ValueError):
            Verifier("https://attacker.example/key", self.issuer, "client-id")

    def test_http_boundary(self):
        server = AuthServer(("127.0.0.1", 0), self.verifier)
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            url = f"http://127.0.0.1:{server.server_port}/verify"
            with self.assertRaises(urllib.error.HTTPError) as denied:
                urllib.request.urlopen(url)
            self.assertEqual(denied.exception.code, 401)
            request = urllib.request.Request(url, headers={"X-Amzn-Oidc-Data": self.token()})
            with urllib.request.urlopen(request) as response:
                self.assertEqual(response.status, 204)
            with patch.object(self.verifier, "public_key", side_effect=OSError("unavailable")):
                with self.assertRaises(urllib.error.HTTPError) as failed:
                    urllib.request.urlopen(request)
                self.assertEqual(failed.exception.code, 503)
        finally:
            server.shutdown()
            server.server_close()
            worker.join()

    @unittest.skipUnless(Path("/etc/nginx/nginx.conf").exists(), "requires terminal image")
    def test_actual_gateway_http_and_websocket_boundary(self):
        server = AuthServer(("127.0.0.1", 7682), self.verifier)
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        terminal = subprocess.Popen(
            ["ttyd", "--interface", "127.0.0.1", "--port", "7681", "--base-path", "/k9s", "--check-origin", "cat"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        gateway = subprocess.Popen(
            ["nginx", "-g", "daemon off;"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        try:
            for port, path in [(7680, "/healthz"), (7681, "/k9s/")]:
                deadline = time.monotonic() + 5
                while True:
                    try:
                        with urllib.request.urlopen(f"http://127.0.0.1:{port}{path}", timeout=1):
                            break
                    except urllib.error.URLError:
                        if time.monotonic() >= deadline:
                            self.fail(f"Service on port {port} did not start")
            url = "http://127.0.0.1:7680/k9s/"
            with self.assertRaises(urllib.error.HTTPError) as denied:
                urllib.request.urlopen(url)
            self.assertEqual(denied.exception.code, 401)
            request = urllib.request.Request(url, headers={"X-Amzn-Oidc-Data": self.token()})
            with urllib.request.urlopen(request) as response:
                self.assertEqual(response.status, 200)
                self.assertIn(b"ttyd", response.read())
            for token, origin, expected in [
                ("", "http://127.0.0.1:7680", b"401"),
                (self.token(), "http://127.0.0.1:7680", b"101"),
                (self.token(), "https://127.0.0.1:7680", b"101"),
                (self.token(), "http://untrusted.example", b"502"),
            ]:
                with self.subTest(expected=expected, origin=origin), socket.create_connection(("127.0.0.1", 7680), timeout=3) as connection:
                    websocket_key = base64.b64encode(os.urandom(16)).decode()
                    handshake = (
                        "GET /k9s/ws HTTP/1.1\r\nHost: 127.0.0.1:7680\r\n"
                        "Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\n"
                        f"Sec-WebSocket-Key: {websocket_key}\r\nSec-WebSocket-Protocol: tty\r\n"
                        f"Origin: {origin}\r\nX-Amzn-Oidc-Data: {token}\r\n\r\n"
                    )
                    connection.sendall(handshake.encode())
                    status_line = connection.recv(4096).split(b"\r\n", 1)[0]
                    self.assertIn(expected, status_line)
        finally:
            for process in [gateway, terminal]:
                process.terminate()
                process.wait(timeout=5)
            server.shutdown()
            server.server_close()
            worker.join()


if __name__ == "__main__":
    unittest.main()