#!/usr/bin/env python3
"""Serve the Ask AI page on localhost and proxy /api/* to a locally running strands-agent (stand-in for the strands-ui nginx).

    python3 tools/local-ui.py --api http://127.0.0.1:8080 --port 8090
"""
import argparse
import importlib.util
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

INDEX = Path(__file__).resolve().parent.parent / "src" / "strands-agent" / "frontend" / "index.html"
PROXY_TIMEOUT_SECONDS = 200  # above the service's 150 s chat deadline


def plotly_bundle() -> bytes | None:
    spec = importlib.util.find_spec("plotly")
    bundle = Path(spec.origin).parent / "package_data" / "plotly.min.js" if spec and spec.origin else None
    return bundle.read_bytes() if bundle and bundle.is_file() else None


class Handler(BaseHTTPRequestHandler):
    api = ""

    def _send(self, status: int, body: bytes, content_type: str) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _proxy(self) -> None:
        length = int(self.headers.get("Content-Length") or 0)
        request = urllib.request.Request(
            self.api + self.path[len("/api") :],
            data=self.rfile.read(length) if length else None,
            headers={"Content-Type": self.headers.get("Content-Type", "application/json")},
            method=self.command,
        )
        try:
            with urllib.request.urlopen(request, timeout=390 if self.path.startswith("/api/github/") else PROXY_TIMEOUT_SECONDS) as response:
                self._send(response.status, response.read(), response.headers.get("Content-Type", "application/json"))
        except urllib.error.HTTPError as exc:
            self._send(exc.code, exc.read(), exc.headers.get("Content-Type", "application/json"))
        except Exception as exc:
            self._send(502, f'{{"detail":"strands-agent unreachable: {type(exc).__name__}"}}'.encode(), "application/json")

    def do_GET(self) -> None:
        route = self.path.split("?", 1)[0]
        if route in ("/", "/index.html"):
            page = INDEX.read_text(encoding="utf-8").replace("__PLOTLY_VERSION__", "local")
            self._send(200, page.encode(), "text/html; charset=utf-8")
        elif route == "/k9s-config.js":
            self._send(200, b"window.ASK_AI_K9S_ENABLED = false;", "text/javascript")
        elif route == "/vendor/plotly.min.js":
            bundle = plotly_bundle()
            self._send(200 if bundle else 404, bundle or b"pip install plotly to draw charts", "text/javascript")
        elif self.path.startswith("/api/"):
            self._proxy()
        else:
            self._send(404, b"not found", "text/plain")

    def do_POST(self) -> None:
        if self.path.startswith("/api/"):
            self._proxy()
        else:
            self._send(404, b"not found", "text/plain")

    def log_message(self, fmt: str, *args) -> None:
        print(f"{self.command} {self.path.split('?', 1)[0]} -> {args[1] if len(args) > 1 else ''}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--api", default="http://127.0.0.1:8080", help="base URL of the running strands-agent")
    parser.add_argument("--port", type=int, default=8090)
    args = parser.parse_args()
    Handler.api = args.api.rstrip("/")
    print(f"Ask AI on http://127.0.0.1:{args.port}  (API {Handler.api})")
    ThreadingHTTPServer(("127.0.0.1", args.port), Handler).serve_forever()
