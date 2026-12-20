"""Single-user loopback upload server. Requests never select filesystem paths."""

from __future__ import annotations

import secrets
from dataclasses import replace
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.parse import unquote

from .output import html
from .scan import ScanOptions, scan_data

MAX_UPLOAD = 32 * 1024 * 1024


def create_server(port: int, options: ScanOptions, lang: str) -> HTTPServer:
    nonce = secrets.token_urlsafe(24)
    page = Path(__file__).with_name("upload.html").read_text(encoding="utf-8")
    page = page.replace("@nonce@", nonce).replace("@lang@", lang)
    options = replace(options, cache_dir=None)

    class Handler(BaseHTTPRequestHandler):
        timeout = 15

        def reply(self, status: int, body: str, mime: str = "text/plain") -> None:
            content = body.encode()
            self.send_response(status)
            self.send_header("Content-Type", f"{mime}; charset=utf-8")
            self.send_header("Content-Length", str(len(content)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header(
                "Content-Security-Policy",
                f"default-src 'none'; script-src 'nonce-{nonce}'; "
                "style-src 'unsafe-inline'; connect-src 'self'; "
                "frame-src 'self' blob:; frame-ancestors 'none'",
            )
            self.end_headers()
            self.wfile.write(content)

        def do_GET(self) -> None:
            if self.path != "/" or self.headers.get("Host") != host:
                return self.reply(404, "Not found")
            self.reply(200, page, "text/html")

        def do_POST(self) -> None:
            if (
                self.path != "/scan"
                or self.headers.get("Host") != host
                or self.headers.get("Origin") != f"http://{host}"
                or self.headers.get("X-Furoshiki") != nonce
            ):
                return self.reply(403, "Forbidden")
            try:
                length = int(self.headers.get("Content-Length", ""))
            except ValueError:
                return self.reply(400, "Invalid length")
            if not 0 < length <= MAX_UPLOAD:
                return self.reply(413, "Expected 1 byte to 32 MiB")
            name = unquote(self.headers.get("X-Filename", "upload"))[:255]
            name = name.replace("\\", "/").split("/")[-1] or "upload"
            data = self.rfile.read(length)
            if len(data) != length:
                return self.reply(400, "Incomplete upload")
            language = "ja" if self.headers.get("X-Language") == "ja" else "en"
            try:
                reports = scan_data(data, name, options)
            except (OSError, ValueError):
                reports = []
            if not reports:
                return self.reply(422, "Unsupported or invalid input")
            self.reply(200, html.render(reports, lang=language, policy=options.policy), "text/html")

    server = HTTPServer(("127.0.0.1", port), Handler)
    host = f"127.0.0.1:{server.server_port}"
    return server


def serve(port: int, options: ScanOptions, lang: str) -> None:
    with create_server(port, options, lang) as server:
        print(f"furoshiki  http://127.0.0.1:{server.server_port}/", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
