"""
Web Server for Port Status Checker.

Uses Python's built-in `http.server.ThreadingHTTPServer` so the application runs
out of the box without requiring external web framework installations.

Routes:
    GET  /                  -> Serves the main dashboard (templates/index.html)
    GET  /static/<file>     -> Serves CSS, JavaScript, and other static assets
    GET  /api/health        -> Health check endpoint
    POST /api/scan          -> Validates input and runs a TCP port scan
"""

from __future__ import annotations

import argparse
import json
import mimetypes
import os
import webbrowser
from dataclasses import asdict
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from scanner import DEFAULT_TIMEOUT_SECONDS, ValidationError, scan_ports

BASE_DIR = Path(__file__).resolve().parent
TEMPLATES_DIR = BASE_DIR / "templates"
STATIC_DIR = BASE_DIR / "static"
MAX_REQUEST_BYTES = 16 * 1024  # 16 KB limit to prevent oversized request payloads.


class PortCheckerHandler(BaseHTTPRequestHandler):
    """HTTP request handler for the Port Status Checker dashboard and API."""

    # Hide detailed server version headers for better security hygiene.
    server_version = "PortStatusChecker/1.0"
    sys_version = ""

    def log_message(self, format: str, *args: Any) -> None:
        """Print concise, readable server logs to the terminal."""
        print(f"[Server] {self.address_string()} - {format % args}")

    def _send_json(self, status_code: int, payload: dict[str, Any]) -> None:
        """Serialize a dictionary to JSON and send it with standard headers."""
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status_code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(body)

    def _serve_file(self, file_path: Path, allowed_root: Path = STATIC_DIR) -> None:
        """Serve a file safely from the allowed root directory."""
        try:
            resolved_root = allowed_root.resolve()
            resolved_file = file_path.resolve()
        except OSError:
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "File not found."})
            return

        # Prevent directory traversal attacks (e.g., /static/../../secret.txt).
        if os.path.commonpath([str(resolved_root), str(resolved_file)]) != str(resolved_root):
            self._send_json(HTTPStatus.FORBIDDEN, {"error": "Access denied."})
            return

        if not resolved_file.is_file():
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Resource not found."})
            return

        mime_type, _ = mimetypes.guess_type(str(resolved_file))
        if not mime_type:
            mime_type = "application/octet-stream"

        if mime_type.startswith("text/") or mime_type == "application/javascript":
            mime_type = f"{mime_type}; charset=utf-8"

        content = resolved_file.read_bytes()
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", mime_type)
        self.send_header("Content-Length", str(len(content)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(content)

    def do_GET(self) -> None:
        """Handle GET requests for the dashboard, static files, and health check."""
        parsed_path = urlparse(self.path).path

        if parsed_path == "/":
            self._serve_file(TEMPLATES_DIR / "index.html", allowed_root=TEMPLATES_DIR)
            return

        if parsed_path == "/api/health":
            self._send_json(HTTPStatus.OK, {"status": "ok", "service": "Port Status Checker"})
            return

        if parsed_path.startswith("/static/"):
            relative_name = parsed_path[len("/static/"):]
            self._serve_file(STATIC_DIR / relative_name)
            return

        self._send_json(HTTPStatus.NOT_FOUND, {"error": "Endpoint not found."})

    def do_POST(self) -> None:
        """Handle POST requests to run a port scan."""
        parsed_path = urlparse(self.path).path
        if parsed_path != "/api/scan":
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Endpoint not found."})
            return

        # Read and validate Content-Length header.
        try:
            content_length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid Content-Length header."})
            return

        if content_length <= 0:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Request body cannot be empty."})
            return

        if content_length > MAX_REQUEST_BYTES:
            self._send_json(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, {"error": "Request body is too large."})
            return

        raw_body = self.rfile.read(content_length)
        try:
            data = json.loads(raw_body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid JSON format in request body."})
            return

        if not isinstance(data, dict):
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "JSON payload must be an object."})
            return

        target = data.get("target", "")
        ports = data.get("ports", "")
        timeout = data.get("timeout", DEFAULT_TIMEOUT_SECONDS)

        try:
            summary = scan_ports(target=target, ports_input=ports, timeout=timeout)
        except ValidationError as exc:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            return
        except Exception as exc:  # Defensive fallback so the server never crashes on an unexpected error.
            self._send_json(
                HTTPStatus.INTERNAL_SERVER_ERROR,
                {"error": f"Unexpected scan error: {exc}"},
            )
            return

        self._send_json(HTTPStatus.OK, asdict(summary))


def create_server(host: str = "127.0.0.1", port: int = 5000) -> ThreadingHTTPServer:
    """Create and return a configured ThreadingHTTPServer instance."""
    return ThreadingHTTPServer((host, port), PortCheckerHandler)


def main() -> None:
    """Parse optional CLI flags and start the local web dashboard server."""
    parser = argparse.ArgumentParser(description="Start the Port Status Checker web dashboard.")
    parser.add_argument("--host", default="127.0.0.1", help="Host interface to bind (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=5000, help="Port for the web server (default: 5000)")
    parser.add_argument(
        "--open-browser",
        action="store_true",
        help="Automatically open the dashboard in your default web browser.",
    )
    args = parser.parse_args()

    server = create_server(host=args.host, port=args.port)
    url = f"http://{args.host}:{server.server_address[1]}"
    print("=" * 60)
    print("  Port Status Checker - Cybersecurity Dashboard")
    print("=" * 60)
    print(f"  Dashboard URL : {url}")
    print("  Press Ctrl+C to stop the server.")
    print("=" * 60)

    if args.open_browser:
        webbrowser.open(url)

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[Server] Shutting down cleanly...")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
