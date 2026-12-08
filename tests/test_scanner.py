"""
Automated tests for Port Status Checker (scanner engine + web server API).

Run with:
    python -m unittest discover -s tests -v
"""

from __future__ import annotations

import json
import socket
import threading
import unittest
import urllib.error
import urllib.request
from unittest.mock import patch

from app import create_server
from scanner import (
    MAX_PORTS_PER_SCAN,
    ValidationError,
    check_single_port,
    get_service_name,
    parse_ports,
    resolve_target,
    scan_ports,
)


def find_unused_local_port() -> int:
    """Bind an ephemeral port briefly, then close it so it is likely unused."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class TestPortParsingAndValidation(unittest.TestCase):
    """Tests for input parsing, target validation, and service lookups."""

    def test_parse_single_and_list_and_range(self) -> None:
        self.assertEqual(parse_ports("80"), [80])
        self.assertEqual(parse_ports("443, 22, 80, 22"), [22, 80, 443])
        self.assertEqual(parse_ports("8000-8003, 22"), [22, 8000, 8001, 8002, 8003])

    def test_parse_invalid_ports_raise_validation_error(self) -> None:
        invalid_cases = [
            "",
            "   ",
            "0",
            "65536",
            "abc",
            "80,",
            "90-80",
            "80-",
            f"1-{MAX_PORTS_PER_SCAN + 5}",
        ]
        for bad in invalid_cases:
            with self.subTest(bad=bad):
                with self.assertRaises(ValidationError):
                    parse_ports(bad)

    def test_resolve_target_valid_and_invalid(self) -> None:
        target, ip, family = resolve_target("127.0.0.1")
        self.assertEqual(target, "127.0.0.1")
        self.assertEqual(ip, "127.0.0.1")
        self.assertEqual(family, socket.AF_INET)

        target_lh, ip_lh, _ = resolve_target("localhost")
        self.assertEqual(target_lh, "localhost")
        self.assertIn(ip_lh, {"127.0.0.1", "::1"})

        for bad_host in ["", "http://127.0.0.1", "bad host", "127.0.0.1/test", "???"]:
            with self.subTest(bad_host=bad_host):
                with self.assertRaises(ValidationError):
                    resolve_target(bad_host)

    def test_service_name_lookup(self) -> None:
        self.assertEqual(get_service_name(80), "HTTP")
        self.assertEqual(get_service_name(443), "HTTPS")
        self.assertEqual(get_service_name(22), "SSH")
        self.assertEqual(get_service_name(59998), "Unknown")


class TestSocketScanner(unittest.TestCase):
    """Tests for real TCP OPEN, CLOSED, and simulated FILTERED port states."""

    def test_open_port_detection(self) -> None:
        # Start a temporary local TCP listener on an ephemeral port.
        server_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server_sock.bind(("127.0.0.1", 0))
        server_sock.listen(5)
        open_port = server_sock.getsockname()[1]

        try:
            result = check_single_port("127.0.0.1", open_port, socket.AF_INET, timeout=2.5)
            self.assertEqual(result.port, open_port)
            self.assertEqual(result.status, "OPEN")
            self.assertEqual(result.protocol, "TCP")
        finally:
            server_sock.close()

    def test_closed_port_detection(self) -> None:
        closed_port = find_unused_local_port()
        # Use 2.5s timeout so Windows loopback RST completes reliably.
        result = check_single_port("127.0.0.1", closed_port, socket.AF_INET, timeout=2.5)
        self.assertEqual(result.port, closed_port)
        self.assertEqual(result.status, "CLOSED")

    def test_filtered_port_detection_on_timeout(self) -> None:
        with patch("scanner.socket.socket") as mock_socket_cls:
            mock_sock = mock_socket_cls.return_value
            mock_sock.connect.side_effect = TimeoutError("timed out")

            result = check_single_port("127.0.0.1", 443, socket.AF_INET, timeout=1.0)
            self.assertEqual(result.status, "FILTERED")
            self.assertEqual(result.service, "HTTPS")
            mock_sock.close.assert_called_once()

    def test_scan_ports_summary(self) -> None:
        server_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server_sock.bind(("127.0.0.1", 0))
        server_sock.listen(5)
        open_port = server_sock.getsockname()[1]
        closed_port = find_unused_local_port()

        try:
            summary = scan_ports("127.0.0.1", f"{open_port}, {closed_port}", timeout=2.5)
            self.assertEqual(summary.total_ports, 2)
            self.assertEqual(summary.open_count, 1)
            self.assertEqual(summary.closed_count, 1)
            self.assertEqual(summary.filtered_count, 0)
            statuses = {r["port"]: r["status"] for r in summary.results}
            self.assertEqual(statuses[open_port], "OPEN")
            self.assertEqual(statuses[closed_port], "CLOSED")
        finally:
            server_sock.close()


class TestWebServerAPI(unittest.TestCase):
    """Live HTTP integration tests against app.py."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.server = create_server(host="127.0.0.1", port=0)
        cls.port = cls.server.server_address[1]
        cls.base_url = f"http://127.0.0.1:{cls.port}"
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()

    def test_dashboard_and_health_endpoints(self) -> None:
        with urllib.request.urlopen(f"{self.base_url}/") as resp:
            self.assertEqual(resp.status, 200)
            html = resp.read().decode("utf-8")
            self.assertIn("Port Status Checker", html)
            self.assertIn("Clear Results", html)

        with urllib.request.urlopen(f"{self.base_url}/static/style.css") as resp:
            self.assertEqual(resp.status, 200)

        with urllib.request.urlopen(f"{self.base_url}/static/app.js") as resp:
            self.assertEqual(resp.status, 200)

        with urllib.request.urlopen(f"{self.base_url}/api/health") as resp:
            self.assertEqual(resp.status, 200)
            payload = json.loads(resp.read().decode("utf-8"))
            self.assertEqual(payload["status"], "ok")

        # Verify path traversal attempts are blocked.
        with self.assertRaises(urllib.error.HTTPError) as traversal_ctx:
            urllib.request.urlopen(f"{self.base_url}/static/../app.py")
        self.assertIn(traversal_ctx.exception.code, {403, 404})
        traversal_ctx.exception.close()

    def test_scan_endpoint_valid_and_invalid(self) -> None:
        # 1. Scan the live test web server's own port (must be OPEN) and an unused port (CLOSED).
        closed_port = find_unused_local_port()
        req_body = json.dumps(
            {"target": "127.0.0.1", "ports": f"{self.port}, {closed_port}", "timeout": 2.5}
        ).encode("utf-8")
        req = urllib.request.Request(
            f"{self.base_url}/api/scan",
            data=req_body,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req) as resp:
            self.assertEqual(resp.status, 200)
            data = json.loads(resp.read().decode("utf-8"))
            self.assertEqual(data["total_ports"], 2)
            self.assertEqual(data["open_count"], 1)
            self.assertEqual(data["closed_count"], 1)

        # 2. Send invalid ports to verify HTTP 400 error handling.
        bad_req = urllib.request.Request(
            f"{self.base_url}/api/scan",
            data=json.dumps({"target": "127.0.0.1", "ports": "99999"}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            urllib.request.urlopen(bad_req)
        try:
            self.assertEqual(ctx.exception.code, 400)
            err_payload = json.loads(ctx.exception.read().decode("utf-8"))
            self.assertIn("error", err_payload)
        finally:
            ctx.exception.close()


if __name__ == "__main__":
    unittest.main()
