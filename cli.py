"""
Optional Command-Line Interface (CLI) for Port Status Checker.

Allows beginners to run scans directly in the terminal as an alternative
to the web dashboard. Reuses the same `scanner.py` engine.

Example:
    python cli.py 127.0.0.1 -p 22,80,443,5000
"""

from __future__ import annotations

import argparse
import sys

from scanner import DEFAULT_TIMEOUT_SECONDS, ValidationError, scan_ports


def main() -> int:
    """Run a port scan from command-line arguments and print a clean table."""
    parser = argparse.ArgumentParser(
        description="Port Status Checker (CLI) - Check whether TCP ports are OPEN, CLOSED, or FILTERED."
    )
    parser.add_argument("target", help="Target IP address or hostname (e.g., 127.0.0.1 or localhost)")
    parser.add_argument(
        "-p",
        "--ports",
        default="21,22,80,443,3306,5000,8000,8080",
        help="Ports or ranges to scan (e.g., '22,80,443' or '8000-8010')",
    )
    parser.add_argument(
        "-t",
        "--timeout",
        type=float,
        default=DEFAULT_TIMEOUT_SECONDS,
        help=f"Socket timeout in seconds (default: {DEFAULT_TIMEOUT_SECONDS})",
    )
    args = parser.parse_args()

    print("\n[!] Reminder: Only scan localhost, systems you own, or systems with explicit permission.\n")

    try:
        summary = scan_ports(target=args.target, ports_input=args.ports, timeout=args.timeout)
    except ValidationError as exc:
        print(f"Input Error: {exc}", file=sys.stderr)
        return 1

    print(f"Target       : {summary.target} ({summary.resolved_ip}, {summary.address_family})")
    print(f"Ports Scanned: {summary.total_ports} | Timeout: {summary.timeout_seconds}s | Duration: {summary.duration_ms} ms")
    print(f"Summary      : OPEN={summary.open_count}, CLOSED={summary.closed_count}, FILTERED={summary.filtered_count}\n")

    header = f"{'PORT':<8} {'PROTO':<7} {'SERVICE':<24} {'STATUS':<10} {'TIME (ms)':<11} DETAILS"
    print(header)
    print("-" * len(header) + "-" * 25)
    for row in summary.results:
        print(
            f"{row['port']:<8} {row['protocol']:<7} {row['service']:<24} "
            f"{row['status']:<10} {row['response_ms']:<11} {row['reason']}"
        )
    print()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
