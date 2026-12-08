"""
Core TCP Port Scanning Module for Port Status Checker.

This module uses Python's built-in `socket` library to:
1. Validate target IP addresses or hostnames and resolve DNS safely.
2. Parse and validate user-supplied port numbers and port ranges.
3. Perform polite, non-aggressive TCP connect checks to classify each port as:
   - OPEN:     TCP 3-way handshake succeeded (service is listening).
   - CLOSED:   Target actively refused the connection (TCP RST received).
   - FILTERED: Connection timed out or was blocked/unreachable by a firewall.
4. Map port numbers to commonly associated service names.

Ethical Use Notice:
Only scan localhost, systems you own, or systems for which you have explicit permission.
"""

from __future__ import annotations

import errno
import ipaddress
import re
import socket
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import asdict, dataclass
from typing import Iterable, List, Optional, Tuple


# Safety and politeness limits to prevent aggressive scanning.
MAX_PORTS_PER_SCAN = 100
DEFAULT_TIMEOUT_SECONDS = 2.5
MIN_TIMEOUT_SECONDS = 0.2
MAX_TIMEOUT_SECONDS = 10.0
MAX_WORKERS = 10  # Small, polite thread pool for concurrent checks.

# Valid hostname pattern (RFC-style labels, e.g., localhost, scanme.example.com).
HOSTNAME_REGEX = re.compile(
    r"^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)*"
    r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$"
)

# Curated dictionary of common TCP ports and their well-known service names.
# We check this first for clean, beginner-friendly labels and fall back to
# `socket.getservbyport()` when a port is not listed here.
COMMON_SERVICES: dict[int, str] = {
    20: "FTP-Data",
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    67: "DHCP",
    68: "DHCP",
    80: "HTTP",
    110: "POP3",
    119: "NNTP",
    123: "NTP",
    135: "MS-RPC",
    137: "NetBIOS-NS",
    138: "NetBIOS-DGM",
    139: "NetBIOS-SSN",
    143: "IMAP",
    161: "SNMP",
    194: "IRC",
    389: "LDAP",
    443: "HTTPS",
    445: "SMB",
    465: "SMTPS",
    500: "IKE/VPN",
    514: "Syslog",
    587: "SMTP-Submission",
    636: "LDAPS",
    993: "IMAPS",
    995: "POP3S",
    1080: "SOCKS",
    1433: "MSSQL",
    1521: "Oracle-DB",
    1723: "PPTP",
    1883: "MQTT",
    2049: "NFS",
    2181: "ZooKeeper",
    2375: "Docker",
    2376: "Docker-TLS",
    3000: "Dev-Web (Node/Grafana)",
    3306: "MySQL",
    3389: "RDP",
    4369: "EPMD",
    5000: "Flask/Dev-HTTP",
    5432: "PostgreSQL",
    5672: "RabbitMQ",
    5900: "VNC",
    6379: "Redis",
    6443: "Kubernetes-API",
    8000: "HTTP-Alt (Python/Django)",
    8008: "HTTP-Alt",
    8080: "HTTP-Proxy / Alt",
    8443: "HTTPS-Alt",
    8888: "Jupyter / HTTP-Alt",
    9000: "SonarQube / App",
    9090: "Prometheus / Web",
    9200: "Elasticsearch",
    27017: "MongoDB",
}


class ValidationError(ValueError):
    """Raised when user input (target host, ports, or timeout) is invalid."""


@dataclass
class PortResult:
    """Represents the scan outcome for a single TCP port."""

    port: int
    protocol: str
    service: str
    status: str  # "OPEN", "CLOSED", or "FILTERED"
    response_ms: float
    reason: str


@dataclass
class ScanSummary:
    """Represents the full scan response including metadata and per-port results."""

    target: str
    resolved_ip: str
    address_family: str
    timeout_seconds: float
    total_ports: int
    open_count: int
    closed_count: int
    filtered_count: int
    duration_ms: float
    results: List[dict]


def get_service_name(port: int) -> str:
    """
    Return the common service name associated with a TCP port number.

    First checks our curated COMMON_SERVICES table, then asks the OS network
    database via socket.getservbyport(), and finally returns 'Unknown' if
    no standard mapping exists.
    """
    if port in COMMON_SERVICES:
        return COMMON_SERVICES[port]

    try:
        return socket.getservbyport(port, "tcp").upper()
    except OSError:
        return "Unknown"


def validate_timeout(timeout: object) -> float:
    """Validate and convert the socket timeout value (in seconds)."""
    try:
        value = float(timeout)
    except (TypeError, ValueError) as exc:
        raise ValidationError(
            f"Timeout must be a number between {MIN_TIMEOUT_SECONDS} and {MAX_TIMEOUT_SECONDS} seconds."
        ) from exc

    if value < MIN_TIMEOUT_SECONDS or value > MAX_TIMEOUT_SECONDS:
        raise ValidationError(
            f"Timeout must be between {MIN_TIMEOUT_SECONDS} and {MAX_TIMEOUT_SECONDS} seconds."
        )
    return round(value, 2)


def resolve_target(target: str) -> Tuple[str, str, int]:
    """
    Validate an IP address or hostname and resolve it to an IP address.

    Returns:
        A tuple of (cleaned_target, resolved_ip, socket_family).
    Raises:
        ValidationError: If the target is empty, malformed, or cannot be resolved.
    """
    if not isinstance(target, str):
        raise ValidationError("Target host must be a text string.")

    cleaned = target.strip()
    if not cleaned:
        raise ValidationError("Please enter an IP address or hostname (for example: 127.0.0.1 or localhost).")

    # Reject URLs like "http://example.com" with a helpful message for beginners.
    if "://" in cleaned or "/" in cleaned or " " in cleaned:
        raise ValidationError(
            "Enter only a hostname or IP address without 'http://', spaces, or paths (for example: localhost)."
        )

    # 1. Check if the input is already a valid IPv4 or IPv6 address.
    try:
        ip_obj = ipaddress.ip_address(cleaned)
        family = socket.AF_INET6 if ip_obj.version == 6 else socket.AF_INET
        return cleaned, str(ip_obj), family
    except ValueError:
        pass

    # 2. Otherwise, validate hostname format before performing DNS lookup.
    if not HOSTNAME_REGEX.match(cleaned):
        raise ValidationError(
            f"'{cleaned}' is not a valid IP address or hostname."
        )

    # 3. Resolve hostname to IP using socket.getaddrinfo (prefer IPv4 first for clarity).
    try:
        addr_info = socket.getaddrinfo(cleaned, None, family=socket.AF_INET, type=socket.SOCK_STREAM)
    except socket.gaierror:
        try:
            addr_info = socket.getaddrinfo(cleaned, None, family=socket.AF_INET6, type=socket.SOCK_STREAM)
        except socket.gaierror as exc:
            raise ValidationError(
                f"Could not resolve hostname '{cleaned}'. Check the spelling or your network connection."
            ) from exc

    if not addr_info:
        raise ValidationError(f"No IP addresses found for hostname '{cleaned}'.")

    first_family = addr_info[0][0]
    resolved_ip = addr_info[0][4][0]
    return cleaned, resolved_ip, first_family


def parse_ports(port_input: str) -> List[int]:
    """
    Parse a string of port numbers and/or ranges into a sorted list of unique ports.

    Supported formats:
        - Single port: "80"
        - Comma-separated: "22, 80, 443"
        - Range: "8000-8005"
        - Mixed: "22, 80, 443, 8000-8005"

    Raises:
        ValidationError: On invalid syntax, out-of-range ports, or exceeding MAX_PORTS_PER_SCAN.
    """
    if not isinstance(port_input, str):
        raise ValidationError("Ports must be provided as text (for example: 22, 80, 443).")

    cleaned = port_input.strip()
    if not cleaned:
        raise ValidationError("Please enter at least one port number or range (for example: 22, 80, 443).")

    tokens = [token.strip() for token in cleaned.split(",")]
    if any(token == "" for token in tokens):
        raise ValidationError("Port list contains an empty entry (check for extra commas).")

    parsed_ports: set[int] = set()

    for token in tokens:
        if "-" in token:
            parts = token.split("-")
            if len(parts) != 2 or not parts[0].strip().isdigit() or not parts[1].strip().isdigit():
                raise ValidationError(
                    f"Invalid port range '{token}'. Use 'start-end' like '8000-8005'."
                )
            start_port = int(parts[0].strip())
            end_port = int(parts[1].strip())

            if not (1 <= start_port <= 65535 and 1 <= end_port <= 65535):
                raise ValidationError(
                    f"Port numbers in '{token}' must be between 1 and 65535."
                )
            if start_port > end_port:
                raise ValidationError(
                    f"Invalid port range '{token}': starting port ({start_port}) cannot be greater than ending port ({end_port})."
                )
            if (end_port - start_port + 1) > MAX_PORTS_PER_SCAN:
                raise ValidationError(
                    f"Range '{token}' is too large. To avoid aggressive scanning, please scan at most {MAX_PORTS_PER_SCAN} ports at a time."
                )

            parsed_ports.update(range(start_port, end_port + 1))
        else:
            if not token.isdigit():
                raise ValidationError(
                    f"Invalid port '{token}'. Ports must be whole numbers between 1 and 65535."
                )
            port_num = int(token)
            if not (1 <= port_num <= 65535):
                raise ValidationError(
                    f"Port {port_num} is out of range. Valid TCP ports are 1 through 65535."
                )
            parsed_ports.add(port_num)

        if len(parsed_ports) > MAX_PORTS_PER_SCAN:
            raise ValidationError(
                f"Too many ports selected. To keep scanning safe and non-aggressive, the limit is {MAX_PORTS_PER_SCAN} ports per scan."
            )

    return sorted(parsed_ports)


def check_single_port(
    resolved_ip: str,
    port: int,
    family: int = socket.AF_INET,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
) -> PortResult:
    """
    Attempt a TCP connection to one port and classify its status.

    Why we use `sock.connect()` instead of `sock.connect_ex()` here:
    On Windows, calling `sock.settimeout()` with `connect_ex()` can immediately
    return error 10035 (WSAEWOULDBLOCK) instead of waiting for the timeout or
    connection refusal. Using `sock.connect()` inside a try/except block properly
    waits up to `timeout` seconds and raises standard Python exceptions:
      - No exception         -> OPEN (TCP handshake succeeded)
      - ConnectionRefusedError -> CLOSED (target sent TCP RST)
      - TimeoutError         -> FILTERED (no response before timeout)
    """
    service = get_service_name(port)
    start_time = time.perf_counter()

    # Create a new TCP socket (SOCK_STREAM) for this port check.
    sock = socket.socket(family, socket.SOCK_STREAM)
    sock.settimeout(timeout)

    try:
        # IPv6 connect tuples require 4 elements on some platforms, while IPv4 takes 2.
        address = (resolved_ip, port, 0, 0) if family == socket.AF_INET6 else (resolved_ip, port)
        sock.connect(address)
        elapsed_ms = round((time.perf_counter() - start_time) * 1000, 2)
        return PortResult(
            port=port,
            protocol="TCP",
            service=service,
            status="OPEN",
            response_ms=elapsed_ms,
            reason="TCP 3-way handshake succeeded (port is accepting connections).",
        )

    except ConnectionRefusedError:
        elapsed_ms = round((time.perf_counter() - start_time) * 1000, 2)
        return PortResult(
            port=port,
            protocol="TCP",
            service=service,
            status="CLOSED",
            response_ms=elapsed_ms,
            reason="Connection actively refused by target (TCP RST received).",
        )

    except (TimeoutError, socket.timeout):
        elapsed_ms = round((time.perf_counter() - start_time) * 1000, 2)
        return PortResult(
            port=port,
            protocol="TCP",
            service=service,
            status="FILTERED",
            response_ms=elapsed_ms,
            reason=f"Connection timed out after {timeout}s (likely filtered by a firewall or packet dropped).",
        )

    except OSError as exc:
        elapsed_ms = round((time.perf_counter() - start_time) * 1000, 2)
        err_no = getattr(exc, "errno", None)

        # Common OS error codes indicating firewall blocking or unreachable routes.
        filtered_errnos = {
            errno.EHOSTUNREACH,
            errno.ENETUNREACH,
            errno.EACCES,
            errno.EPERM,
            10051,  # WSAENETUNREACH (Windows)
            10060,  # WSAETIMEDOUT (Windows)
            10065,  # WSAEHOSTUNREACH (Windows)
        }
        closed_errnos = {
            errno.ECONNREFUSED,
            errno.ECONNRESET,
            10061,  # WSAECONNREFUSED (Windows)
        }

        if err_no in closed_errnos:
            status = "CLOSED"
            reason = "Connection refused or reset by target."
        elif err_no in filtered_errnos:
            status = "FILTERED"
            reason = f"Network/host unreachable or blocked ({exc.strerror or err_no})."
        else:
            status = "FILTERED"
            reason = f"Connection could not be completed ({exc})."

        return PortResult(
            port=port,
            protocol="TCP",
            service=service,
            status=status,
            response_ms=elapsed_ms,
            reason=reason,
        )

    finally:
        # Always close the socket to avoid leaking file descriptors.
        sock.close()


def scan_ports(
    target: str,
    ports_input: str,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
) -> ScanSummary:
    """
    Validate inputs, resolve target, scan requested TCP ports, and return a ScanSummary.
    """
    cleaned_target, resolved_ip, family = resolve_target(target)
    ports = parse_ports(ports_input)
    valid_timeout = validate_timeout(timeout)

    scan_start = time.perf_counter()
    worker_count = min(MAX_WORKERS, len(ports))
    raw_results: List[PortResult] = []

    # Use a bounded thread pool so scanning is responsive without flooding the target.
    with ThreadPoolExecutor(max_workers=worker_count) as executor:
        futures = [
            executor.submit(check_single_port, resolved_ip, port, family, valid_timeout)
            for port in ports
        ]
        for future in as_completed(futures):
            raw_results.append(future.result())

    # Sort results in ascending port order for a clean table display.
    raw_results.sort(key=lambda item: item.port)

    total_duration_ms = round((time.perf_counter() - scan_start) * 1000, 2)
    open_count = sum(1 for r in raw_results if r.status == "OPEN")
    closed_count = sum(1 for r in raw_results if r.status == "CLOSED")
    filtered_count = sum(1 for r in raw_results if r.status == "FILTERED")

    return ScanSummary(
        target=cleaned_target,
        resolved_ip=resolved_ip,
        address_family="IPv6" if family == socket.AF_INET6 else "IPv4",
        timeout_seconds=valid_timeout,
        total_ports=len(raw_results),
        open_count=open_count,
        closed_count=closed_count,
        filtered_count=filtered_count,
        duration_ms=total_duration_ms,
        results=[asdict(item) for item in raw_results],
    )


def format_ports_summary(ports: Iterable[int]) -> str:
    """Helper to convert a list of ports into a readable comma-separated preview."""
    return ", ".join(str(p) for p in ports)
