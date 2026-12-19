#!/usr/bin/env python3
"""Fast, lightweight cross-platform TCP/UDP port scanner and banner grabber.

This program uses only Python's standard library so it runs out-of-the-box
on Linux, macOS, and Windows without installing third-party packages.
"""

from __future__ import annotations

import argparse
import csv
import ipaddress
import json
import os
import socket
import ssl
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import asdict, dataclass
from typing import Sequence

__version__ = "1.2.0"

MAX_EXPANDED_HOSTS = 65536

DEFAULT_PORTS = (
    21,
    22,
    23,
    25,
    53,
    80,
    110,
    111,
    135,
    139,
    143,
    443,
    445,
    993,
    995,
    1433,
    1521,
    3306,
    3389,
    5432,
    5900,
    8080,
)

TOP_100_PORTS = (
    7, 9, 13, 21, 22, 23, 25, 26, 37, 53, 79, 80, 81, 88, 106, 110, 111, 113,
    119, 135, 139, 143, 144, 179, 199, 389, 427, 443, 444, 445, 465, 513, 514,
    515, 543, 544, 548, 554, 587, 631, 646, 873, 990, 993, 995, 1025, 1026,
    1027, 1028, 1029, 1110, 1433, 1521, 1720, 1723, 1755, 1900, 2000, 2001,
    2049, 2121, 2717, 3000, 3128, 3306, 3389, 3986, 4899, 5000, 5009, 5051,
    5060, 5101, 5190, 5357, 5432, 5631, 5666, 5800, 5900, 6000, 6001, 6646,
    7070, 8000, 8008, 8009, 8080, 8081, 8443, 8888, 9100, 9999, 10000, 32768,
    49152, 49153, 49154, 49155, 49156,
)

HTTP_PORTS = frozenset({80, 81, 8000, 8008, 8080, 8081, 8888, 3000, 5000})
HTTPS_PORTS = frozenset({443, 8443, 9443})
TLS_PORTS = HTTPS_PORTS | frozenset({465, 636, 853, 990, 993, 995})


class Colors:
    """ANSI color codes with runtime enable/disable support."""

    GREEN = "\033[92m"
    RED = "\033[91m"
    YELLOW = "\033[93m"
    CYAN = "\033[96m"
    BOLD = "\033[1m"
    DIM = "\033[2m"
    RESET = "\033[0m"

    @classmethod
    def enable(cls) -> None:
        """Restore default ANSI escape sequences."""
        cls.GREEN = "\033[92m"
        cls.RED = "\033[91m"
        cls.YELLOW = "\033[93m"
        cls.CYAN = "\033[96m"
        cls.BOLD = "\033[1m"
        cls.DIM = "\033[2m"
        cls.RESET = "\033[0m"

    @classmethod
    def disable(cls) -> None:
        """Clear ANSI escape sequences for plain-text output."""
        cls.GREEN = ""
        cls.RED = ""
        cls.YELLOW = ""
        cls.CYAN = ""
        cls.BOLD = ""
        cls.DIM = ""
        cls.RESET = ""


def init_colors(no_color: bool = False) -> None:
    """Initialize terminal color support."""
    if no_color or os.environ.get("NO_COLOR") or not sys.stdout.isatty():
        Colors.disable()
        return

    Colors.enable()
    if sys.platform == "win32":
        # Enable VT100 escape sequence processing on Windows console
        try:
            os.system("")
        except Exception:
            Colors.disable()


@dataclass(frozen=True)
class ScanResult:
    """Result for one TCP or UDP port on a target host."""

    host: str
    ip: str
    port: int
    is_open: bool
    elapsed_ms: float
    reason: str
    service: str
    banner: str = ""
    protocol: str = "tcp"
    state: str = ""

    @property
    def effective_state(self) -> str:
        """Return normalized port state string."""
        if self.state:
            return self.state
        return "open" if self.is_open else "closed"

    def to_dict(self) -> dict:
        data = asdict(self)
        data["state"] = self.effective_state
        return data


class RateLimiter:
    """Thread-safe token-interval rate limiter for outbound probes."""

    def __init__(self, rate_per_sec: float) -> None:
        self._interval = 1.0 / rate_per_sec if rate_per_sec > 0 else 0.0
        self._lock = threading.Lock()
        self._next_allowed = 0.0

    def acquire(self) -> None:
        if self._interval <= 0:
            return
        with self._lock:
            now = time.monotonic()
            wait = self._next_allowed - now
            if wait > 0:
                self._next_allowed += self._interval
            else:
                self._next_allowed = now + self._interval
                wait = 0.0
        if wait > 0:
            time.sleep(wait)


def parse_ports(value: str) -> list[int]:
    """Parse comma-separated ports and ranges (e.g. '80,443,8000-8010') into sorted unique ints."""
    cleaned = value.strip().lower()
    if cleaned in ("-", "all"):
        return list(range(1, 65536))

    ports: set[int] = set()
    for item in value.split(","):
        item = item.strip()
        if not item:
            raise ValueError("port list contains an empty item")

        if "-" in item:
            pieces = item.split("-")
            if len(pieces) != 2:
                raise ValueError(f"invalid port range: {item}")
            try:
                first, last = (int(piece.strip()) for piece in pieces)
            except ValueError as exc:
                raise ValueError(f"invalid port range: {item}") from exc
            if first > last:
                raise ValueError(f"port range must start at its lower value: {item}")
            if first < 1 or last > 65535:
                raise ValueError(f"ports must be between 1 and 65535: {item}")
            ports.update(range(first, last + 1))
        else:
            try:
                ports.add(int(item))
            except ValueError as exc:
                raise ValueError(f"invalid port: {item}") from exc

    invalid = sorted(port for port in ports if not 1 <= port <= 65535)
    if invalid:
        raise ValueError(
            "ports must be between 1 and 65535: "
            + ", ".join(str(port) for port in invalid[:5])
        )

    return sorted(ports)


def expand_target(target: str) -> list[str]:
    """Expand a single target string (hostname, IP, CIDR subnet, or IP range)."""
    target = target.strip()
    if not target:
        return []

    # Check for CIDR notation (e.g. 192.168.1.0/24)
    if "/" in target:
        try:
            network = ipaddress.ip_network(target, strict=False)
        except ValueError:
            network = None

        if network is not None:
            if network.num_addresses > MAX_EXPANDED_HOSTS:
                raise ValueError(
                    f"CIDR range too large: {target} (maximum {MAX_EXPANDED_HOSTS} hosts)"
                )
            if network.num_addresses == 1:
                return [str(network.network_address)]
            hosts = list(network.hosts())
            if not hosts:
                return [str(ip) for ip in network]
            return [str(ip) for ip in hosts]

    # Check for IP ranges (e.g. 192.168.1.1-192.168.1.10 or 192.168.1.1-10)
    if "-" in target and not target.startswith("-"):
        parts = target.split("-", 1)
        start_str = parts[0].strip()
        end_str = parts[1].strip()
        start_ip = None
        end_ip = None
        try:
            start_ip = ipaddress.ip_address(start_str)
            if start_ip.version == 4 and end_str.isdigit():
                prefix = start_str.rsplit(".", 1)[0]
                end_ip = ipaddress.ip_address(f"{prefix}.{end_str}")
            else:
                end_ip = ipaddress.ip_address(end_str)
        except ValueError:
            start_ip = None
            end_ip = None

        if start_ip is not None and end_ip is not None:
            if start_ip.version != end_ip.version:
                raise ValueError(f"IP range mixes IPv4 and IPv6: {target}")
            if int(start_ip) > int(end_ip):
                raise ValueError(f"IP range start is greater than end: {target}")
            if int(end_ip) - int(start_ip) + 1 > MAX_EXPANDED_HOSTS:
                raise ValueError(
                    f"IP range too large: {target} (maximum {MAX_EXPANDED_HOSTS} hosts)"
                )
            return [
                str(ipaddress.ip_address(ip_num))
                for ip_num in range(int(start_ip), int(end_ip) + 1)
            ]

    return [target]


def load_targets(targets: Sequence[str], targets_file: str | None = None) -> list[str]:
    """Combine positional targets and target file entries into an expanded target list."""
    resolved_list: list[str] = []
    seen: set[str] = set()

    def add_target(raw: str) -> None:
        for t in expand_target(raw):
            if t not in seen:
                seen.add(t)
                resolved_list.append(t)

    for target in targets:
        add_target(target)

    if targets_file:
        try:
            with open(targets_file, "r", encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if line and not line.startswith("#"):
                        add_target(line)
        except OSError as exc:
            raise ValueError(f"Failed to read targets file {targets_file!r}: {exc}") from exc

    return resolved_list


def service_name(port: int, protocol: str = "tcp") -> str:
    """Return local TCP/UDP service name when known."""
    try:
        return socket.getservbyport(port, protocol)
    except OSError:
        return "unknown"


def resolve_target(host: str, family: str = "any") -> list[str]:
    """Resolve a target hostname and return unique IP addresses (IPv4 preferred by default)."""
    if family == "ipv4":
        af = socket.AF_INET
    elif family == "ipv6":
        af = socket.AF_INET6
    else:
        af = socket.AF_UNSPEC

    try:
        addresses = {
            result[4][0]
            for result in socket.getaddrinfo(host, None, family=af, type=socket.SOCK_STREAM)
        }
        return sorted(addresses, key=lambda addr: (1 if ":" in addr else 0, addr))
    except socket.gaierror:
        return []


def _extract_banner_line(raw: bytes) -> str:
    """Decode and pick the most informative single-line banner snippet."""
    text = raw.decode("utf-8", errors="replace").strip()
    if not text:
        return ""
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    for line in lines:
        if line.lower().startswith("server:"):
            return line[:60]
    return lines[0][:60] if lines else ""


def _probe_tls_banner(sock: socket.socket, host: str, port: int) -> str:
    """Perform TLS handshake and extract HTTPS Server header or TLS protocol version."""
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    server_hostname = host
    try:
        ipaddress.ip_address(host)
        server_hostname = ""
    except ValueError:
        pass

    try:
        with context.wrap_socket(
            sock,
            server_hostname=server_hostname or None,
        ) as tls_sock:
            tls_sock.settimeout(0.8)
            tls_ver = tls_sock.version() or "TLS"
            if port in HTTPS_PORTS:
                probe = (
                    f"HEAD / HTTP/1.0\r\nHost: {host}\r\n"
                    f"User-Agent: SimplePortScan/{__version__}\r\n\r\n"
                )
                tls_sock.sendall(probe.encode("utf-8"))
                data = tls_sock.recv(1024)
                banner = _extract_banner_line(data)
                if banner:
                    return f"{banner} [{tls_ver}]"[:60]
            else:
                try:
                    data = tls_sock.recv(1024)
                    banner = _extract_banner_line(data)
                    if banner:
                        return f"{banner} [{tls_ver}]"[:60]
                except (socket.timeout, OSError):
                    pass
            return tls_ver
    except (ssl.SSLError, socket.timeout, OSError):
        return ""


def grab_banner(sock: socket.socket, host: str, port: int) -> str:
    """Retrieve service banner on an established TCP connection (supports TLS ports)."""
    sock.settimeout(0.8)

    if port in TLS_PORTS:
        tls_banner = _probe_tls_banner(sock, host, port)
        if tls_banner:
            return tls_banner

    # 1. Passive receive (SSH, FTP, SMTP, POP3 send banner immediately)
    try:
        data = sock.recv(1024)
        if data:
            banner = _extract_banner_line(data)
            if banner:
                return banner
    except (socket.timeout, OSError):
        pass

    # 2. Active probe if passive receive was empty
    try:
        if port in HTTP_PORTS:
            probe = (
                f"HEAD / HTTP/1.0\r\nHost: {host}\r\n"
                f"User-Agent: SimplePortScan/{__version__}\r\n\r\n"
            )
            sock.sendall(probe.encode("utf-8"))
        else:
            sock.sendall(b"\r\n\r\n")

        data = sock.recv(1024)
        if data:
            return _extract_banner_line(data)
    except (socket.timeout, OSError):
        pass

    return ""


def scan_port(
    host: str,
    ip: str,
    port: int,
    timeout: float,
    do_banner: bool = False,
) -> ScanResult:
    """Attempt one TCP connection and optionally grab the service banner."""
    started = time.perf_counter()
    is_open = False
    reason = "closed"
    banner = ""
    service = service_name(port, "tcp")

    target_addr = ip if ip else host
    try:
        with socket.create_connection((target_addr, port), timeout=timeout) as sock:
            is_open = True
            reason = "connected"
            if do_banner:
                banner = grab_banner(sock, host, port)
    except socket.timeout:
        reason = "timeout"
    except ConnectionRefusedError:
        reason = "refused"
    except OSError as exc:
        reason = exc.strerror or exc.__class__.__name__

    elapsed_ms = (time.perf_counter() - started) * 1000
    return ScanResult(
        host=host,
        ip=ip or host,
        port=port,
        is_open=is_open,
        elapsed_ms=elapsed_ms,
        reason=reason,
        service=service,
        banner=banner,
        protocol="tcp",
        state="open" if is_open else "closed",
    )


def _udp_probe_payload(port: int) -> bytes:
    """Return a lightweight protocol-appropriate probe payload for UDP ports."""
    if port == 53:
        # Minimal DNS standard query for version.bind / example
        return (
            b"\xaa\xaa\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
            b"\x07example\x03com\x00\x00\x01\x00\x01"
        )
    if port == 123:
        # NTP v3 client mode packet (48 bytes)
        return b"\x1b" + b"\x00" * 47
    return b"\r\n"


def scan_udp_port(
    host: str,
    ip: str,
    port: int,
    timeout: float,
    do_banner: bool = False,
) -> ScanResult:
    """Best-effort UDP port check using connected datagram sockets."""
    started = time.perf_counter()
    target_addr = ip if ip else host
    family = socket.AF_INET6 if ":" in target_addr else socket.AF_INET
    service = service_name(port, "udp")
    is_open = False
    state = "open|filtered"
    reason = "no-response"
    banner = ""

    try:
        with socket.socket(family, socket.SOCK_DGRAM) as sock:
            sock.settimeout(timeout)
            sock.connect((target_addr, port))
            sock.send(_udp_probe_payload(port))
            data = sock.recv(1024)
            is_open = True
            state = "open"
            reason = "response"
            if do_banner and data:
                banner = _extract_banner_line(data)
    except ConnectionRefusedError:
        state = "closed"
        reason = "icmp-port-unreachable"
    except socket.timeout:
        state = "open|filtered"
        reason = "timeout"
    except OSError as exc:
        state = "closed"
        reason = exc.strerror or exc.__class__.__name__

    elapsed_ms = (time.perf_counter() - started) * 1000
    return ScanResult(
        host=host,
        ip=ip or host,
        port=port,
        is_open=is_open,
        elapsed_ms=elapsed_ms,
        reason=reason,
        service=service,
        banner=banner,
        protocol="udp",
        state=state,
    )


def format_row(
    result: ScanResult,
    show_banner: bool = False,
    show_host: bool = False,
) -> str:
    """Format a single ScanResult for terminal display with ANSI colors."""
    state = result.effective_state
    if state == "open":
        state_color = f"{Colors.GREEN}{state:<15}{Colors.RESET}"
    elif state == "open|filtered":
        state_color = f"{Colors.YELLOW}{state:<15}{Colors.RESET}"
    else:
        state_color = f"{Colors.RED}{state:<15}{Colors.RESET}"

    port_label = f"{result.port}/{result.protocol}"
    port_str = f"{Colors.CYAN}{port_label:<11}{Colors.RESET}"
    svc_str = f"{result.service:<14}"
    detail = f"{result.elapsed_ms:.1f} ms"
    if not result.is_open:
        detail += f" ({result.reason})"

    prefix = f"{result.host:<22}" if show_host else ""
    if show_banner:
        banner_display = (
            f"{result.banner:<28}"
            if result.banner
            else f"{Colors.DIM}{'-':<28}{Colors.RESET}"
        )
        return f"{prefix}{port_str}{state_color}{svc_str}{banner_display}{detail}"
    return f"{prefix}{port_str}{state_color}{svc_str}{detail}"


def export_results(
    results: list[ScanResult],
    output_path: str,
    fmt: str,
    show_banner: bool = False,
    open_only: bool = False,
) -> None:
    """Export scan results to JSON, CSV, or formatted text."""
    filtered_results = [r for r in results if r.is_open] if open_only else results

    if fmt == "json":
        data = [r.to_dict() for r in filtered_results]
        with open(output_path, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2)
    elif fmt == "csv":
        fieldnames = [
            "host",
            "ip",
            "port",
            "protocol",
            "state",
            "service",
            "elapsed_ms",
            "reason",
        ]
        if show_banner:
            fieldnames.append("banner")

        with open(output_path, "w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=fieldnames)
            writer.writeheader()
            for r in filtered_results:
                row = r.to_dict()
                writer.writerow({k: row.get(k, "") for k in fieldnames})
    else:
        with open(output_path, "w", encoding="utf-8") as f:
            header = f"{'HOST':<22}{'IP':<18}{'PORT':<11}{'STATE':<15}{'SERVICE':<14}"
            if show_banner:
                header += f"{'BANNER':<28}"
            header += "DETAIL\n"
            f.write(header)
            f.write("-" * (len(header) + 5) + "\n")
            for r in filtered_results:
                state = r.effective_state
                detail = f"{r.elapsed_ms:.1f} ms"
                if not r.is_open:
                    detail += f" ({r.reason})"
                port_label = f"{r.port}/{r.protocol}"
                line = f"{r.host:<22}{r.ip:<18}{port_label:<11}{state:<15}{r.service:<14}"
                if show_banner:
                    line += f"{(r.banner or '-'):<28}"
                line += f"{detail}\n"
                f.write(line)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Fast, open-source TCP/UDP port scanner with banner grabbing and CIDR support.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""examples:
  python portscan.py 127.0.0.1
  python portscan.py 192.168.1.0/24 -p 22,80,443 --banner
  python portscan.py example.com --top-ports 50 -w 100 -o results.json
  python portscan.py -iL targets.txt -p 80,443,8080 --open-only -o open.csv
""",
    )
    parser.add_argument(
        "hosts",
        nargs="*",
        help="target IP(s), hostname(s), CIDR range (e.g. 192.168.1.0/24), or IP range",
    )
    parser.add_argument(
        "-iL",
        "--targets-file",
        help="path to file containing targets (one target per line)",
    )
    port_group = parser.add_mutually_exclusive_group()
    port_group.add_argument(
        "-p",
        "--ports",
        default=None,
        help="ports such as 22,80,443, a range such as 1-1024, or '-' / 'all' for 1-65535",
    )
    port_group.add_argument(
        "--all-ports",
        action="store_true",
        help="scan all 65535 ports (equivalent to -p 1-65535)",
    )
    port_group.add_argument(
        "--top-ports",
        type=int,
        default=None,
        help=f"scan the top N common ports (1-{len(TOP_100_PORTS)})",
    )
    parser.add_argument(
        "--udp",
        action="store_true",
        help="perform best-effort UDP scan instead of TCP connect scan",
    )
    ip_group = parser.add_mutually_exclusive_group()
    ip_group.add_argument(
        "-4",
        "--ipv4",
        action="store_true",
        help="force IPv4 address resolution",
    )
    ip_group.add_argument(
        "-6",
        "--ipv6",
        action="store_true",
        help="force IPv6 address resolution",
    )
    parser.add_argument(
        "-t",
        "--timeout",
        type=float,
        default=0.75,
        help="connection timeout in seconds (default: 0.75)",
    )
    parser.add_argument(
        "-w",
        "--workers",
        type=int,
        default=64,
        help="number of parallel checks (default: 64)",
    )
    parser.add_argument(
        "--rate-limit",
        type=float,
        default=0.0,
        help="maximum port probes per second across workers (0 = unlimited)",
    )
    parser.add_argument(
        "-b",
        "--banner",
        action="store_true",
        help="attempt service banner grabbing (including TLS) on open ports",
    )
    parser.add_argument(
        "--show-closed",
        action="store_true",
        help="also display closed and filtered/timed-out ports",
    )
    parser.add_argument(
        "--open-only",
        action="store_true",
        help="only include confirmed open ports when exporting to a file",
    )
    parser.add_argument(
        "-o",
        "--output",
        help="save results to file (auto-detects .json, .csv, or plain text)",
    )
    parser.add_argument(
        "-f",
        "--format",
        choices=["json", "csv", "table"],
        default=None,
        help="output format when saving to file (default: inferred from filename)",
    )
    parser.add_argument(
        "-q",
        "--quiet",
        action="store_true",
        help="minimal terminal output (only show discovered open ports)",
    )
    parser.add_argument(
        "--no-color",
        action="store_true",
        help="disable colored terminal output",
    )
    parser.add_argument(
        "-V",
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    init_colors(no_color=args.no_color)

    if not args.hosts and not args.targets_file:
        parser.error("no target specified. Provide host(s) or use -iL <file>.")
    if args.timeout <= 0:
        parser.error("--timeout must be greater than zero")
    if args.workers <= 0:
        parser.error("--workers must be greater than zero")
    if args.rate_limit < 0:
        parser.error("--rate-limit cannot be negative")

    if args.all_ports:
        ports = list(range(1, 65536))
    elif args.top_ports is not None:
        if not 1 <= args.top_ports <= len(TOP_100_PORTS):
            parser.error(f"--top-ports must be between 1 and {len(TOP_100_PORTS)}")
        ports = list(TOP_100_PORTS[: args.top_ports])
    elif args.ports:
        try:
            ports = parse_ports(args.ports)
        except ValueError as exc:
            parser.error(str(exc))
    else:
        ports = list(DEFAULT_PORTS)

    try:
        targets = load_targets(args.hosts, args.targets_file)
    except ValueError as exc:
        print(f"{Colors.RED}Target error: {exc}{Colors.RESET}", file=sys.stderr)
        return 2

    if not targets:
        print(f"{Colors.RED}No targets to scan.{Colors.RESET}", file=sys.stderr)
        return 2

    # Determine export format
    fmt = args.format
    if args.output and not fmt:
        ext = os.path.splitext(args.output)[1].lower()
        if ext == ".json":
            fmt = "json"
        elif ext == ".csv":
            fmt = "csv"
        else:
            fmt = "table"

    family = "ipv4" if args.ipv4 else "ipv6" if args.ipv6 else "any"
    proto_label = "UDP" if args.udp else "TCP"

    # Resolve targets upfront so DNS errors are reported once and tasks pool across all hosts
    resolved_targets: list[tuple[str, str]] = []
    unresolved_hosts: list[str] = []
    for host in targets:
        addresses = resolve_target(host, family=family)
        if not addresses:
            unresolved_hosts.append(host)
            if not args.quiet:
                print(
                    f"{Colors.YELLOW}[!] Could not resolve target: {host} (skipping){Colors.RESET}",
                    file=sys.stderr,
                )
            continue
        resolved_targets.append((host, addresses[0]))

    if not resolved_targets:
        print(f"{Colors.RED}No resolvable targets to scan.{Colors.RESET}", file=sys.stderr)
        return 2

    multi_host = len(resolved_targets) > 1
    total_tasks = len(resolved_targets) * len(ports)
    worker_count = min(args.workers, total_tasks)
    limiter = RateLimiter(args.rate_limit)
    scan_fn = scan_udp_port if args.udp else scan_port

    if not args.quiet:
        print(
            f"{Colors.BOLD}{Colors.CYAN}Simple Port Scanner v{__version__}{Colors.RESET} "
            f"| Mode: {proto_label} | Targets: {len(resolved_targets)} | Ports: {len(ports)} "
            f"| Timeout: {args.timeout:g}s | Workers: {worker_count}"
        )
        if not multi_host:
            host, ip = resolved_targets[0]
            addr_str = f" ({ip})" if ip != host else ""
            print(f"\n{Colors.BOLD}[*] Target: {host}{addr_str}{Colors.RESET}")
        else:
            print()

        header = f"{'HOST':<22}" if multi_host else ""
        header += f"{'PORT':<11}{'STATE':<15}{'SERVICE':<14}"
        if args.banner:
            header += f"{'BANNER':<28}"
        header += "DETAIL"
        print(f"{Colors.BOLD}{header}{Colors.RESET}")
        print("-" * (len(header) + 12))

    def run_one(host: str, ip: str, port: int) -> ScanResult:
        limiter.acquire()
        return scan_fn(host, ip, port, args.timeout, args.banner)

    host_order = {host: idx for idx, (host, _) in enumerate(resolved_targets)}
    all_results: list[ScanResult] = []
    interrupted = False

    executor = ThreadPoolExecutor(max_workers=worker_count)
    try:
        futures = [
            executor.submit(run_one, host, ip, port)
            for host, ip in resolved_targets
            for port in ports
        ]
        for future in as_completed(futures):
            res = future.result()
            all_results.append(res)
            if res.is_open or (not args.quiet and args.show_closed):
                print(format_row(res, show_banner=args.banner, show_host=multi_host))
    except KeyboardInterrupt:
        print(
            f"\n{Colors.YELLOW}[!] Scan interrupted by user. Stopping gracefully...{Colors.RESET}",
            file=sys.stderr,
        )
        interrupted = True
        executor.shutdown(wait=False, cancel_futures=True)
    else:
        executor.shutdown(wait=True)

    all_results.sort(key=lambda r: (host_order.get(r.host, 0), r.port))
    total_open = sum(r.is_open for r in all_results)

    if not args.quiet:
        print(
            f"\n{Colors.BOLD}{Colors.GREEN}Scan complete: {total_open} open port(s) "
            f"discovered across {len(resolved_targets)} target(s).{Colors.RESET}"
        )

    if args.output:
        try:
            export_results(
                all_results,
                args.output,
                fmt=fmt or "table",
                show_banner=args.banner,
                open_only=args.open_only,
            )
            if not args.quiet:
                print(
                    f"{Colors.GREEN}[+] Results successfully saved to {args.output} ({fmt}){Colors.RESET}"
                )
        except OSError as exc:
            print(f"{Colors.RED}Failed to write output file: {exc}{Colors.RESET}", file=sys.stderr)
            return 1

    return 0 if not interrupted else 130


if __name__ == "__main__":
    raise SystemExit(main())
