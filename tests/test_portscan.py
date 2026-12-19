"""Unit tests for Simple Port Scanner."""

import io
import json
import os
import socket
import tempfile
import threading
import unittest
from contextlib import redirect_stderr, redirect_stdout

import portscan


class TestPortParser(unittest.TestCase):
    def test_single_port(self):
        self.assertEqual(portscan.parse_ports("80"), [80])

    def test_comma_separated_ports(self):
        self.assertEqual(portscan.parse_ports("22, 80, 443"), [22, 80, 443])

    def test_port_range(self):
        self.assertEqual(portscan.parse_ports("8080-8083"), [8080, 8081, 8082, 8083])

    def test_combined_syntax(self):
        self.assertEqual(portscan.parse_ports("22, 80-82, 443"), [22, 80, 81, 82, 443])

    def test_all_ports_keyword(self):
        all_dash = portscan.parse_ports("-")
        all_word = portscan.parse_ports("all")
        self.assertEqual(len(all_dash), 65535)
        self.assertEqual(all_dash[0], 1)
        self.assertEqual(all_dash[-1], 65535)
        self.assertEqual(all_dash, all_word)

    def test_deduplication_and_sorting(self):
        self.assertEqual(portscan.parse_ports("443, 80, 80, 22"), [22, 80, 443])

    def test_invalid_range_inverted(self):
        with self.assertRaises(ValueError):
            portscan.parse_ports("100-50")

    def test_invalid_port_number(self):
        with self.assertRaises(ValueError):
            portscan.parse_ports("0")
        with self.assertRaises(ValueError):
            portscan.parse_ports("70000")
        with self.assertRaises(ValueError):
            portscan.parse_ports("22,,80")


class TestTargetExpansion(unittest.TestCase):
    def test_single_ip(self):
        self.assertEqual(portscan.expand_target("192.168.1.1"), ["192.168.1.1"])

    def test_hostname(self):
        self.assertEqual(portscan.expand_target("example.com"), ["example.com"])

    def test_cidr_expansion(self):
        # /30 yields 2 usable host addresses (.1 and .2)
        hosts = portscan.expand_target("192.168.1.0/30")
        self.assertEqual(hosts, ["192.168.1.1", "192.168.1.2"])

    def test_oversized_cidr_raises(self):
        with self.assertRaises(ValueError):
            portscan.expand_target("10.0.0.0/8")

    def test_ip_range_expansion(self):
        hosts = portscan.expand_target("10.0.0.1-10.0.0.3")
        self.assertEqual(hosts, ["10.0.0.1", "10.0.0.2", "10.0.0.3"])

    def test_ip_range_suffix(self):
        hosts = portscan.expand_target("10.0.0.1-3")
        self.assertEqual(hosts, ["10.0.0.1", "10.0.0.2", "10.0.0.3"])

    def test_ipv6_range_expansion(self):
        hosts = portscan.expand_target("2001:db8::1-2001:db8::3")
        self.assertEqual(hosts, ["2001:db8::1", "2001:db8::2", "2001:db8::3"])

    def test_oversized_ip_range_raises(self):
        with self.assertRaises(ValueError):
            portscan.expand_target("10.0.0.1-10.2.0.1")

    def test_inverted_ip_range_raises(self):
        with self.assertRaises(ValueError):
            portscan.expand_target("10.0.0.10-10.0.0.1")

    def test_load_targets_file(self):
        with tempfile.NamedTemporaryFile("w+", delete=False, encoding="utf-8") as tmp:
            tmp.write("# Comment line\n")
            tmp.write("192.168.1.10\n\n")
            tmp.write("example.com\n")
            tmp_path = tmp.name

        try:
            loaded = portscan.load_targets([], targets_file=tmp_path)
            self.assertEqual(loaded, ["192.168.1.10", "example.com"])
        finally:
            if os.path.exists(tmp_path):
                os.remove(tmp_path)


class TestNetworkScanning(unittest.TestCase):
    def test_tcp_scan_and_passive_banner(self):
        server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server.bind(("127.0.0.1", 0))
        server.listen(1)
        port = server.getsockname()[1]

        def handle():
            conn, _ = server.accept()
            with conn:
                conn.sendall(b"SSH-2.0-TestServer\r\n")

        thread = threading.Thread(target=handle, daemon=True)
        thread.start()

        try:
            res = portscan.scan_port("127.0.0.1", "127.0.0.1", port, timeout=1.0, do_banner=True)
            self.assertTrue(res.is_open)
            self.assertEqual(res.effective_state, "open")
            self.assertEqual(res.protocol, "tcp")
            self.assertIn("SSH-2.0-TestServer", res.banner)
        finally:
            server.close()
            thread.join(timeout=1.0)

    def test_tcp_closed_port(self):
        # Bind and immediately close to get a free closed port
        probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        probe.bind(("127.0.0.1", 0))
        closed_port = probe.getsockname()[1]
        probe.close()

        res = portscan.scan_port("127.0.0.1", "127.0.0.1", closed_port, timeout=0.5)
        self.assertFalse(res.is_open)
        self.assertEqual(res.effective_state, "closed")

    def test_udp_scan_open_response(self):
        udp_srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        udp_srv.bind(("127.0.0.1", 0))
        port = udp_srv.getsockname()[1]

        def handle():
            data, addr = udp_srv.recvfrom(1024)
            if data:
                udp_srv.sendto(b"PONG-UDP-BANNER", addr)

        thread = threading.Thread(target=handle, daemon=True)
        thread.start()

        try:
            res = portscan.scan_udp_port("127.0.0.1", "127.0.0.1", port, timeout=1.0, do_banner=True)
            self.assertTrue(res.is_open)
            self.assertEqual(res.protocol, "udp")
            self.assertEqual(res.effective_state, "open")
            self.assertEqual(res.banner, "PONG-UDP-BANNER")
        finally:
            udp_srv.close()
            thread.join(timeout=1.0)

    def test_resolve_target_unresolvable(self):
        self.assertEqual(portscan.resolve_target("nonexistent.invalid.localdomain"), [])


class TestExportAndCLI(unittest.TestCase):
    def setUp(self):
        portscan.Colors.disable()
        self.sample_results = [
            portscan.ScanResult(
                host="web.local",
                ip="127.0.0.1",
                port=80,
                is_open=True,
                elapsed_ms=1.2,
                reason="connected",
                service="http",
                banner="Apache/2.4.52",
            ),
            portscan.ScanResult(
                host="web.local",
                ip="127.0.0.1",
                port=443,
                is_open=False,
                elapsed_ms=0.5,
                reason="refused",
                service="https",
            ),
        ]

    def tearDown(self):
        portscan.Colors.enable()

    def test_json_export_and_open_only(self):
        with tempfile.NamedTemporaryFile("w+", delete=False, suffix=".json") as tmp:
            tmp_path = tmp.name

        try:
            portscan.export_results(
                self.sample_results, tmp_path, fmt="json", show_banner=True, open_only=True
            )
            with open(tmp_path, "r", encoding="utf-8") as f:
                data = json.load(f)
            self.assertEqual(len(data), 1)
            self.assertEqual(data[0]["port"], 80)
            self.assertEqual(data[0]["state"], "open")
            self.assertEqual(data[0]["banner"], "Apache/2.4.52")
        finally:
            if os.path.exists(tmp_path):
                os.remove(tmp_path)

    def test_csv_export(self):
        with tempfile.NamedTemporaryFile("w+", delete=False, suffix=".csv") as tmp:
            tmp_path = tmp.name

        try:
            portscan.export_results(self.sample_results, tmp_path, fmt="csv", show_banner=True)
            with open(tmp_path, "r", encoding="utf-8") as f:
                lines = f.readlines()
            self.assertIn("host,ip,port,protocol,state,service,elapsed_ms,reason,banner\n", lines[0])
            self.assertIn("web.local,127.0.0.1,80,tcp,open,http", lines[1])
        finally:
            if os.path.exists(tmp_path):
                os.remove(tmp_path)

    def test_table_export_includes_host_and_ip(self):
        with tempfile.NamedTemporaryFile("w+", delete=False, suffix=".txt") as tmp:
            tmp_path = tmp.name

        try:
            portscan.export_results(self.sample_results, tmp_path, fmt="table", show_banner=True)
            with open(tmp_path, "r", encoding="utf-8") as f:
                content = f.read()
            self.assertIn("HOST", content)
            self.assertIn("IP", content)
            self.assertIn("web.local", content)
            self.assertIn("127.0.0.1", content)
            self.assertIn("80/tcp", content)
        finally:
            if os.path.exists(tmp_path):
                os.remove(tmp_path)

    def test_cli_end_to_end_local_server(self):
        server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server.bind(("127.0.0.1", 0))
        server.listen(1)
        port = server.getsockname()[1]

        def handle():
            conn, _ = server.accept()
            with conn:
                conn.sendall(b"HTTP/1.0 200 OK\r\nServer: TestHTTP/1.0\r\n\r\n")

        thread = threading.Thread(target=handle, daemon=True)
        thread.start()

        with tempfile.NamedTemporaryFile("w+", delete=False, suffix=".json") as tmp:
            out_path = tmp.name

        stdout_buf = io.StringIO()
        stderr_buf = io.StringIO()
        try:
            with redirect_stdout(stdout_buf), redirect_stderr(stderr_buf):
                rc = portscan.main(
                    ["127.0.0.1", "-p", str(port), "--banner", "--no-color", "-o", out_path]
                )
            self.assertEqual(rc, 0)
            with open(out_path, "r", encoding="utf-8") as f:
                data = json.load(f)
            self.assertEqual(len(data), 1)
            self.assertTrue(data[0]["is_open"])
            self.assertEqual(data[0]["banner"], "Server: TestHTTP/1.0")
        finally:
            server.close()
            thread.join(timeout=1.0)
            if os.path.exists(out_path):
                os.remove(out_path)

    def test_cli_version_and_validation(self):
        with redirect_stdout(io.StringIO()):
            with self.assertRaises(SystemExit) as ctx:
                portscan.main(["--version"])
            self.assertEqual(ctx.exception.code, 0)

        with redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit) as ctx:
                portscan.main(["127.0.0.1", "--top-ports", "999"])
            self.assertEqual(ctx.exception.code, 2)


if __name__ == "__main__":
    unittest.main()
