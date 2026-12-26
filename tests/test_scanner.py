"""Tests for the network scanner. They never scan a real network."""
import importlib
import json
import shutil
import socket
import struct
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from unittest import mock

import nmap

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from netscan import assistant, cve, names, network, report, scanner, traffic  # noqa: E402
from netscan.identify import display_name, identify  # noqa: E402


def make_device(**details):
    return {"ip": "10.0.0.5", "mac": "00:50:56:00:00:01", "hostname": "Unknown", "vendor": "Unknown",
            "os": "Unknown", "announced": "", "services": [], "is_new": False, "response_time": "1.0 ms", **details}


def fake_host(ports):
    """Build an Nmap result with the given open ports"""
    return nmap.PortScannerHostDict({
        "osmatch": [{"name": "Test OS", "accuracy": "95", "osclass": [{"type": "phone"}]}],
        "tcp": {port: {"state": "open", "name": name, "product": "", "version": "", "cpe": ""}
                for port, name in ports.items()}})


class NetworkTests(unittest.TestCase):
    def test_good_ports(self):
        self.assertEqual(network.validate_ports("80, 443,1-1024"), "80,443,1-1024")

    def test_bad_ports(self):
        for text in ["", "99999", "0", "100-50", "abc", "80 --script x", "-80"]:
            with self.subTest(text=text), self.assertRaises(ValueError):
                network.validate_ports(text)


class IdentifyTests(unittest.TestCase):
    def check(self, kind, confidence, ports=(), **details):
        self.assertEqual(identify(make_device(**details), ports)[:2], (kind, confidence))

    def test_device_types(self):
        self.check("Router", "Sure", is_gateway=True)
        self.check("TV", "Sure", services=["_googlecast._tcp.local"])
        self.check("TV", "Sure", announced="Living Room TV - Samsung")
        self.check("Phone", "Likely", ports={62078})
        self.check("Printer", "Likely", ports={9100})
        self.check("Camera", "Likely", vendor="Hangzhou Hikvision")
        self.check("Phone", "Guess", mac="9a:11:22:00:00:01")
        self.check("Unknown", "Unknown", mac="00:11:22:00:00:01")

    def test_name_shown(self):
        self.assertEqual(display_name(make_device(announced="Mona-iPhone.local", hostname="d1.home")), "Mona-iPhone")


class CveTests(unittest.TestCase):
    @staticmethod
    def record(**limits):
        rule = {"vulnerable": True, "criteria": "cpe:2.3:a:openbsd:openssh:*:*", **limits}
        return {"configurations": [{"nodes": [{"cpeMatch": [rule]}]}]}

    def test_program_name(self):
        self.assertEqual(cve.cpe_to_match("cpe:/a:openbsd:openssh:9.6p1"), ("openbsd", "openssh", "9.6"))
        self.assertIsNone(cve.cpe_to_match("cpe:/o:linux:linux_kernel"))
        self.assertIsNone(cve.cpe_to_match(""))

    def test_version_ranges(self):
        program = ("openbsd", "openssh", "9.6")
        self.assertTrue(cve.affects(self.record(versionStartIncluding="8.5", versionEndExcluding="9.8"), *program))
        self.assertFalse(cve.affects(self.record(versionEndExcluding="9.6"), *program))
        self.assertFalse(cve.affects(self.record(versionEndIncluding="2.1"), *program))
        self.assertFalse(cve.affects(self.record(), *program))


class TrafficTests(unittest.TestCase):
    @staticmethod
    def frame(source, target, source_port, target_port, content=b""):
        tcp = struct.pack("!HHIIBBHHH", source_port, target_port, 0, 0, 5 << 4, 0, 0, 0, 0)
        ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 40 + len(content), 0, 0, 64, 6, 0,
                         socket.inet_aton(source), socket.inet_aton(target))
        return b"\0" * 12 + b"\x08\x00" + ip + tcp + content

    def test_bytes_go_to_the_right_program_and_direction(self):
        meter = traffic.ProgramMeter()
        meter.own_addresses = {"192.168.1.5"}
        meter.owners[(6, 50000)] = "browser"
        sent = self.frame("192.168.1.5", "1.1.1.1", 50000, 443)
        received = self.frame("1.1.1.1", "192.168.1.5", 443, 50000, b"x" * 1000)
        meter.count(sent)
        meter.count(received)
        self.assertEqual(meter.top("programs"), [("browser", len(received), len(sent))])
        self.assertEqual(meter.top("protocols")[0][0], "HTTPS")
        self.assertEqual(meter.areas["Internet"], [len(received), len(sent)])

    def test_early_traffic_moves_to_its_program(self):
        meter = traffic.ProgramMeter()
        meter.own_addresses = {"192.168.1.5"}
        frame = self.frame("192.168.1.9", "192.168.1.5", 80, 50001)
        meter.count(frame)
        self.assertEqual(meter.top("programs")[0][0], traffic.UNKNOWN_PROGRAM)
        meter.set_owner((6, 50001), "curl")
        self.assertEqual(meter.top("programs"), [("curl", len(frame), 0)])
        self.assertEqual(meter.areas["Local network"], [len(frame), 0])

    def test_site_name(self):
        name = b"example.com"
        extension = struct.pack("!HHHBH", 0, len(name) + 5, len(name) + 3, 0, len(name)) + name
        hello = b"\x03\x03" + b"\0" * 32 + b"\0" + b"\0\x02\x13\x01" + b"\x01\0" + struct.pack("!H", len(extension))
        packet = b"\x16\x03\x01\0\0" + b"\x01\0\0\0" + hello + extension
        self.assertEqual(traffic.read_site_name(packet), "example.com")
        for size in range(len(packet)):
            traffic.read_site_name(packet[:size])  # A cut packet must never crash

    def test_total_meter(self):
        meter = traffic.TotalMeter()
        counters = [mock.Mock(bytes_recv=received, bytes_sent=sent) for received, sent in ((100, 50), (5100, 1050))]
        with mock.patch.object(meter, "active_card", return_value="card"), \
             mock.patch.object(traffic.psutil, "net_io_counters", side_effect=[{"card": c} for c in counters]):
            meter.sample()
            meter.sample()
        self.assertEqual((meter.down, meter.up), (5000, 1000))


class NamesTests(unittest.TestCase):
    def test_description_is_read_only_from_the_device_itself(self):
        self.assertEqual(names.read_description("http://169.254.169.254/x", "10.0.0.5"), "")
        self.assertEqual(names.read_description("file:///etc/passwd", "10.0.0.5"), "")


class ScannerTests(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        self.events = []
        self.known = Path(self.folder.name) / "devices.json"
        self.engine = scanner.NetworkScanner(lambda *event: self.events.append(event), self.known)

    def scan(self, scan_type, ports, **settings):
        def discover(_):
            self.engine.known = self.engine.load_known()
            self.engine.add_device(make_device())
        with mock.patch.object(self.engine, "create_nmap"), mock.patch.object(self.engine, "add_names"), \
             mock.patch.object(self.engine, "discover", discover), \
             mock.patch.object(self.engine, "run_nmap", return_value=fake_host(ports)) as run_nmap:
            self.engine.run(scanner.ScanSettings("10.0.0.0/24", scan_type, "1-1024", lookup_cves=False, **settings))
        return run_nmap

    def test_vulnerability_scan_finds_open_ports(self):
        self.scan("Vulnerability Scan", {23: "telnet", 22: "ssh"})
        self.assertEqual([finding["port"] for finding in self.engine.findings], [23])

    def test_service_detection_shows_services_and_system(self):
        self.scan("Service Detection", {80: "http"})
        self.assertEqual(self.engine.ports[0]["service"], "http")
        self.assertEqual(self.engine.devices[0]["os"], "Test OS (95%)")

    def test_speed_reaches_nmap(self):
        self.assertIn("-T5", self.scan("Port Scan", {80: "http"}, speed=5).call_args.args[2])

    def test_new_device_is_marked_only_after_the_first_scan(self):
        self.scan("Network Discovery", {})
        self.assertFalse(self.engine.devices[0]["is_new"])
        self.known.write_text("[]")
        self.scan("Network Discovery", {})
        self.assertTrue(self.engine.devices[0]["is_new"])

    def test_missing_nmap_is_explained(self):
        with mock.patch.object(scanner.nmap, "PortScanner", side_effect=nmap.PortScannerError("missing")):
            self.engine.run(scanner.ScanSettings("10.0.0.0/24", "Port Scan"))
        self.assertIn("Nmap is not installed", dict(self.events)["error"])

    def test_network_we_are_not_connected_to(self):
        with mock.patch.object(scanner.conf.route, "route", return_value=("eth0", "10.0.0.2", "10.0.0.1")):
            with self.assertRaises(scanner.ScanError):
                self.engine.discover(scanner.ScanSettings("192.0.2.0/24"))

    def test_report_keeps_arabic_names(self):
        for extension in ("json", "txt"):
            path = str(Path(self.folder.name) / f"result.{extension}")
            report.write_report(path, [make_device(hostname="جهاز", type="Phone", confidence="Sure")], [], [])
            self.assertIn("جهاز", Path(path).read_text(encoding="utf-8"))

    @unittest.skipUnless(shutil.which("nmap"), "Nmap is not installed")
    def test_real_nmap_on_this_computer(self):
        with socket.create_server(("127.0.0.1", 0)) as server:
            port = server.getsockname()[1]
            threading.Thread(target=self.answer, args=(server,), daemon=True).start()
            host = self.engine.run_nmap(nmap.PortScanner(), "127.0.0.1", ["-p", str(port)])
        self.assertEqual(host["tcp"][port]["version"], "9.6")

    @staticmethod
    def answer(server):
        try:
            while True:
                connection, _ = server.accept()
                connection.sendall(b"SSH-2.0-OpenSSH_9.6\r\n")
                connection.close()
        except OSError:
            pass


class FakeOllama(BaseHTTPRequestHandler):
    received = {}

    def reply(self, body):
        self.send_response(200)
        self.end_headers()
        self.wfile.write(json.dumps(body).encode())

    def do_GET(self):
        self.reply({"models": [{"name": "test-model"}]})

    def do_POST(self):
        FakeOllama.received = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        self.reply({"message": {"content": "Close port 23."}})

    def log_message(self, *_):
        pass


class AssistantTests(unittest.TestCase):
    def test_local_model_gets_the_scan(self):
        with HTTPServer(("127.0.0.1", 0), FakeOllama) as server:
            threading.Thread(target=server.serve_forever, daemon=True).start()
            with mock.patch.object(assistant, "OLLAMA_URL", f"http://127.0.0.1:{server.server_port}"):
                text = assistant.describe_scan([make_device(type="TV", confidence="Sure")], [], [])
                self.assertEqual(assistant.ask("What first?", text), "Close port 23.")
            server.shutdown()
        self.assertIn("10.0.0.5", FakeOllama.received["messages"][0]["content"])

    def test_no_model_is_explained(self):
        with mock.patch.object(assistant, "get_provider", return_value=(None, None)):
            with self.assertRaises(assistant.AssistantError):
                assistant.ask("Hi", "")


class WindowTests(unittest.TestCase):
    def setUp(self):
        app_module = importlib.import_module("netscan.ui.app")
        self.messagebox = mock.patch.object(app_module, "messagebox").start()
        mock.patch.object(app_module.ProgramMeter, "start").start()
        self.addCleanup(mock.patch.stopall)
        self.folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        self.app = app_module.NetworkScannerApp(Path(self.folder.name) / "settings.json")
        self.errors = []
        self.app.report_callback_exception = lambda *error: self.errors.append(error)

    def tearDown(self):
        self.app.update()
        self.app.close()
        self.assertEqual(self.errors, [])

    def test_every_page_opens_in_every_theme_with_results(self):
        self.app.on_device(make_device(type="TV", confidence="Sure", reason="Test"))
        self.app.on_port({"ip": "10.0.0.5", "port": 23, "protocol": "tcp", "service": "telnet", "version": "",
                          "security": "High Risk"})
        self.app.on_finding(scanner.check_port("10.0.0.5", 23))
        for theme in ("Midnight", "Light", "Indigo"):
            self.app.change_theme(theme)
            for page in self.app.pages:
                self.app.show_page(page)
                self.app.update()
        self.assertEqual(self.app.worst_severity("10.0.0.5"), "High")
        self.assertEqual(self.app.pages["Security"].counts["High"].cget("text"), 1)
        self.assertEqual(self.app.load_theme_name(), "Indigo")

    def test_bad_ports_stop_the_scan(self):
        page = self.app.pages["Devices"]
        page.port_choice.set("Custom")
        page.custom_ports.insert(0, "99999")
        page.networks = {page.network.get(): "10.0.0.0/24"}
        self.app.toggle_scan()
        self.assertFalse(self.app.is_scanning())
        self.assertIn("65535", self.messagebox.showerror.call_args.args[1])

    def test_typed_network_is_used(self):
        page = self.app.pages["Devices"]
        page.change_network("Type a network...")
        page.custom_network.insert(0, "10.9.9.0/30")
        self.assertEqual(page.get_settings().network, "10.9.9.0/30")


if __name__ == "__main__":
    unittest.main()
