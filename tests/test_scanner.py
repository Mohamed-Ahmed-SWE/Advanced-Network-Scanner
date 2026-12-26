"""Tests for the network scanner. They never scan a real network."""
import importlib.util
import json
import os
import shutil
import socket
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

import nmap

PROGRAM = Path(__file__).resolve().parent.parent / "Network Scanner.py"
spec = importlib.util.spec_from_file_location("network_scanner", PROGRAM)
scanner_module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(scanner_module)


def fake_host(ports):
    """Build an Nmap result with the given open ports"""
    return nmap.PortScannerHostDict({
        "osmatch": [{"name": "Test OS"}],
        "tcp": {port: {"state": "open", "name": name, "product": "", "version": ""}
                for port, name in ports.items()},
    })


class PortValidationTests(unittest.TestCase):
    def test_good_ports(self):
        self.assertEqual(scanner_module.validate_ports("80, 443,1-1024"), "80,443,1-1024")

    def test_bad_ports(self):
        for text in ["", "99999", "0", "100-50", "abc", "80 --script x", "-80"]:
            with self.subTest(text=text), self.assertRaises(ValueError):
                scanner_module.validate_ports(text)


class ScannerAppTests(unittest.TestCase):
    def setUp(self):
        self.messagebox = mock.patch.object(scanner_module, "messagebox").start()
        self.app = scanner_module.NetworkScannerApp()
        self.callback_errors = []
        self.app.report_callback_exception = lambda *error: self.callback_errors.append(error)
        self.devices = [{"ip": "10.0.0.5", "mac": "00:50:56:00:00:01", "hostname": "جهاز",
                         "vendor": "VMware", "os": "Unknown", "status": "Up", "response_time": "1ms"}]

    def tearDown(self):
        self.app.update()
        self.app.destroy()
        mock.patch.stopall()
        self.assertEqual(self.callback_errors, [])

    def scan(self, scan_type, ports):
        """Run a whole scan with a fake network"""
        def discover(network, speed):
            for device in self.devices:
                self.app.devices.append(device)
                self.app.add_device_to_tree(device)
            return self.devices

        with mock.patch.object(self.app, "create_nmap_scanner"), \
             mock.patch.object(self.app, "discover_devices", discover), \
             mock.patch.object(self.app, "run_nmap", return_value=fake_host(ports)) as run_nmap:
            self.app.comprehensive_scan_thread("10.0.0.0/24", scan_type, "1-1024", 3)
        self.app.update()
        return run_nmap

    def test_vulnerability_scan_finds_open_ports(self):
        self.scan("Vulnerability Scan", {23: "telnet", 22: "ssh"})
        self.assertEqual([vuln["port"] for vuln in self.app.vulnerabilities], [23])

    def test_vulnerability_row_has_severity_colour(self):
        self.scan("Full Scan", {445: "microsoft-ds"})
        row = self.app.vuln_tree.get_children()[0]
        self.assertEqual(self.app.vuln_tree.item(row)["tags"], ["critical"])

    def test_service_detection_shows_services_and_os(self):
        self.scan("Service Detection", {80: "http"})
        self.assertEqual(self.app.ports[0]["service"], "http")
        self.assertEqual(self.app.devices[0]["os"], "Test OS")

    def test_speed_reaches_nmap(self):
        run_nmap = self.scan("Port Scan", {80: "http"})
        self.assertIn("-T3", run_nmap.call_args.args[2])

    def start_and_get_network(self):
        with mock.patch.object(scanner_module.threading, "Thread") as thread, \
             mock.patch.object(self.app, "monitor_scan_thread"):
            thread.return_value.is_alive.return_value = False
            self.app.start_comprehensive_scan()
        self.app.scan_thread = None
        return thread.call_args.kwargs["args"][0] if thread.called else None

    def test_custom_network_wins_over_auto_detect(self):
        self.app.custom_network_entry.insert(0, "10.9.9.0/30")
        self.assertEqual(self.start_and_get_network(), "10.9.9.0/30")

    def test_bad_custom_ports_stop_the_scan(self):
        self.app.port_range_combo.set("Custom")
        self.app.custom_port_entry.insert(0, "99999")
        self.assertIsNone(self.start_and_get_network())
        self.messagebox.showerror.assert_called_once()

    def test_missing_nmap_is_explained(self):
        with mock.patch.object(scanner_module.nmap, "PortScanner",
                               side_effect=nmap.PortScannerError("missing")):
            self.app.comprehensive_scan_thread("10.0.0.0/24", "Port Scan", "80", 3)
        self.app.update()
        self.assertIn("Nmap is not installed", self.messagebox.showerror.call_args.args[1])

    def test_network_we_are_not_connected_to(self):
        with mock.patch.object(scanner_module.conf.route, "route",
                               return_value=("eth0", "10.0.0.2", "10.0.0.1")):
            with self.assertRaises(scanner_module.ScanError):
                self.app.discover_devices("192.0.2.0/24", 3)

    def test_export_keeps_arabic_names(self):
        self.scan("Full Scan", {23: "telnet"})
        with tempfile.TemporaryDirectory() as folder:
            for extension in ("json", "txt"):
                path = os.path.join(folder, "result." + extension)
                self.app_dialog = mock.patch.object(
                    scanner_module.filedialog, "asksaveasfilename", return_value=path)
                with self.app_dialog:
                    self.app.export_results()
                text = Path(path).read_text(encoding="utf-8")
                self.assertIn("جهاز", text)
                if extension == "json":
                    self.assertEqual(json.loads(text)["vulnerabilities"][0]["port"], 23)

    @unittest.skipUnless(shutil.which("nmap"), "Nmap is not installed")
    def test_real_nmap_on_this_computer(self):
        with socket.create_server(("127.0.0.1", 0)) as server:
            port = server.getsockname()[1]
            threading.Thread(target=self.answer, args=(server,), daemon=True).start()
            host = self.app.run_nmap(nmap.PortScanner(), "127.0.0.1", ["-p", str(port)])
        self.assertEqual(host["tcp"][port]["state"], "open")

    @staticmethod
    def answer(server):
        try:
            while True:
                connection, _ = server.accept()
                connection.sendall(b"SSH-2.0-OpenSSH_9.6\r\n")
                connection.close()
        except OSError:
            pass


if __name__ == "__main__":
    unittest.main()
