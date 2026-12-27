"""The scanning engine: finds devices with ARP, then asks Nmap about ports, services and systems."""
import copy
import ipaddress
import json
import platform
import socket
import subprocess
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from itertools import islice
from pathlib import Path

import nmap
from scapy.all import ARP, Ether, conf, srp

from . import cve, names
from .identify import identify, is_private_mac
from .network import get_gateway, list_networks
from .risks import assess_port, check_port

SCAN_TYPES = {
    "Network Discovery": "Finds every device: name, maker and type. Takes seconds.",
    "Port Scan": "Discovery, then finds the open ports you chose on each device.",
    "Service Detection": "Discovery, then checks 1,000 ports for programs and versions, and guesses the system.",
    "Vulnerability Scan": "Port scan, then lists risky ports and published CVEs for the versions it found.",
    "Full Scan": "Everything: devices, ports, versions, system and vulnerabilities. The slowest.",
}
SPEEDS = {
    1: ("Very Slow", "Waits 0.4 s between ports. Gentle on old and weak devices."),
    2: ("Slow", "At most 100 packets a second."),
    3: ("Medium", "Nmap's normal speed. The best choice for most networks."),
    4: ("Fast", "Waits less for answers. Good on a strong home network."),
    5: ("Very Fast", "Shortest waits. On weak Wi-Fi it can miss open ports."),
}
NMAP_SPEED = {1: ["-T2"], 2: ["-T3", "--max-rate", "100"], 3: ["-T3"], 4: ["-T4"], 5: ["-T5"]}
DEVICES_AT_ONCE = {1: 1, 2: 1, 3: 4, 4: 6, 5: 8}
ARP_DELAY = {1: 0.2, 2: 0.1, 3: 0.05, 4: 0.02, 5: 0.005}
KNOWN_DEVICES = Path.home() / ".network-scanner" / "devices.json"


class ScanError(Exception):
    """A problem the user can fix. The message is shown on the screen."""


@dataclass
class ScanSettings:
    network: str
    scan_type: str = "Network Discovery"
    ports: str = "1-1024"
    speed: int = 3
    lookup_cves: bool = True


class NetworkScanner:
    """Runs one scan at a time. Everything it finds goes to send(event, data)"""

    def __init__(self, send, known_devices=KNOWN_DEVICES):
        self.send = send
        self.known_path = known_devices
        self.stopped = False
        self.nmap_processes = set()
        self.devices, self.ports, self.findings = [], [], []
        self.errors = 0
        self.network_id = ""

    def log(self, category, message):
        self.send("log", (category, message))

    def status(self, message, progress):
        self.send("status", (message, progress))

    def stop(self):
        self.stopped = True
        for process in list(self.nmap_processes):
            process.terminate()

    def run(self, settings):
        """Run a whole scan. Call this in its own thread"""
        self.stopped, self.errors = False, 0
        self.devices, self.ports, self.findings = [], [], []
        try:
            self.log("Scan", f"Starting {settings.scan_type} on {settings.network}")
            nmap_scanner = None if settings.scan_type == "Network Discovery" else self.create_nmap()
            self.status(f"Looking for devices on {settings.network}...", 0.05)
            self.discover(settings)
            self.mark_new_devices(settings.network)
            if self.stopped:
                return self.finish(settings)
            self.status("Asking devices for their names...", 0.25)
            self.add_names()
            if nmap_scanner and not self.stopped:
                self.scan_devices(nmap_scanner, settings)
            if settings.scan_type in ("Vulnerability Scan", "Full Scan") and not self.stopped:
                self.check_vulnerabilities(settings.lookup_cves)
            self.finish(settings)
        except ScanError as error:
            self.log("Error", str(error))
            self.status("Scan failed", 0)
            self.send("error", str(error))
        except Exception as error:
            self.log("Error", f"Scan failed: {error}")
            self.status("Scan failed - see Logs", 0)
        finally:
            self.send("done", None)

    def finish(self, settings):
        if self.stopped:
            self.log("Scan", "Scan stopped by user")
            self.status("Scan stopped", 0)
            return
        others = len([device for device in self.devices if not device.get("is_this_computer")])
        if self.errors:
            self.status(f"Finished with {self.errors} error(s) - see Logs", 1)
        elif not others:
            self.status("No other devices found on this network", 1)
        else:
            self.status(f"Done: {len(self.devices)} devices, {len(self.ports)} open ports, "
                        f"{len(self.findings)} findings", 1)
        self.log("Scan", f"Completed {settings.scan_type} - Found {len(self.devices)} devices")

    def create_nmap(self):
        try:
            return nmap.PortScanner()
        except nmap.PortScannerError:
            raise ScanError("Nmap is not installed. Install it from https://nmap.org/download.html, "
                            "then start the program again.")

    # ---------- Finding devices ----------

    def discover(self, settings):
        network = ipaddress.ip_network(settings.network, strict=False)
        interface, own_ip, gateway = conf.route.route(str(network[0]), verbose=0)
        if gateway != "0.0.0.0" or own_ip == "0.0.0.0":
            raise ScanError(f"This computer is not connected to {settings.network}. "
                            "The scanner only finds devices on a network you are connected to.")
        router = get_gateway(own_ip)
        self.add_this_computer(own_ip, network)

        addresses = (str(ip) for ip in network)
        sent = 0
        while not self.stopped:
            batch = list(islice(addresses, 32))  # Small batches, so Stop works quickly
            if not batch:
                break
            for request, answer in self.send_arp(batch, interface, ARP_DELAY[settings.speed]):
                if answer.psrc == own_ip:  # On Windows this computer answers itself
                    continue
                self.add_device({
                    "ip": answer.psrc, "mac": answer.hwsrc.lower(), "is_gateway": answer.psrc == router,
                    "vendor": self.get_vendor(answer.hwsrc),
                    "response_time": f"{max(0, answer.time - request.sent_time) * 1000:.1f} ms",
                })
            sent += len(batch)
            self.status(f"Looking for devices: {sent} of {network.num_addresses} addresses",
                        0.05 + 0.2 * sent / network.num_addresses)

    def send_arp(self, addresses, interface, delay):
        packets = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=addresses)
        try:
            return srp(packets, timeout=1, verbose=0, inter=delay, iface=interface)[0]
        except PermissionError:
            raise ScanError("Scanning needs administrator rights. "
                            "Run the program as Administrator (Windows) or with sudo (Linux).")
        except Exception as error:
            if "pcap" in str(error).lower():
                raise ScanError("Npcap is not installed. It comes with the Nmap installer: "
                                "https://nmap.org/download.html")
            raise

    def add_this_computer(self, own_ip, network):
        for card in list_networks():
            if card["ip"] == own_ip and ipaddress.ip_address(own_ip) in network:
                self.add_device({
                    "ip": own_ip, "mac": card["mac"], "is_this_computer": True,
                    "hostname": socket.gethostname(), "vendor": self.get_vendor(card["mac"]),
                    "os": f"{platform.system()} {platform.release()}", "response_time": "-",
                })

    def add_device(self, details):
        device = {"hostname": "Unknown", "vendor": "Unknown", "os": "Unknown", "status": "Up",
                  "services": [], "announced": "", "is_new": False, **details}
        self.devices.append(device)
        self.update_type(device)
        self.log("Discovery", f"Found device: {device['ip']} ({device['mac']})")

    def update_type(self, device):
        ports = {port["port"] for port in self.ports if port["ip"] == device["ip"]}
        device["type"], device["confidence"], device["reason"] = identify(device, ports)
        self.send("device", device)

    @staticmethod
    def get_vendor(mac):
        """Scapy ships with the official maker list, so no address leaves this computer"""
        if is_private_mac(mac):
            return "Hidden (private address)"
        vendor = conf.manufdb._get_manuf(mac)
        return vendor if vendor and vendor.lower() != mac.lower() else "Unknown"

    def add_names(self):
        """Get names from the router (DNS) and from the devices themselves (mDNS, SSDP)"""
        others = [device for device in self.devices if not device.get("is_this_computer")]
        if not others or self.stopped:
            return
        own_ip = conf.route.route(others[0]["ip"], verbose=0)[1]
        with ThreadPoolExecutor(18) as pool:
            mdns = pool.submit(names.ask_mdns, own_ip, [device["ip"] for device in others])
            ssdp = pool.submit(names.ask_ssdp, own_ip)
            hostnames = pool.map(self.get_hostname, [device["ip"] for device in others])
            announced, models = self.result_or_empty(mdns), self.result_or_empty(ssdp)
            for device, hostname in zip(others, hostnames):
                info = announced.get(device["ip"], {})
                device["hostname"] = hostname or info.get("name") or "Unknown"
                device["services"] = info.get("services", [])
                device["announced"] = models.get(device["ip"], "") or info.get("name", "")
                self.update_type(device)

    def result_or_empty(self, future):
        try:
            return future.result()
        except OSError as error:
            self.log("Info", f"Some device names are missing: {error}")
            return {}

    @staticmethod
    def get_hostname(ip):
        try:
            return socket.gethostbyaddr(ip)[0]
        except OSError:
            return ""

    # ---------- Devices seen before ----------

    def load_known(self):
        """Return {network: [device addresses]}"""
        try:
            known = json.loads(self.known_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return {}
        return known if isinstance(known, dict) else {}

    def mark_new_devices(self, network):
        """Find devices never seen here. Two homes can use the same numbers, so the router names the network"""
        router = next((device["mac"] for device in self.devices if device.get("is_gateway")), "")
        self.network_id = router or network
        everything = self.load_known()
        known = everything.get(self.network_id)
        for device in self.devices:
            if known is not None and device["mac"] not in known:  # On the first scan nothing is "new"
                device["is_new"] = True
                self.send("device", device)
        everything[self.network_id] = sorted({*(known or []), *(device["mac"] for device in self.devices)})
        self.known_path.parent.mkdir(parents=True, exist_ok=True)
        self.known_path.write_text(json.dumps(everything), encoding="utf-8")

    # ---------- Ports and services ----------

    def scan_devices(self, scanner, settings):
        arguments = {
            "Service Detection": ["-O"],
            "Full Scan": ["-sS", "-p", settings.ports, "-O"],
        }.get(settings.scan_type, ["-sS", "-p", settings.ports])
        arguments = NMAP_SPEED[settings.speed] + arguments
        finished = 0
        with ThreadPoolExecutor(DEVICES_AT_ONCE[settings.speed]) as pool:
            jobs = {pool.submit(self.run_nmap, copy.copy(scanner), device["ip"], arguments): device
                    for device in self.devices}
            for job in as_completed(jobs):
                device = jobs[job]
                finished += 1
                try:
                    host = job.result()
                    if host:
                        self.read_system(device, host)
                        self.read_ports(device["ip"], host)
                        self.update_type(device)
                except Exception as error:
                    self.errors += 1
                    self.log("Error", f"Scan failed for {device['ip']}: {error}")
                if not self.stopped:
                    self.status(f"Scanned {finished} of {len(jobs)} devices", 0.3 + 0.5 * finished / len(jobs))

    def run_nmap(self, scanner, ip, arguments):
        """Run Nmap on one device. stop() can end it at any time"""
        if self.stopped:
            return None
        command = [scanner._nmap_path, "-oX", "-", "-sV", "--version-intensity", "5", *arguments, ip]
        flags = subprocess.CREATE_NO_WINDOW if platform.system() == "Windows" else 0
        process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, creationflags=flags)
        self.nmap_processes.add(process)
        if self.stopped:
            process.terminate()
        output, errors = process.communicate()
        self.nmap_processes.discard(process)
        if self.stopped:
            return None
        if process.returncode != 0:
            raise RuntimeError(errors.decode(errors="replace").strip() or f"Nmap exit code {process.returncode}")
        scanner.analyse_nmap_xml_scan(output.decode("utf-8", "replace"))
        return scanner[ip] if ip in scanner.all_hosts() else None

    @staticmethod
    def read_system(device, host):
        matches = host.get("osmatch")
        if matches and not device.get("is_this_computer"):
            device["os"] = f"{matches[0]['name']} ({matches[0]['accuracy']}%)"
            classes = matches[0].get("osclass") or [{}]
            device["nmap_type"] = classes[0].get("type", "")

    def read_ports(self, ip, host):
        for protocol in host.all_protocols():
            for number, details in host[protocol].items():
                if details["state"] != "open":
                    continue
                port = {
                    "ip": ip, "port": number, "protocol": protocol, "status": "open",
                    "service": details.get("name") or "unknown",
                    "version": f"{details.get('product', '')} {details.get('version', '')}".strip(),
                    "security": assess_port(number), "cpe": details.get("cpe", ""),
                }
                self.ports.append(port)
                self.send("port", port)
                self.log("Port Scan", f"Open port found: {ip}:{number}/{protocol} ({port['service']})")

    # ---------- Vulnerabilities ----------

    def add_finding(self, finding):
        self.findings.append(finding)
        self.send("finding", finding)
        self.log("Vulnerability", f"{finding['severity']}: {finding['vulnerability']} "
                                  f"on {finding['ip']}:{finding['port']}")

    def check_vulnerabilities(self, lookup_cves):
        self.status("Checking vulnerabilities...", 0.85)
        self.ports.sort(key=lambda port: (ipaddress.ip_address(port["ip"]), port["port"]))
        for port in self.ports:
            finding = check_port(port["ip"], port["port"])
            if finding:
                self.add_finding(finding)
        if not lookup_cves:
            return
        for port in [port for port in self.ports if cve.cpe_to_match(port["cpe"])]:
            if self.stopped:
                return
            self.status(f"Looking up {port['version']} in the CVE database...", 0.92)
            try:
                for item in cve.find_cves(port["cpe"]):
                    self.add_finding({
                        "ip": port["ip"], "port": port["port"], "severity": item["severity"],
                        "vulnerability": item["id"],
                        "description": f"{port['version']}, score {item['score']}: {item['text']}",
                        "recommendation": "Update the program. Some systems fix a bug without "
                                          "changing the version, so check first.",
                        "source": "CVE",
                    })
            except (OSError, ValueError, KeyError) as error:
                self.errors += 1
                self.log("Error", f"CVE database did not answer: {error}")
                return
