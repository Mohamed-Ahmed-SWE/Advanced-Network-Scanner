"""Measure this computer's traffic: totals from the system, and per program by reading packet headers."""
import ipaddress
import socket
import struct
import threading
import time
from collections import defaultdict, deque

import psutil
from scapy.all import DNS, conf

from .network import get_local_ip, list_networks

HISTORY_SECONDS = 3600
UNKNOWN_PROGRAM = "System and other"
CAPTURE_BUFFER = 16 * 1024 * 1024  # Room for fast bursts, so packets are not missed
TCP, UDP = 6, 17
PROTOCOLS = {
    (TCP, 443): "HTTPS", (UDP, 443): "HTTPS (QUIC)", (TCP, 80): "HTTP", (UDP, 53): "DNS",
    (TCP, 53): "DNS", (TCP, 22): "SSH", (TCP, 21): "FTP", (TCP, 23): "Telnet", (TCP, 445): "SMB",
    (UDP, 5353): "mDNS", (UDP, 1900): "SSDP", (UDP, 123): "NTP", (UDP, 67): "DHCP", (UDP, 68): "DHCP",
    (TCP, 993): "Email", (TCP, 587): "Email", (TCP, 3389): "Remote Desktop",
}


class TotalMeter:
    """Exact totals for the network card in use. Needs no special rights"""

    def __init__(self):
        self.history = deque(maxlen=HISTORY_SECONDS)  # (time, bytes down, bytes up) for each second
        self.down = self.up = 0
        self.card, self.last = None, None

    @staticmethod
    def active_card():
        ip = get_local_ip()
        return next((card["name"] for card in list_networks() if card["ip"] == ip), None)

    def sample(self):
        """Call once a second. Returns (download, upload) in bytes per second"""
        now = time.time()
        if self.card is None or not len(self.history) % 10:
            card = self.active_card()
            if card != self.card:  # For example from Wi-Fi to cable
                self.card, self.last = card, None
        counters = psutil.net_io_counters(pernic=True).get(self.card)
        if counters is None:
            self.card = self.last = None
            speeds = (0, 0)
        elif self.last is None:
            speeds = (0, 0)
        else:
            then, received, sent = self.last
            down = max(0, counters.bytes_recv - received)
            up = max(0, counters.bytes_sent - sent)
            self.down += down
            self.up += up
            seconds = max(0.001, now - then)
            speeds = (down / seconds, up / seconds)
        if counters is not None:
            self.last = (now, counters.bytes_recv, counters.bytes_sent)
        self.history.append((now, *speeds))
        return speeds


def read_packet(frame):
    """Read the headers of an Ethernet frame. Returns (protocol, source, port, target, port, content)"""
    kind = struct.unpack_from("!H", frame, 12)[0]
    start = 14
    if kind == 0x8100:  # VLAN tag
        kind = struct.unpack_from("!H", frame, 16)[0]
        start = 18
    if kind == 0x0800:
        protocol = frame[start + 9]
        source = socket.inet_ntoa(frame[start + 12:start + 16])
        target = socket.inet_ntoa(frame[start + 16:start + 20])
        first_fragment = not struct.unpack_from("!H", frame, start + 6)[0] & 0x1FFF
        start += (frame[start] & 15) * 4
    elif kind == 0x86DD:
        protocol = frame[start + 6]
        source = str(ipaddress.IPv6Address(frame[start + 8:start + 24]))
        target = str(ipaddress.IPv6Address(frame[start + 24:start + 40]))
        first_fragment = True
        start += 40
    else:
        return None
    if protocol not in (TCP, UDP) or not first_fragment or len(frame) < start + 8:
        return protocol, source, 0, target, 0, b""
    source_port, target_port = struct.unpack_from("!HH", frame, start)
    header = 8 if protocol == UDP else (frame[start + 12] >> 4) * 4 if len(frame) > start + 12 else 20
    return protocol, source, source_port, target, target_port, frame[start + header:]


def read_site_name(content):
    """Read the site name a browser sends at the start of an HTTPS connection (TLS SNI)"""
    try:
        if content[0] != 22 or content[5] != 1:
            return None
        position = 43
        position += 1 + content[position]
        position += 2 + struct.unpack_from("!H", content, position)[0]
        position += 1 + content[position]
        end = position + 2 + struct.unpack_from("!H", content, position)[0]
        position += 2
        while position + 4 <= end:
            kind, size = struct.unpack_from("!HH", content, position)
            if kind == 0:
                length = struct.unpack_from("!H", content, position + 7)[0]
                return content[position + 9:position + 9 + length].decode("ascii")
            position += 4 + size
    except (IndexError, struct.error, UnicodeDecodeError):
        pass
    return None


class ProgramMeter:
    """Traffic of each program, site and protocol. Needs Npcap (Windows) or root (Linux).

    It reads packet headers, site names and DNS answers only. Nothing is stored or sent."""

    def __init__(self):
        self.lock = threading.Lock()
        self.programs = defaultdict(lambda: [0, 0])  # name: [down, up]
        self.sites = defaultdict(lambda: [0, 0])
        self.protocols = defaultdict(lambda: [0, 0])
        self.addresses = defaultdict(lambda: [0, 0])  # Internet addresses, to find their countries
        self.areas = {"Internet": [0, 0], "Local network": [0, 0]}
        self.owners, self.names, self.local = {}, {}, {}
        self.unclaimed = {}  # Traffic of ports whose program is not known yet
        self.running, self.problem = False, ""
        self.own_addresses = set()

    def start(self):
        threading.Thread(target=self.run, daemon=True).start()

    def stop(self):
        self.running = False

    def run(self):
        try:
            interface = conf.route.route("0.0.0.0", verbose=0)[0]
            if interface == conf.loopback_name and list_networks():
                interface = list_networks()[0]["name"]
            conf.bufsize = CAPTURE_BUFFER
            listener = conf.L2listen(iface=interface)
        except PermissionError:
            self.problem = "Run the program as administrator to see the traffic of each program."
            return
        except Exception:
            self.problem = ("Install Npcap to see the traffic of each program. "
                            "It comes with Nmap: https://nmap.org/download.html")
            return
        self.running = True
        threading.Thread(target=self.keep_owners_fresh, daemon=True).start()
        while self.running:
            try:
                frame = listener.recv_raw()[1]
                if frame:
                    self.count(frame)
            except (struct.error, IndexError):
                continue  # A damaged or cut packet
            except Exception as error:
                self.running, self.problem = False, f"Reading traffic stopped: {error}"
        listener.close()

    def keep_owners_fresh(self):
        while self.running:
            try:
                self.refresh_owners()
            except (psutil.Error, OSError):
                pass
            time.sleep(0.5)

    def refresh_owners(self):
        """Remember which program owns each local port"""
        self.own_addresses = {address.address.split("%")[0] for addresses in psutil.net_if_addrs().values()
                              for address in addresses if address.family in (socket.AF_INET, socket.AF_INET6)}
        program_names = {}
        for connection in psutil.net_connections("inet"):
            if not connection.pid or not connection.laddr:
                continue
            if connection.pid not in program_names:
                program_names[connection.pid] = get_program_name(connection.pid)
            protocol = TCP if connection.type == socket.SOCK_STREAM else UDP
            self.set_owner((protocol, connection.laddr.port), program_names[connection.pid])

    def set_owner(self, port, program):
        """Remember the owner, and give it the traffic that came before we knew its name"""
        with self.lock:
            self.owners[port] = program
            for way, amount in enumerate(self.unclaimed.pop(port, ())):
                self.programs[UNKNOWN_PROGRAM][way] -= amount
                self.programs[program][way] += amount

    def count(self, frame):
        packet = read_packet(frame)
        if packet is None:
            return
        protocol, source, source_port, target, target_port, content = packet
        if source in self.own_addresses:
            way, own_port, other, other_port = 1, source_port, target, target_port
        elif target in self.own_addresses:
            way, own_port, other, other_port = 0, target_port, source, source_port
        else:
            return  # Broadcasts between other devices
        if protocol == UDP and other_port == 53 and way == 0:
            self.learn_names(content)
        elif protocol == TCP and other_port == 443 and way == 1 and content[:1] == b"\x16":
            site = read_site_name(content)
            if site:
                self.names[other] = site
        size = len(frame)
        kind = PROTOCOLS.get((protocol, other_port)) or PROTOCOLS.get((protocol, own_port)) or "Other"
        area = "Local network" if self.is_local(other) else "Internet"
        with self.lock:
            program = self.owners.get((protocol, own_port), UNKNOWN_PROGRAM)
            if program == UNKNOWN_PROGRAM:
                self.unclaimed.setdefault((protocol, own_port), [0, 0])[way] += size
            for table, key in ((self.programs, program), (self.sites, self.names.get(other, other)),
                               (self.protocols, kind), (self.areas, area)):
                table[key][way] += size
            if area == "Internet":
                self.addresses[other][way] += size

    def is_local(self, address):
        if address not in self.local:
            if len(self.local) > 20000:
                self.local.clear()
            parsed = ipaddress.ip_address(address)
            self.local[address] = parsed.is_private or parsed.is_multicast
        return self.local[address]

    def learn_names(self, content):
        try:
            answer = DNS(content)
            question = answer.qd[0].qname.decode().rstrip(".")
            for record in answer.an or []:
                if record.type in (1, 28):
                    self.names[str(record.rdata)] = question
        except Exception:
            pass  # Not a valid DNS answer

    def total(self):
        with self.lock:
            return sum(down + up for down, up in self.areas.values())

    def top(self, table, count=8):
        """Return the biggest rows as (name, down, up)"""
        with self.lock:
            rows = [(name, *amounts) for name, amounts in getattr(self, table).items() if any(amounts)]
        return sorted(rows, key=lambda row: -(row[1] + row[2]))[:count]


def get_program_name(pid):
    try:
        return psutil.Process(pid).name().removesuffix(".exe")
    except psutil.Error:
        return UNKNOWN_PROGRAM


def list_connections():
    """Return ([(program, connections)], internet addresses) of right now. Works without Npcap"""
    programs, addresses = defaultdict(set), set()
    try:
        for connection in psutil.net_connections("inet"):
            if connection.pid and connection.raddr and connection.status == psutil.CONN_ESTABLISHED:
                address = ipaddress.ip_address(connection.raddr.ip.split("%")[0])
                if not address.is_loopback:
                    programs[get_program_name(connection.pid)].add(address)
                if address.is_global:
                    addresses.add(str(address))
    except (psutil.Error, OSError):
        pass
    return sorted(((name, len(others)) for name, others in programs.items()), key=lambda row: -row[1]), addresses


def format_bytes(amount):
    for unit in ("B", "KB", "MB", "GB"):
        if amount < 1024:
            return f"{amount:.0f} {unit}" if unit == "B" else f"{amount:.1f} {unit}"
        amount /= 1024
    return f"{amount:.1f} TB"
