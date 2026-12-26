"""Ask devices for their names and models (mDNS and SSDP, the way TVs, phones and printers announce themselves)."""
import re
import socket
import time
import urllib.parse
import urllib.request

from scapy.all import DNS, DNSQR

MDNS_ADDRESS = ("224.0.0.251", 5353)
SSDP_ADDRESS = ("239.255.255.250", 1900)
MDNS_SERVICES = ["_googlecast._tcp.local", "_androidtvremote2._tcp.local", "_ipp._tcp.local",
                 "_printer._tcp.local", "_apple-mobdev2._tcp.local", "_hap._tcp.local",
                 "_airplay._tcp.local", "_smb._tcp.local"]


def open_multicast_socket(local_ip):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(local_ip))
    sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 1)
    sock.bind((local_ip, 0))
    sock.settimeout(0.2)
    return sock


def receive(sock, seconds):
    """Yield (data, ip) until the time is over"""
    end = time.time() + seconds
    while time.time() < end:
        try:
            data, address = sock.recvfrom(9000)
        except (socket.timeout, ConnectionError):
            continue
        yield data, address[0]


def as_text(value):
    return value.decode("utf-8", "replace") if isinstance(value, bytes) else str(value)


def ask_mdns(local_ip, addresses, seconds=2):
    """Return {ip: {"name": ..., "services": [...]}}"""
    found = {}
    questions = [".".join(reversed(ip.split("."))) + ".in-addr.arpa" for ip in addresses] + MDNS_SERVICES
    with open_multicast_socket(local_ip) as sock:
        for question in questions:
            # The high bit of qclass asks for an answer sent only to us
            packet = DNS(id=0, rd=0, qd=DNSQR(qname=question, qtype="PTR", qclass=0x8001))
            sock.sendto(bytes(packet), MDNS_ADDRESS)
        for data, ip in receive(sock, seconds):
            try:
                answers = DNS(data).an or []
            except Exception:
                continue  # Not a valid answer
            info = found.setdefault(ip, {"name": "", "services": []})
            for answer in answers:
                if getattr(answer, "type", None) != 12:
                    continue
                question = as_text(answer.rrname).rstrip(".")
                value = as_text(answer.rdata).rstrip(".")
                if question.endswith("in-addr.arpa"):
                    info["name"] = value
                elif question in MDNS_SERVICES and question not in info["services"]:
                    info["services"].append(question)
    return found


def read_description(url, ip):
    """Read the model a device publishes. Only asks the device itself"""
    parts = urllib.parse.urlsplit(url)
    if parts.scheme != "http" or parts.hostname != ip:
        return ""
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirects)
    with opener.open(url, timeout=1.5) as response:
        text = response.read(65536).decode("utf-8", "replace")
    values = []
    for tag in ("friendlyName", "manufacturer", "modelName"):
        match = re.search(rf"<{tag}>([^<]{{1,80}})</{tag}>", text)
        if match and match.group(1).strip() not in values:
            values.append(match.group(1).strip())
    return " - ".join(values)


class NoRedirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def ask_ssdp(local_ip, seconds=2):
    """Return {ip: "name - maker - model"}"""
    locations = {}
    message = ("M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\n"
               'MAN: "ssdp:discover"\r\nMX: 1\r\nST: ssdp:all\r\n\r\n').encode()
    with open_multicast_socket(local_ip) as sock:
        sock.sendto(message, SSDP_ADDRESS)
        for data, ip in receive(sock, seconds):
            match = re.search(rb"^location:\s*(\S+)", data, re.I | re.M)
            if match:
                locations.setdefault(ip, match.group(1).decode("ascii", "ignore"))
    found = {}
    for ip, url in locations.items():
        try:
            found[ip] = read_description(url, ip)
        except (OSError, ValueError):
            continue
    return {ip: text for ip, text in found.items() if text}
