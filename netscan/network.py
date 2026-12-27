"""Facts about this computer's own networks, and input checks."""
import ipaddress
import re
import socket

import psutil
from scapy.all import conf

LARGEST_PREFIX = 22  # Bigger networks (more than 1,024 addresses) take too long to scan


def validate_ports(text):
    """Return a clean port list such as "22,80,1000-2000", or raise ValueError"""
    parts = [part.strip() for part in text.split(",") if part.strip()]
    if not parts:
        raise ValueError("No ports given")
    for part in parts:
        if not re.fullmatch(r"[0-9]{1,5}(-[0-9]{1,5})?", part):
            raise ValueError(f"'{part}' is not a port")
        numbers = [int(number) for number in part.split("-")]
        if numbers[0] < 1 or numbers[-1] > 65535 or numbers[0] > numbers[-1]:
            raise ValueError(f"'{part}' is not between 1 and 65535")
    return ",".join(parts)


def get_local_ip():
    """Get the IP address this computer uses on its main network"""
    try:
        # Connecting a UDP socket sends nothing, it only picks the right network card
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.connect(("192.0.2.1", 80))
            return sock.getsockname()[0]
    except OSError:
        networks = list_networks()
        return networks[0]["ip"] if networks else "127.0.0.1"


def list_networks():
    """List every network this computer is connected to, the main one first"""
    networks = []
    stats = psutil.net_if_stats()
    for name, addresses in psutil.net_if_addrs().items():
        if name not in stats or not stats[name].isup:
            continue
        mac = next((a.address for a in addresses if a.family == psutil.AF_LINK), "")
        for address in addresses:
            if address.family != socket.AF_INET or not address.netmask:
                continue
            interface = ipaddress.ip_interface(f"{address.address}/{address.netmask}")
            if interface.is_loopback or interface.is_link_local or interface.network.prefixlen > 30:
                continue
            network = interface.network
            if network.prefixlen < LARGEST_PREFIX:
                network = ipaddress.ip_network(f"{address.address}/24", strict=False)
            networks.append({"name": name, "ip": address.address, "network": str(network),
                             "mac": mac.replace("-", ":").lower()})
    gateway_card = conf.route.route("0.0.0.0", verbose=0)[1]
    networks.sort(key=lambda item: item["ip"] != gateway_card)
    return networks


def get_gateway(address):
    """Get the router address of the network this card address belongs to"""
    _, main_address, main_gateway = conf.route.route("0.0.0.0", verbose=0)
    if address == main_address and main_gateway != "0.0.0.0":
        return main_gateway
    for route in conf.route.routes:
        gateway, card_address = route[2], route[4]
        if card_address == address and gateway != "0.0.0.0":
            return gateway
    return None
