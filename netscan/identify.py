"""Work out what kind of device something is, and say how we know."""
import re

# Services that devices announce themselves (mDNS). This is the strongest evidence
SERVICES = {
    "_googlecast": ("TV", "It announces Google Cast"),
    "_androidtvremote2": ("TV", "It announces Android TV"),
    "_ipp": ("Printer", "It announces printing"),
    "_printer": ("Printer", "It announces printing"),
    "_apple-mobdev2": ("Phone", "It announces iPhone or iPad sync"),
    "_homekit": ("Smart device", "It announces HomeKit"),
    "_hap": ("Smart device", "It announces HomeKit"),
}
PORTS = {
    62078: ("Phone", "Port 62078 is used by iPhone and iPad"),
    9100: ("Printer", "Port 9100 is a printer port"),
    515: ("Printer", "Port 515 is a printer port"),
    631: ("Printer", "Port 631 is a printer port"),
    554: ("Camera", "Port 554 streams video"),
    8008: ("TV", "Port 8008 is used by Google Cast"),
    3389: ("Computer", "Remote Desktop is open"),
    135: ("Computer", "Windows RPC is open"),
}
NAMES = [
    (r"iphone|ipad|android|galaxy|redmi|poco|oppo|realme|vivo|huawei-(p|mate|nova)|pixel|honor", "Phone"),
    (r"\btv\b|smart-?tv|bravia|webos|roku|chromecast|fire-?tv", "TV"),
    (r"printer|laserjet|officejet|deskjet|epson|brother|canon", "Printer"),
    (r"camera|ipcam|\bcam\b|dvr|nvr", "Camera"),
    (r"router|gateway|openwrt|access-?point", "Router"),
    (r"playstation|\bps[45]\b|xbox|nintendo", "Game console"),
    (r"server|\bnas\b|diskstation", "Server"),
    (r"desktop|laptop|macbook|imac|thinkpad|\bpc\b|-pc$", "Computer"),
]
VENDORS = [
    (r"hikvision|dahua|reolink|axis comm|ezviz|wyze", "Camera", "Likely"),
    (r"espressif|tuya|shelly|sonoff|signify|philips light", "Smart device", "Likely"),
    (r"sony interactive|nintendo", "Game console", "Likely"),
    (r"synology|qnap", "Server", "Likely"),
    (r"raspberry", "Computer", "Likely"),
    (r"vmware|parallels|virtualbox|pcs systemtechnik|xensource|qemu", "Virtual machine", "Likely"),
    (r"tp-link|d-link|netgear|zte|tenda|mikrotik|routerboard|ubiquiti|meraki|aruba", "Router", "Guess"),
    (r"xiaomi|oppo|vivo mobile|realme|oneplus|motorola mobility|hmd global|honor|transsion|infinix", "Phone", "Likely"),
    (r"samsung|huawei|apple", "Phone", "Guess"),
    (r"intel corp|dell|lenovo|micro-star|asus|gigabyte|liteon|azurewave|microsoft", "Computer", "Likely"),
    (r"seiko epson|canon|brother|kyocera|lexmark", "Printer", "Likely"),
]
NMAP_TYPES = {
    "phone": "Phone", "printer": "Printer", "router": "Router", "WAP": "Router", "webcam": "Camera",
    "media device": "TV", "game console": "Game console", "storage-misc": "Server",
}


def is_private_mac(mac):
    """Phones and new laptops hide their real address behind a random one. One bit shows it"""
    return bool(int(mac.split(":")[0], 16) & 2)


def identify(device, ports=()):
    """Return (type, how sure, why) for a device"""
    if device.get("is_this_computer"):
        return "Computer", "Sure", "This is the computer you are using"
    if device.get("is_gateway"):
        return "Router", "Sure", "All traffic to the internet goes through it"
    for service in device.get("services", ()):
        for key, (kind, reason) in SERVICES.items():
            if service.startswith(key + "."):
                return kind, "Sure", reason
    announced = device.get("announced", "")
    for pattern, kind in NAMES:
        if announced and re.search(pattern, announced, re.I):
            return kind, "Sure", f"It calls itself '{announced}'"
    for port, (kind, reason) in PORTS.items():
        if port in ports:
            return kind, "Likely", reason
    name = device.get("hostname", "")
    for pattern, kind in NAMES:
        if re.search(pattern, name.split(".")[0], re.I):
            return kind, "Likely", f"Its name is '{name}'"
    if device.get("nmap_type") in NMAP_TYPES:
        return NMAP_TYPES[device["nmap_type"]], "Likely", "Nmap recognised how it answers"
    if re.match(r"Microsoft Windows (\d|XP|Vista)", device.get("os", "")):
        return "Computer", "Likely", "Nmap recognised Windows"
    vendor = device.get("vendor", "")
    for pattern, kind, confidence in VENDORS:
        if re.search(pattern, vendor, re.I):
            return kind, confidence, f"Its network card is made by {vendor}"
    if is_private_mac(device["mac"]):
        return "Phone", "Guess", "It uses a random private address, like most phones"
    return "Unknown", "Unknown", "It did not give enough information"


def display_name(device):
    """The clearest short name for a device"""
    if device.get("is_this_computer"):
        return "This computer"
    if device["announced"]:
        return device["announced"].split(" - ")[0].removesuffix(".local")
    if device["hostname"] != "Unknown":
        return device["hostname"].split(".")[0]
    if device.get("is_gateway"):
        return "Router"
    return device["type"] if device["type"] != "Unknown" else device["ip"]
