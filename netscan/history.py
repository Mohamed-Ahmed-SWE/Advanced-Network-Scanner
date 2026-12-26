"""Keep finished scans, and find what changed between two of them."""
import json
from datetime import datetime, timedelta
from pathlib import Path

from .identify import display_name

HISTORY_FOLDER = Path.home() / ".network-scanner" / "history"
MOST_SCANS = 50


class History:
    def __init__(self, folder=HISTORY_FOLDER):
        self.folder = folder
        self.scans = []  # The newest first

    def load(self):
        self.scans = []
        for path in sorted(self.folder.glob("*.json"), reverse=True):
            try:
                scan = json.loads(path.read_text(encoding="utf-8"))
                scan["time"], scan["network_id"], scan["devices"], scan["ports"], scan["findings"]
                self.scans.append(scan)
            except (OSError, ValueError, KeyError, TypeError):
                continue  # A damaged file must not stop the program

    def add(self, details, devices, ports, findings):
        now = datetime.now()
        scan = {"time": now.isoformat(timespec="seconds"), **details,
                "devices": devices, "ports": ports, "findings": findings}
        self.folder.mkdir(parents=True, exist_ok=True)
        text = json.dumps(scan, ensure_ascii=False)
        while (path := self.folder / f"{now:%Y%m%d-%H%M%S-%f}.json").exists():
            now += timedelta(microseconds=1)
        path.write_text(text, encoding="utf-8")
        self.scans.insert(0, json.loads(text))  # A copy, so later scans cannot change it
        del self.scans[MOST_SCANS:]
        for path in sorted(self.folder.glob("*.json"), reverse=True)[MOST_SCANS:]:
            path.unlink()

    def delete_all(self):
        for path in self.folder.glob("*.json"):
            path.unlink()
        self.scans = []

    def before(self, scan):
        """The scan of the same network that came just before this one"""
        older = self.scans[self.scans.index(scan) + 1:]
        return next((other for other in older if other["network_id"] == scan["network_id"]), None)


def compare(old, new):
    """Return (changes, note). Each change is (kind, device name, details)"""
    before = {device["mac"]: device for device in old["devices"]}
    after = {device["mac"]: device for device in new["devices"]}
    changes = []
    for mac in after.keys() - before.keys():
        device = after[mac]
        changes.append(("New device", display_name(device), f"{device['type']}, {device['ip']}, {device['vendor']}"))
    for mac in before.keys() - after.keys():
        changes.append(("Not found", display_name(before[mac]), "It left, or it was asleep or turned off"))
    both = before.keys() & after.keys()
    for mac in both:
        if before[mac]["ip"] != after[mac]["ip"]:
            changes.append(("New address", display_name(after[mac]), f"{before[mac]['ip']} to {after[mac]['ip']}"))

    note = ""
    if any(old.get(key) != new.get(key) for key in ("scan_type", "port_range", "lookup_cves")):
        note = "Ports were not compared, because the two scans used different settings."
    elif old.get("errors") or new.get("errors"):
        note = "Ports were not compared, because one of the scans had errors."
    else:
        changes += compare_items(old, new, before, after, both, "ports", "Port opened", "Port closed",
                                 lambda item: (item["port"], item["protocol"]),
                                 lambda item: f"{item['port']}  {item['service']}  {item['version']}".strip())
        changes += compare_items(old, new, before, after, both, "findings", "New finding", "Finding gone",
                                 lambda item: (item["port"], item["vulnerability"]),
                                 lambda item: f"{item['severity']}: {item['vulnerability']} on port {item['port']}")
    order = ["New device", "New finding", "Port opened", "Not found", "New address", "Port closed", "Finding gone"]
    return sorted(changes, key=lambda change: (order.index(change[0]), change[1:])), note


def compare_items(old, new, before, after, both, table, added, removed, key, describe):
    """Compare the ports or findings of the devices that are in both scans"""
    changes = []
    for mac in both:
        first = {key(item): item for item in old[table] if item["ip"] == before[mac]["ip"]}
        second = {key(item): item for item in new[table] if item["ip"] == after[mac]["ip"]}
        name = display_name(after[mac])
        changes += [(added, name, describe(second[item])) for item in second.keys() - first.keys()]
        changes += [(removed, name, describe(first[item])) for item in first.keys() - second.keys()]
    return changes
