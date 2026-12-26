"""Save scan results to a file."""
import json
from datetime import datetime

from .assistant import describe_scan


def write_report(path, devices, ports, findings):
    """Save the results as JSON or as plain text"""
    with open(path, "w", encoding="utf-8") as file:
        if path.endswith(".json"):
            json.dump({"scan_timestamp": datetime.now().isoformat(), "devices": devices, "ports": ports,
                       "vulnerabilities": findings}, file, indent=2, ensure_ascii=False)
            return
        file.write(f"Network Scan Results\nTimestamp: {datetime.now().isoformat()}\n\n")
        file.write(describe_scan(devices, ports, findings) + "\n")
