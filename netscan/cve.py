"""Look up published vulnerabilities (CVE) for a program version in the official US database, NVD."""
import json
import re
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0?"
SECONDS_BETWEEN_REQUESTS = 6.5  # NVD allows 5 requests every 30 seconds
MOST_RESULTS = 5
_cache = {}
_lock = threading.Lock()
_last_request = 0.0


RENAMED_VENDORS = {"igor_sysoev": "f5", "vsftpd": "vsftpd_project"}  # Nmap: NVD


def split_version(text):
    return tuple(int(number) for number in re.findall(r"\d+", text))


def cpe_to_match(cpe):
    """Change Nmap's program name (cpe:/a:vendor:product:version) to (vendor, product, version), or None"""
    parts = cpe.removeprefix("cpe:/").split(":")
    if len(parts) < 4 or parts[0] != "a":
        return None
    version = re.match(r"\d+(\.\d+)*", parts[3])  # "9.6p1" -> "9.6"
    if not version:
        return None
    return RENAMED_VENDORS.get(parts[1], parts[1]), parts[2], version.group()


def affects(item, vendor, product, version):
    """Check NVD's own version ranges, so an old bug is never shown for a new version"""
    wanted = split_version(version)
    for configuration in item.get("configurations", []):
        for node in configuration["nodes"]:
            for rule in node["cpeMatch"]:
                name = rule["criteria"].split(":")
                if not rule["vulnerable"] or name[3:5] != [vendor, product]:
                    continue
                if name[5] not in ("*", "-"):
                    if split_version(name[5]) == wanted:
                        return True
                    continue
                limits = [
                    ("versionStartIncluding", lambda limit: wanted >= limit),
                    ("versionStartExcluding", lambda limit: wanted > limit),
                    ("versionEndIncluding", lambda limit: wanted <= limit),
                    ("versionEndExcluding", lambda limit: wanted < limit),
                ]
                used = [test(split_version(rule[key])) for key, test in limits if key in rule]
                if used and all(used):
                    return True
    return False


def read_cve(item):
    """Pick the useful fields of one NVD record"""
    metrics = item.get("metrics", {})
    for name in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        if metrics.get(name):
            entry = metrics[name][0]
            data = entry["cvssData"]
            severity = (data.get("baseSeverity") or entry.get("baseSeverity", "")).title()
            text = next((d["value"] for d in item["descriptions"] if d["lang"] == "en"), "")
            return {"id": item["id"], "score": data["baseScore"], "severity": severity, "text": text}
    return None


def find_cves(cpe):
    """Return the most serious CVEs of a program version. Only the name and version are sent"""
    global _last_request
    match = cpe_to_match(cpe)
    if not match:
        return []
    with _lock:
        if match not in _cache:
            time.sleep(max(0, _last_request + SECONDS_BETWEEN_REQUESTS - time.time()))
            name = "cpe:2.3:a:{}:{}:{}:-:*:*:*:*:*:*".format(*match)
            query = urllib.parse.urlencode({"cpeName": name, "resultsPerPage": 500})
            request = urllib.request.Request(NVD_URL + query + "&isVulnerable&noRejected",
                                             headers={"User-Agent": "network-scanner"})
            _last_request = time.time()
            with urllib.request.urlopen(request, timeout=25) as response:
                records = json.load(response)["vulnerabilities"]
            found = [read_cve(record["cve"]) for record in records if affects(record["cve"], *match)]
            found = [cve for cve in found if cve]
            _cache[match] = sorted(found, key=lambda cve: -cve["score"])[:MOST_RESULTS]
        return _cache[match]
