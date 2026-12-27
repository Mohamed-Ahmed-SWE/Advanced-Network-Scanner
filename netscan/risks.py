"""What an open port means for security, and what to do about it."""

COMMON_PORTS = ("21,22,23,25,53,80,110,135,139,143,443,445,515,554,631,993,995,1433,1723,"
                "3306,3389,5432,5555,5900,8008,8080,8443,9100,62078")

# port: (service, problem, severity, recommendation)
RISKY_PORTS = {
    21: ("FTP", "Unencrypted data transfer", "Medium", "Disable FTP or use SFTP/FTPS instead"),
    23: ("Telnet", "Unencrypted remote access", "High", "Disable Telnet and use SSH instead"),
    53: ("DNS", "DNS amplification attacks", "Medium", "Secure DNS configuration, disable recursion"),
    80: ("HTTP", "Unencrypted web traffic", "Low", "Implement HTTPS redirection"),
    135: ("RPC", "Remote code execution", "High", "Disable RPC if not needed, use firewall"),
    139: ("NetBIOS", "Information disclosure", "Medium", "Disable NetBIOS or restrict access"),
    445: ("SMB", "SMB vulnerabilities", "Critical", "Keep SMB updated, use SMB3+, restrict access"),
    1433: ("MSSQL", "Database exposure", "High", "Secure database access, use encryption"),
    3389: ("RDP", "Brute force attacks", "High", "Use strong passwords, enable NLA, restrict access"),
}
SEVERITIES = ["Critical", "High", "Medium", "Low"]


def assess_port(port):
    """Give one word about an open port"""
    if port in (21, 23, 135, 139, 445, 1433, 3389):
        return "High Risk"
    if port in (53, 80, 110, 143):
        return "Medium Risk"
    if port in (22, 443, 993, 995):
        return "Encrypted"
    return "Unknown"


def check_port(ip, port):
    """Return the known problem of an open port, or None"""
    if port not in RISKY_PORTS:
        return None
    service, problem, severity, recommendation = RISKY_PORTS[port]
    return {
        "ip": ip, "port": port, "vulnerability": problem, "severity": severity,
        "description": f"{service} is open on port {port}", "recommendation": recommendation,
        "source": "Open port",
    }
