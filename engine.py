#!/usr/bin/env python3
"""PortSentinel engine: scan a lab host with Nmap and rate each open port by risk."""
import ipaddress
import subprocess
import sys
import xml.etree.ElementTree as ET

SCAN_ARGS = ["-sV", "-T4", "-p", "1-10000"]

# port -> (risk level, reason)
RISK_RULES = {
    21:   ("High",   "FTP sends credentials in clear text"),
    23:   ("High",   "Telnet sends everything in clear text"),
    111:  ("Medium", "rpcbind exposes RPC services"),
    139:  ("High",   "SMB/NetBIOS is a frequent exploit target"),
    445:  ("High",   "SMB is a frequent exploit target"),
    512:  ("High",   "Legacy rexec has no encryption"),
    513:  ("High",   "Legacy rlogin has no encryption"),
    514:  ("High",   "Legacy rsh has no encryption"),
    1524: ("High",   "Port 1524 is a known bindshell backdoor port"),
    2049: ("High",   "NFS can expose files to the network"),
    3306: ("High",   "Database exposed directly to the network"),
    5432: ("High",   "Database exposed directly to the network"),
    5900: ("High",   "VNC remote desktop, often weakly protected"),
    6000: ("High",   "X11 can allow remote screen access"),
    6667: ("High",   "IRC daemon, some versions shipped backdoored"),
    1099: ("High",   "Java RMI registry has known remote code execution issues"),
    2121: ("Medium", "Alternate FTP service (ProFTPD), cleartext credentials"),
    6697: ("High",   "IRC over SSL, same UnrealIRCd service as 6667"),
    8787: ("High",   "Ruby DRb allows remote code execution when exposed"),
    22:   ("Medium", "SSH is a common brute-force target"),
    25:   ("Medium", "SMTP can be abused for relaying or user enumeration"),
    53:   ("Medium", "DNS can leak internal information"),
    80:   ("Medium", "HTTP is unencrypted"),
    3632: ("Medium", "distccd allows remote command execution if open"),
    8009: ("Medium", "AJP connector has had serious vulnerabilities"),
    8180: ("Medium", "Tomcat management interface"),
}
RISK_ORDER = {"High": 0, "Medium": 1, "Low": 2}


def validate_target(target):
    """Safety guard: one private IP address only. No hostnames, no ranges."""
    try:
        ip = ipaddress.ip_address(target)
    except ValueError:
        raise ValueError("Target must be a single IP address (no hostnames or ranges).")
    if not ip.is_private:
        raise ValueError("Only private lab IP addresses are allowed.")
    return str(ip)


def parse_xml(xml_text):
    root = ET.fromstring(xml_text)
    findings = []
    for port in root.iter("port"):
        state = port.find("state")
        if state is None or state.get("state") != "open":
            continue
        svc = port.find("service")
        number = int(port.get("portid"))
        name = svc.get("name", "unknown") if svc is not None else "unknown"
        product = svc.get("product", "") if svc is not None else ""
        version = svc.get("version", "") if svc is not None else ""
        risk, reason = RISK_RULES.get(number, ("Low", "No known issue in rule table"))
        findings.append({
            "port": number,
            "protocol": port.get("protocol"),
            "service": name,
            "version": f"{product} {version}".strip(),
            "risk": risk,
            "reason": reason,
        })
    findings.sort(key=lambda f: (RISK_ORDER[f["risk"]], f["port"]))
    return findings


def run_scan(target):
    target = validate_target(target)
    cmd = ["nmap", *SCAN_ARGS, "-oX", "-", target]
    result = subprocess.run(cmd, capture_output=True, text=True, timeout=600)
    if result.returncode != 0:
        raise RuntimeError(result.stderr.strip() or "Nmap failed")
    return parse_xml(result.stdout)


def print_report(target, findings):
    print(f"\nPortSentinel scan of {target}\n")
    print(f"{'PORT':<10}{'SERVICE':<14}{'VERSION':<32}{'RISK':<8}REASON")
    print("-" * 100)
    for f in findings:
        print(f"{str(f['port']) + '/' + f['protocol']:<10}{f['service']:<14}"
              f"{f['version'][:30]:<32}{f['risk']:<8}{f['reason']}")
    counts = {r: sum(1 for f in findings if f["risk"] == r) for r in RISK_ORDER}
    print(f"\nOpen ports: {len(findings)} | High: {counts['High']} | "
          f"Medium: {counts['Medium']} | Low: {counts['Low']}")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("Usage: python3 engine.py <target-ip>")
    try:
        results = run_scan(sys.argv[1])
    except (ValueError, RuntimeError) as e:
        sys.exit(f"Error: {e}")
    print_report(sys.argv[1], results)
