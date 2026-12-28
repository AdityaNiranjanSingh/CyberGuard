"""Defensive import adapters for scanner report files. No scanning is performed."""
import json
from defusedxml import ElementTree as ET

def _finding(title, description="", severity="Medium", score=None, cve="", remediation="", source="Imported"):
    return dict(title=str(title)[:220], description=str(description)[:5000],
                severity=severity, cvss_score=float(score) if score is not None else None,
                cve=str(cve or "")[:50], remediation=str(remediation or "")[:5000],
                source=source, status="Open")

def parse_nmap_xml(raw: bytes):
    root = ET.fromstring(raw)
    out = []
    for host in root.findall("host"):
        addr = host.find("address")
        host_label = addr.get("addr") if addr is not None else "unknown host"
        for port in host.findall(".//port"):
            state = port.find("state")
            if state is not None and state.get("state") == "open":
                service = port.find("service")
                svc = service.get("name", "unknown service") if service is not None else "unknown service"
                proto = port.get("protocol", "tcp")
                pid = port.get("portid", "?")
                out.append(_finding(
                    f"Open port {pid}/{proto} on {host_label}",
                    f"Nmap reported an open {svc} service on {host_label}. Review whether this service is required, restrict network exposure, and verify patching and authentication.",
                    "Medium", source="Nmap"
                ))
    return out

def parse_zap_json(raw: bytes):
    data = json.loads(raw.decode("utf-8-sig"))
    out = []
    sites = data.get("site", []) if isinstance(data, dict) else []
    for site in sites:
        for alert in site.get("alerts", []):
            risk = str(alert.get("riskdesc", "Medium")).split()[0].title()
            if risk not in ("Informational", "Low", "Medium", "High"):
                risk = "Medium"
            instances = alert.get("instances", [])
            sample = instances[0] if instances else {}
            desc = alert.get("desc", "")
            url = sample.get("uri", "")
            out.append(_finding(
                alert.get("name") or alert.get("alert") or "ZAP alert",
                f"{desc}\nExample URL: {url}\nEvidence: {sample.get('evidence','')}",
                risk, remediation=alert.get("solution", ""), source="OWASP ZAP"
            ))
    return out

def parse_trivy_json(raw: bytes):
    data = json.loads(raw.decode("utf-8-sig"))
    out = []
    for result in data.get("Results", []) or []:
        target = result.get("Target", "unknown target")
        for vuln in result.get("Vulnerabilities", []) or []:
            sev = str(vuln.get("Severity", "UNKNOWN")).title()
            if sev not in ("Critical", "High", "Medium", "Low"):
                sev = "Medium"
            score = vuln.get("CVSS", {})
            numeric = None
            if isinstance(score, dict):
                scores = [
                    float(provider["V3Score"])
                    for provider in score.values()
                    if isinstance(provider, dict) and provider.get("V3Score") is not None
                ]
                if scores:
                    numeric = max(scores)
            out.append(_finding(
                f"{vuln.get('VulnerabilityID','Vulnerability')} in {vuln.get('PkgName','package')}",
                f"Target: {target}\nInstalled: {vuln.get('InstalledVersion','?')}\nFixed in: {vuln.get('FixedVersion','Not specified')}\n{vuln.get('Description','')}",
                sev, numeric, cve=vuln.get("VulnerabilityID",""),
                remediation=f"Upgrade {vuln.get('PkgName','the affected package')} to {vuln.get('FixedVersion')} where compatible, then rebuild and rescan.",
                source="Trivy"
            ))
    return out
