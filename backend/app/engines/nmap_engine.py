import nmap
import json
from typing import Dict, Any, List
from datetime import datetime


DANGEROUS_PORTS = {
    21: "FTP - often unencrypted, brute-force risk",
    22: "SSH - ensure key auth, disable root login",
    23: "Telnet - plaintext, replace with SSH",
    25: "SMTP - open relay risk",
    445: "SMB - EternalBlue/ransomware vector",
    3389: "RDP - brute-force / BlueKeep risk",
    1433: "MSSQL - should not be internet-exposed",
    3306: "MySQL - should not be internet-exposed",
    5432: "PostgreSQL - should not be internet-exposed",
    6379: "Redis - often unauthenticated",
    27017: "MongoDB - often unauthenticated",
    5900: "VNC - weak auth risk",
    8080: "HTTP Proxy/Dev server - may expose sensitive endpoints",
}


class NmapEngine:
    def __init__(self):
        self.scanner = nmap.PortScanner()

    def run(self, target: str) -> Dict[str, Any]:
        started = datetime.utcnow().isoformat()
        try:
            # Service version detection + OS detection + default scripts
            self.scanner.scan(
                hosts=target,
                arguments="-sV -sC -O --open -T4 --host-timeout 300s",
            )
            results = self._parse_results()
            return {
                "engine": "nmap",
                "target": target,
                "started_at": started,
                "completed_at": datetime.utcnow().isoformat(),
                "status": "success",
                "hosts": results["hosts"],
                "open_ports": results["open_ports"],
                "dangerous_ports": results["dangerous_ports"],
                "summary": results["summary"],
            }
        except Exception as e:
            return {
                "engine": "nmap",
                "target": target,
                "started_at": started,
                "completed_at": datetime.utcnow().isoformat(),
                "status": "error",
                "error": str(e),
                "hosts": [],
                "open_ports": [],
                "dangerous_ports": [],
            }

    def _parse_results(self) -> Dict[str, Any]:
        hosts = []
        all_open_ports = []
        dangerous = []

        for host in self.scanner.all_hosts():
            host_data = {
                "ip": host,
                "hostname": self.scanner[host].hostname(),
                "state": self.scanner[host].state(),
                "os": self._get_os(host),
                "ports": [],
            }
            for proto in self.scanner[host].all_protocols():
                ports = self.scanner[host][proto].keys()
                for port in sorted(ports):
                    port_info = self.scanner[host][proto][port]
                    if port_info["state"] == "open":
                        entry = {
                            "port": port,
                            "protocol": proto,
                            "service": port_info.get("name", "unknown"),
                            "version": port_info.get("version", ""),
                            "product": port_info.get("product", ""),
                            "state": port_info["state"],
                        }
                        host_data["ports"].append(entry)
                        all_open_ports.append(f"{host}:{port}/{proto}")

                        if port in DANGEROUS_PORTS:
                            dangerous.append({
                                "host": host,
                                "port": port,
                                "service": port_info.get("name", "unknown"),
                                "risk": DANGEROUS_PORTS[port],
                                "severity": "high" if port in [23, 445, 3389] else "medium",
                            })
            hosts.append(host_data)

        return {
            "hosts": hosts,
            "open_ports": all_open_ports,
            "dangerous_ports": dangerous,
            "summary": {
                "total_hosts": len(hosts),
                "total_open_ports": len(all_open_ports),
                "dangerous_port_count": len(dangerous),
            },
        }

    def _get_os(self, host: str) -> str:
        try:
            os_matches = self.scanner[host].get("osmatch", [])
            if os_matches:
                return os_matches[0].get("name", "Unknown")
        except Exception:
            pass
        return "Unknown"

    def extract_vulnerabilities(self, results: Dict[str, Any]) -> List[Dict[str, Any]]:
        vulns = []
        for dp in results.get("dangerous_ports", []):
            vulns.append({
                "title": f"Dangerous port {dp['port']} open on {dp['host']}",
                "description": dp["risk"],
                "severity": dp["severity"],
                "cvss_score": 7.5 if dp["severity"] == "high" else 5.0,
                "affected_host": dp["host"],
                "affected_port": str(dp["port"]),
                "affected_service": dp["service"],
                "source_engine": "nmap",
                "remediation": f"Close port {dp['port']} if not required. Apply firewall rules to restrict access.",
                "compliance_tags": "RBI,SEBI,DPDP",
            })
        return vulns
