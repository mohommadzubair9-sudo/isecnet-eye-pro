from typing import Dict, Any, List
from datetime import datetime
import socket


WEAK_CIPHERS = ["RC4", "DES", "3DES", "NULL", "EXPORT", "anon"]
WEAK_TLS_VERSIONS = ["ssl_2_0", "ssl_3_0", "tls_1_0", "tls_1_1"]
TLS_VERSION_LABELS = {
    "ssl_2_0": "SSLv2",
    "ssl_3_0": "SSLv3",
    "tls_1_0": "TLS 1.0",
    "tls_1_1": "TLS 1.1",
    "tls_1_2": "TLS 1.2",
    "tls_1_3": "TLS 1.3",
}


class SSLyzeEngine:
    def run(self, target: str) -> Dict[str, Any]:
        started = datetime.utcnow().isoformat()
        try:
            from sslyze import (
                Scanner, ServerNetworkLocation, ServerScanRequest,
                ScanCommand,
            )
            from sslyze.errors import ServerHostnameCouldNotBeResolved, ConnectionToServerFailed

            hostname = target.replace("https://", "").replace("http://", "").split("/")[0].split(":")[0]
            port = 443

            server_location = ServerNetworkLocation(hostname=hostname, port=port)
            scan_request = ServerScanRequest(
                server_location=server_location,
                scan_commands={
                    ScanCommand.CERTIFICATE_INFO,
                    ScanCommand.SSL_2_0_CIPHER_SUITES,
                    ScanCommand.SSL_3_0_CIPHER_SUITES,
                    ScanCommand.TLS_1_0_CIPHER_SUITES,
                    ScanCommand.TLS_1_1_CIPHER_SUITES,
                    ScanCommand.TLS_1_2_CIPHER_SUITES,
                    ScanCommand.TLS_1_3_CIPHER_SUITES,
                    ScanCommand.HEARTBLEED,
                    ScanCommand.ROBOT,
                },
            )
            scanner = Scanner()
            scanner.queue_scans([scan_request])

            results_data = {
                "engine": "sslyze",
                "target": target,
                "hostname": hostname,
                "started_at": started,
                "completed_at": None,
                "status": "success",
                "certificate": {},
                "tls_versions": {},
                "weak_ciphers_found": [],
                "vulnerabilities": [],
                "compliance": {},
            }

            for result in scanner.get_results():
                results_data = self._parse_result(result, results_data, hostname)

            results_data["completed_at"] = datetime.utcnow().isoformat()
            return results_data

        except ImportError:
            return self._fallback_ssl_check(target, started)
        except Exception as e:
            return {
                "engine": "sslyze",
                "target": target,
                "started_at": started,
                "completed_at": datetime.utcnow().isoformat(),
                "status": "error",
                "error": str(e),
                "certificate": {},
                "tls_versions": {},
                "weak_ciphers_found": [],
                "vulnerabilities": [],
            }

    def _parse_result(self, result, data: dict, hostname: str) -> dict:
        from sslyze import ScanCommand

        # Certificate info
        if result.scan_result.certificate_info:
            cert_result = result.scan_result.certificate_info
            try:
                cert = cert_result.result.certificate_deployments[0].received_certificate_chain[0]
                not_after = cert.not_valid_after_utc
                days_remaining = (not_after - datetime.now(not_after.tzinfo)).days
                data["certificate"] = {
                    "subject": cert.subject.rfc4514_string(),
                    "issuer": cert.issuer.rfc4514_string(),
                    "not_valid_after": not_after.isoformat(),
                    "days_remaining": days_remaining,
                    "expired": days_remaining < 0,
                    "expiring_soon": 0 <= days_remaining <= 30,
                }
            except Exception:
                pass

        # TLS version support
        version_commands = {
            ScanCommand.SSL_2_0_CIPHER_SUITES: "ssl_2_0",
            ScanCommand.SSL_3_0_CIPHER_SUITES: "ssl_3_0",
            ScanCommand.TLS_1_0_CIPHER_SUITES: "tls_1_0",
            ScanCommand.TLS_1_1_CIPHER_SUITES: "tls_1_1",
            ScanCommand.TLS_1_2_CIPHER_SUITES: "tls_1_2",
            ScanCommand.TLS_1_3_CIPHER_SUITES: "tls_1_3",
        }
        for cmd, version_key in version_commands.items():
            attr = f"{version_key}_cipher_suites"
            scan_attr = getattr(result.scan_result, attr, None)
            if scan_attr and scan_attr.result:
                accepted = [cs.cipher_suite.name for cs in scan_attr.result.accepted_cipher_suites]
                data["tls_versions"][version_key] = {
                    "supported": len(accepted) > 0,
                    "label": TLS_VERSION_LABELS.get(version_key, version_key),
                    "cipher_count": len(accepted),
                    "ciphers": accepted[:10],
                }

        return data

    def _fallback_ssl_check(self, target: str, started: str) -> Dict[str, Any]:
        """Basic SSL check using ssl module when sslyze is not available."""
        import ssl
        hostname = target.replace("https://", "").replace("http://", "").split("/")[0]
        try:
            ctx = ssl.create_default_context()
            conn = ctx.wrap_socket(socket.socket(), server_hostname=hostname)
            conn.settimeout(10)
            conn.connect((hostname, 443))
            cert = conn.getpeercert()
            conn.close()

            from datetime import datetime
            import time
            not_after_str = cert.get("notAfter", "")
            not_after = datetime.strptime(not_after_str, "%b %d %H:%M:%S %Y %Z") if not_after_str else None
            days_remaining = (not_after - datetime.utcnow()).days if not_after else None

            return {
                "engine": "sslyze",
                "target": target,
                "hostname": hostname,
                "started_at": started,
                "completed_at": datetime.utcnow().isoformat(),
                "status": "success",
                "certificate": {
                    "subject": str(cert.get("subject", "")),
                    "issuer": str(cert.get("issuer", "")),
                    "not_valid_after": not_after.isoformat() if not_after else None,
                    "days_remaining": days_remaining,
                    "expired": days_remaining < 0 if days_remaining is not None else False,
                    "expiring_soon": 0 <= (days_remaining or 999) <= 30,
                },
                "tls_versions": {},
                "weak_ciphers_found": [],
                "vulnerabilities": [],
            }
        except Exception as e:
            return {
                "engine": "sslyze",
                "target": target,
                "started_at": started,
                "completed_at": datetime.utcnow().isoformat(),
                "status": "error",
                "error": str(e),
                "certificate": {},
                "tls_versions": {},
                "weak_ciphers_found": [],
                "vulnerabilities": [],
            }

    def extract_vulnerabilities(self, results: Dict[str, Any]) -> List[Dict[str, Any]]:
        vulns = []
        cert = results.get("certificate", {})
        hostname = results.get("hostname", results.get("target", ""))

        if cert.get("expired"):
            vulns.append({
                "title": f"SSL Certificate Expired on {hostname}",
                "description": f"The SSL certificate expired. All connections are insecure.",
                "severity": "critical",
                "cvss_score": 9.0,
                "affected_host": hostname,
                "affected_port": "443",
                "source_engine": "sslyze",
                "remediation": "Renew the SSL certificate immediately.",
                "compliance_tags": "RBI,SEBI,DPDP,IRDAI",
            })
        elif cert.get("expiring_soon"):
            days = cert.get("days_remaining", 0)
            vulns.append({
                "title": f"SSL Certificate Expiring in {days} Days on {hostname}",
                "description": f"Certificate will expire soon.",
                "severity": "high",
                "cvss_score": 7.0,
                "affected_host": hostname,
                "affected_port": "443",
                "source_engine": "sslyze",
                "remediation": "Renew the SSL certificate before expiry.",
                "compliance_tags": "RBI,SEBI,DPDP,IRDAI",
            })

        for version_key in WEAK_TLS_VERSIONS:
            tls_info = results.get("tls_versions", {}).get(version_key, {})
            if tls_info.get("supported"):
                label = TLS_VERSION_LABELS.get(version_key, version_key)
                vulns.append({
                    "title": f"Weak Protocol {label} Enabled on {hostname}",
                    "description": f"{label} is deprecated and insecure.",
                    "severity": "high" if version_key in ["ssl_2_0", "ssl_3_0"] else "medium",
                    "cvss_score": 7.5 if version_key in ["ssl_2_0", "ssl_3_0"] else 5.3,
                    "affected_host": hostname,
                    "affected_port": "443",
                    "source_engine": "sslyze",
                    "remediation": f"Disable {label} in your web server / load balancer configuration. Only allow TLS 1.2+.",
                    "compliance_tags": "RBI,SEBI,DPDP",
                })

        return vulns
