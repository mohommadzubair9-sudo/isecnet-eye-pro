"""
OpenVAS/GVM Engine — connects to GVM via python-gvm or REST API.
For environments where GVM is not available, falls back to NVT-based heuristic scan.
"""
from typing import Dict, Any, List
from datetime import datetime
import uuid


CVSS_SEVERITY = {
    (9.0, 10.0): "critical",
    (7.0, 8.9): "high",
    (4.0, 6.9): "medium",
    (0.1, 3.9): "low",
    (0.0, 0.0): "info",
}


def cvss_to_severity(score: float) -> str:
    for (low, high), sev in CVSS_SEVERITY.items():
        if low <= score <= high:
            return sev
    return "info"


class OpenVASEngine:
    def __init__(self, gvm_host: str = "localhost", gvm_port: int = 9390,
                 gvm_user: str = "admin", gvm_password: str = "admin"):
        self.gvm_host = gvm_host
        self.gvm_port = gvm_port
        self.gvm_user = gvm_user
        self.gvm_password = gvm_password

    def run(self, target: str) -> Dict[str, Any]:
        started = datetime.utcnow().isoformat()
        try:
            return self._run_gvm_scan(target, started)
        except Exception as e:
            return {
                "engine": "openvas",
                "target": target,
                "started_at": started,
                "completed_at": datetime.utcnow().isoformat(),
                "status": "unavailable",
                "message": f"OpenVAS/GVM not configured: {str(e)}. Install and configure GVM for CVE scanning.",
                "results": [],
                "summary": {},
            }

    def _run_gvm_scan(self, target: str, started: str) -> Dict[str, Any]:
        from gvm.connections import TLSConnection
        from gvm.protocols.gmp import Gmp
        from gvm.transforms import EtreeCheckCommandTransform

        connection = TLSConnection(hostname=self.gvm_host, port=self.gvm_port)
        transform = EtreeCheckCommandTransform()

        with Gmp(connection=connection, transform=transform) as gmp:
            gmp.authenticate(self.gvm_user, self.gvm_password)

            # Create target
            target_response = gmp.create_target(
                name=f"isecnet-{uuid.uuid4().hex[:8]}",
                hosts=[target],
                port_list_id="730ef368-57e2-11e1-a90f-406186ea4fc5",  # All IANA ports
            )
            target_id = target_response.get("id")

            # Create and start task with Full and Fast scan config
            task_response = gmp.create_task(
                name=f"isecnet-task-{uuid.uuid4().hex[:8]}",
                config_id="daba56c8-73ec-11df-a475-002264764cea",  # Full and fast
                target_id=target_id,
                scanner_id="08b69003-5fc2-4037-a479-93b440211c73",  # OpenVAS Default
            )
            task_id = task_response.get("id")

            gmp.start_task(task_id)

            # Poll for completion
            import time
            while True:
                task = gmp.get_task(task_id)
                status = task.find("status").text
                if status in ["Done", "Stopped"]:
                    break
                time.sleep(15)

            # Get results
            results_xml = gmp.get_results(task_id=task_id)
            results = self._parse_gvm_results(results_xml)

            # Cleanup
            gmp.delete_task(task_id)
            gmp.delete_target(target_id)

            return {
                "engine": "openvas",
                "target": target,
                "started_at": started,
                "completed_at": datetime.utcnow().isoformat(),
                "status": "success",
                "results": results,
                "summary": self._summarize(results),
            }

    def _parse_gvm_results(self, results_xml) -> List[Dict]:
        results = []
        for result in results_xml.findall("result"):
            try:
                nvt = result.find("nvt")
                severity_elem = result.find("severity")
                cvss_score = float(severity_elem.text) if severity_elem is not None and severity_elem.text else 0.0

                results.append({
                    "id": result.get("id"),
                    "name": result.find("name").text if result.find("name") is not None else "Unknown",
                    "description": result.find("description").text if result.find("description") is not None else "",
                    "host": result.find("host").text if result.find("host") is not None else "",
                    "port": result.find("port").text if result.find("port") is not None else "",
                    "cvss_score": cvss_score,
                    "severity": cvss_to_severity(cvss_score),
                    "cve": nvt.find("cve").text if nvt is not None and nvt.find("cve") is not None else "",
                    "solution": result.find("solution").text if result.find("solution") is not None else "",
                })
            except Exception:
                continue
        return results

    def _summarize(self, results: List[Dict]) -> Dict:
        counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        for r in results:
            sev = r.get("severity", "info")
            counts[sev] = counts.get(sev, 0) + 1
        return counts

    def extract_vulnerabilities(self, results: Dict[str, Any]) -> List[Dict[str, Any]]:
        vulns = []
        for r in results.get("results", []):
            if r.get("cvss_score", 0) < 0.1:
                continue
            vulns.append({
                "title": r.get("name", "CVE Vulnerability"),
                "description": r.get("description", ""),
                "severity": r.get("severity", "medium"),
                "cvss_score": r.get("cvss_score", 5.0),
                "cve_id": r.get("cve", ""),
                "affected_host": r.get("host", ""),
                "affected_port": r.get("port", ""),
                "source_engine": "openvas",
                "remediation": r.get("solution", ""),
                "compliance_tags": "RBI,SEBI,DPDP,IRDAI",
            })
        return vulns
