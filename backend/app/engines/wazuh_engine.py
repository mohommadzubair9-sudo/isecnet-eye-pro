"""
Wazuh Engine — connects to Wazuh Manager REST API to pull agent events and alerts.
Wazuh agents must be installed on target servers separately.
"""
from typing import Dict, Any, List, Optional
from datetime import datetime, timedelta
import httpx


WAZUH_RULE_SEVERITY = {
    (12, 15): "critical",
    (9, 11): "high",
    (6, 8): "medium",
    (1, 5): "low",
}

WAZUH_COMPLIANCE_TAGS = {
    "authentication": "RBI,SEBI,DPDP",
    "file_integrity": "RBI,SEBI,DPDP,IRDAI",
    "malware": "RBI,SEBI,DPDP,IRDAI",
    "vulnerability": "RBI,SEBI,DPDP",
    "policy": "DPDP,SEBI",
}


def rule_level_to_severity(level: int) -> str:
    for (low, high), sev in WAZUH_RULE_SEVERITY.items():
        if low <= level <= high:
            return sev
    return "info"


class WazuhEngine:
    def __init__(self, host: str = "localhost", port: int = 55000,
                 user: str = "wazuh", password: str = "wazuh"):
        self.base_url = f"https://{host}:{port}"
        self.user = user
        self.password = password
        self._token: Optional[str] = None

    def _authenticate(self) -> str:
        response = httpx.post(
            f"{self.base_url}/security/user/authenticate",
            auth=(self.user, self.password),
            verify=False,
            timeout=15,
        )
        response.raise_for_status()
        return response.json()["data"]["token"]

    def _headers(self) -> dict:
        if not self._token:
            self._token = self._authenticate()
        return {"Authorization": f"Bearer {self._token}"}

    def run(self, agent_name: Optional[str] = None) -> Dict[str, Any]:
        started = datetime.utcnow().isoformat()
        try:
            alerts = self._fetch_alerts(agent_name)
            agents = self._fetch_agents()
            return {
                "engine": "wazuh",
                "target": agent_name or "all_agents",
                "started_at": started,
                "completed_at": datetime.utcnow().isoformat(),
                "status": "success",
                "alerts": alerts,
                "agents": agents,
                "summary": self._summarize(alerts),
            }
        except Exception as e:
            return {
                "engine": "wazuh",
                "target": agent_name or "all_agents",
                "started_at": started,
                "completed_at": datetime.utcnow().isoformat(),
                "status": "unavailable",
                "message": f"Wazuh not configured: {str(e)}. Install Wazuh agents on servers.",
                "alerts": [],
                "agents": [],
                "summary": {},
            }

    def _fetch_alerts(self, agent_name: Optional[str] = None) -> List[Dict]:
        params = {
            "limit": 500,
            "sort": "-timestamp",
            "q": f"timestamp>{(datetime.utcnow() - timedelta(hours=24)).isoformat()}",
        }
        if agent_name:
            params["q"] += f";agent.name={agent_name}"

        resp = httpx.get(
            f"{self.base_url}/alerts",
            headers=self._headers(),
            params=params,
            verify=False,
            timeout=30,
        )
        resp.raise_for_status()
        return resp.json().get("data", {}).get("affected_items", [])

    def _fetch_agents(self) -> List[Dict]:
        resp = httpx.get(
            f"{self.base_url}/agents",
            headers=self._headers(),
            params={"limit": 100},
            verify=False,
            timeout=15,
        )
        resp.raise_for_status()
        return resp.json().get("data", {}).get("affected_items", [])

    def _summarize(self, alerts: List[Dict]) -> Dict:
        counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        for alert in alerts:
            level = alert.get("rule", {}).get("level", 0)
            sev = rule_level_to_severity(int(level))
            counts[sev] = counts.get(sev, 0) + 1
        return counts

    def extract_vulnerabilities(self, results: Dict[str, Any]) -> List[Dict[str, Any]]:
        vulns = []
        seen = set()

        for alert in results.get("alerts", []):
            rule = alert.get("rule", {})
            level = int(rule.get("level", 0))
            title = rule.get("description", "Security Event")
            agent = alert.get("agent", {}).get("name", "unknown")
            rule_id = str(rule.get("id", ""))

            if rule_id in seen:
                continue
            seen.add(rule_id)

            sev = rule_level_to_severity(level)
            compliance = "RBI,SEBI,DPDP"
            for keyword, tags in WAZUH_COMPLIANCE_TAGS.items():
                if keyword.lower() in title.lower():
                    compliance = tags
                    break

            vulns.append({
                "title": f"[Wazuh] {title}",
                "description": f"Agent: {agent}. Rule level: {level}. Groups: {', '.join(rule.get('groups', []))}",
                "severity": sev,
                "cvss_score": min(10.0, level * 0.8),
                "affected_host": agent,
                "source_engine": "wazuh",
                "remediation": "Review event details, investigate root cause, apply system hardening.",
                "compliance_tags": compliance,
            })

        return vulns
