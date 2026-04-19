from typing import Dict, Any, List
from datetime import datetime
import time
from app.config import settings


OWASP_TOP10_MAP = {
    "40012": ("SQL Injection", "critical", 9.8, "A03:2021"),
    "40014": ("Cross Site Scripting (XSS)", "high", 8.8, "A03:2021"),
    "40016": ("Cross Site Scripting (XSS) - Persistent", "high", 8.8, "A03:2021"),
    "40017": ("Cross Site Scripting (XSS) - Persistent - Prime", "high", 8.8, "A03:2021"),
    "40018": ("SQL Injection - MySQL", "critical", 9.8, "A03:2021"),
    "40019": ("SQL Injection - Hypersonic SQL", "critical", 9.8, "A03:2021"),
    "40020": ("SQL Injection - Oracle", "critical", 9.8, "A03:2021"),
    "40021": ("SQL Injection - SQLite", "critical", 9.8, "A03:2021"),
    "40022": ("Blind SQL Injection", "critical", 9.8, "A03:2021"),
    "10010": ("Cookie No HttpOnly Flag", "medium", 4.3, "A05:2021"),
    "10011": ("Cookie Without Secure Flag", "medium", 4.3, "A05:2021"),
    "10015": ("Incomplete or No Cache-control Header", "low", 2.6, "A05:2021"),
    "10016": ("Web Browser XSS Protection Not Enabled", "low", 2.6, "A03:2021"),
    "10017": ("Cross-Domain JavaScript Source File Inclusion", "low", 2.6, "A08:2021"),
    "10019": ("Content-type Header Missing", "low", 2.6, "A05:2021"),
    "10020": ("X-Frame-Options Header Not Set", "medium", 4.3, "A05:2021"),
    "10021": ("X-Content-Type-Options Header Missing", "low", 2.6, "A05:2021"),
    "10023": ("Information Disclosure - Debug Error Messages", "medium", 5.3, "A09:2021"),
    "10024": ("Information Disclosure - Sensitive Information in URL", "medium", 5.3, "A09:2021"),
    "10025": ("Information Disclosure - Sensitive Information in HTTP Referrer Header", "medium", 5.3, "A09:2021"),
    "10038": ("Content Security Policy (CSP) Header Not Set", "medium", 5.3, "A05:2021"),
    "10098": ("Cross-Domain Misconfiguration", "medium", 5.3, "A01:2021"),
    "10105": ("Weak Authentication Method", "medium", 6.5, "A07:2021"),
    "20012": ("Anti-CSRF Tokens Check", "medium", 6.5, "A01:2021"),
    "90001": ("Insecure JSF ViewState", "medium", 5.0, "A02:2021"),
    "90011": ("Charset Mismatch", "low", 2.6, "A03:2021"),
    "90022": ("Application Error Disclosure", "medium", 5.3, "A09:2021"),
    "90033": ("Loosely Scoped Cookie", "low", 3.5, "A05:2021"),
}


class ZAPEngine:
    def __init__(self):
        self.zap_host = settings.zap_host
        self.api_key = settings.zap_api_key

    def run(self, target_url: str) -> Dict[str, Any]:
        started = datetime.utcnow().isoformat()
        try:
            from zapv2 import ZAPv2
            zap = ZAPv2(apikey=self.api_key, proxies={"http": self.zap_host, "https": self.zap_host})

            # Spider crawl
            zap.urlopen(target_url)
            time.sleep(2)
            spider_id = zap.spider.scan(target_url, apikey=self.api_key)
            while int(zap.spider.status(spider_id)) < 100:
                time.sleep(3)

            # Active scan
            scan_id = zap.ascan.scan(target_url, apikey=self.api_key)
            while int(zap.ascan.status(scan_id)) < 100:
                time.sleep(5)

            alerts = zap.core.alerts(baseurl=target_url)

            return {
                "engine": "zap",
                "target": target_url,
                "started_at": started,
                "completed_at": datetime.utcnow().isoformat(),
                "status": "success",
                "alerts": alerts,
                "alert_count": len(alerts),
                "summary": self._summarize_alerts(alerts),
            }
        except Exception as e:
            return {
                "engine": "zap",
                "target": target_url,
                "started_at": started,
                "completed_at": datetime.utcnow().isoformat(),
                "status": "error",
                "error": str(e),
                "alerts": [],
                "alert_count": 0,
                "summary": {},
            }

    def _summarize_alerts(self, alerts: list) -> Dict[str, Any]:
        counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        risk_map = {"3": "critical", "2": "high", "1": "medium", "0": "low"}
        for alert in alerts:
            risk = risk_map.get(str(alert.get("riskcode", "0")), "info")
            counts[risk] = counts.get(risk, 0) + 1
        return counts

    def extract_vulnerabilities(self, results: Dict[str, Any]) -> List[Dict[str, Any]]:
        vulns = []
        risk_map = {"3": "critical", "2": "high", "1": "medium", "0": "low"}

        for alert in results.get("alerts", []):
            plugin_id = str(alert.get("pluginId", ""))
            risk_code = str(alert.get("riskcode", "0"))
            severity = risk_map.get(risk_code, "low")

            owasp_info = OWASP_TOP10_MAP.get(plugin_id, (None, None, None, None))
            cvss = float(alert.get("cvssScore", owasp_info[2] or 5.0))

            vulns.append({
                "title": alert.get("alert", "Web Application Vulnerability"),
                "description": alert.get("description", ""),
                "severity": severity,
                "cvss_score": cvss,
                "affected_host": results.get("target", ""),
                "affected_url": alert.get("url", ""),
                "affected_port": "443",
                "evidence": alert.get("evidence", ""),
                "source_engine": "zap",
                "remediation": alert.get("solution", ""),
                "compliance_tags": "RBI,SEBI,DPDP",
            })

        return vulns
