from typing import List, Optional
from datetime import datetime
from sqlalchemy.orm import Session
from app.models.scan import Scan, ScanStatus, ScanEngine
from app.models.vulnerability import Vulnerability, Severity, VulnStatus
from app.models.target import Target
from app.services.ai_service import ai_service
from app.services.alert_service import create_alert_for_vulnerability
from app.engines.nmap_engine import NmapEngine
from app.engines.sslyze_engine import SSLyzeEngine
from app.engines.zap_engine import ZAPEngine
from app.engines.openvas_engine import OpenVASEngine
from app.engines.wazuh_engine import WazuhEngine
import logging

logger = logging.getLogger(__name__)


def compute_risk_score(vulns: List[Vulnerability]) -> float:
    if not vulns:
        return 0.0
    weights = {"critical": 25, "high": 10, "medium": 3, "low": 1, "info": 0}
    total = sum(weights.get(v.severity.value, 0) for v in vulns)
    return min(100.0, total)


def run_full_scan(db: Session, scan: Scan, target: Target) -> Scan:
    scan.status = ScanStatus.running
    scan.started_at = datetime.utcnow()
    db.commit()

    all_vulns = []

    # 1. Nmap
    if target.target_type.value in ("ip", "ip_range", "domain", "cidr"):
        try:
            logger.info(f"Running Nmap on {target.value}")
            nmap = NmapEngine()
            nmap_results = nmap.run(target.value)
            scan.nmap_results = nmap_results
            db.commit()
            vulns = nmap.extract_vulnerabilities(nmap_results)
            all_vulns.extend([("nmap", v) for v in vulns])
        except Exception as e:
            logger.error(f"Nmap error: {e}")

    # 2. SSLyze
    if target.target_type.value in ("domain", "url"):
        try:
            logger.info(f"Running SSLyze on {target.value}")
            sslyze = SSLyzeEngine()
            ssl_results = sslyze.run(target.value)
            scan.sslyze_results = ssl_results
            db.commit()
            vulns = sslyze.extract_vulnerabilities(ssl_results)
            all_vulns.extend([("sslyze", v) for v in vulns])
        except Exception as e:
            logger.error(f"SSLyze error: {e}")

    # 3. OWASP ZAP
    if target.target_type.value in ("url", "domain"):
        try:
            url = target.value if target.value.startswith("http") else f"https://{target.value}"
            logger.info(f"Running OWASP ZAP on {url}")
            zap = ZAPEngine()
            zap_results = zap.run(url)
            scan.zap_results = zap_results
            db.commit()
            vulns = zap.extract_vulnerabilities(zap_results)
            all_vulns.extend([("zap", v) for v in vulns])
        except Exception as e:
            logger.error(f"ZAP error: {e}")

    # 4. OpenVAS
    try:
        logger.info(f"Running OpenVAS on {target.value}")
        openvas = OpenVASEngine()
        openvas_results = openvas.run(target.value)
        scan.openvas_results = openvas_results
        db.commit()
        if openvas_results.get("status") == "success":
            vulns = openvas.extract_vulnerabilities(openvas_results)
            all_vulns.extend([("openvas", v) for v in vulns])
    except Exception as e:
        logger.error(f"OpenVAS error: {e}")

    # 5. Wazuh
    try:
        logger.info("Pulling Wazuh events")
        wazuh = WazuhEngine()
        wazuh_results = wazuh.run()
        scan.wazuh_results = wazuh_results
        db.commit()
        if wazuh_results.get("status") == "success":
            vulns = wazuh.extract_vulnerabilities(wazuh_results)
            all_vulns.extend([("wazuh", v) for v in vulns])
    except Exception as e:
        logger.error(f"Wazuh error: {e}")

    # Persist vulnerabilities
    severity_enum = {
        "critical": Severity.critical,
        "high": Severity.high,
        "medium": Severity.medium,
        "low": Severity.low,
        "info": Severity.info,
    }

    vuln_objects = []
    for engine_name, v_data in all_vulns:
        try:
            vuln = Vulnerability(
                target_id=target.id,
                scan_id=scan.id,
                title=v_data["title"],
                description=v_data.get("description", ""),
                severity=severity_enum.get(v_data["severity"], Severity.info),
                cvss_score=v_data.get("cvss_score"),
                cve_id=v_data.get("cve_id"),
                affected_host=v_data.get("affected_host"),
                affected_port=v_data.get("affected_port"),
                affected_url=v_data.get("affected_url"),
                affected_service=v_data.get("affected_service"),
                evidence=v_data.get("evidence"),
                remediation=v_data.get("remediation"),
                source_engine=engine_name,
                compliance_tags=v_data.get("compliance_tags", "RBI,SEBI,DPDP"),
            )
            # Get AI fix for critical/high
            if vuln.severity.value in ("critical", "high"):
                try:
                    vuln.ai_fix = ai_service.get_fix_recommendation(
                        vuln.title, vuln.description or "", vuln.severity.value, vuln.cve_id
                    )
                except Exception:
                    pass

            db.add(vuln)
            db.flush()
            vuln_objects.append(vuln)

            # Fire alert for critical/high
            create_alert_for_vulnerability(db, vuln)
        except Exception as e:
            logger.error(f"Error saving vulnerability: {e}")

    # Compute risk score
    db.commit()
    scan.risk_score = compute_risk_score(vuln_objects)
    scan.status = ScanStatus.completed
    scan.completed_at = datetime.utcnow()
    target.last_scanned = datetime.utcnow()
    db.commit()
    db.refresh(scan)
    return scan
