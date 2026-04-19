import httpx
import asyncio
import aiosmtplib
from email.message import EmailMessage
from typing import List, Optional
from sqlalchemy.orm import Session
from app.models.alert import Alert, AlertSeverity, AlertStatus
from app.models.vulnerability import Vulnerability
from app.config import settings
import logging

logger = logging.getLogger(__name__)


def severity_to_alert_severity(sev: str) -> AlertSeverity:
    mapping = {
        "critical": AlertSeverity.critical,
        "high": AlertSeverity.high,
        "medium": AlertSeverity.warning,
        "low": AlertSeverity.info,
        "info": AlertSeverity.info,
    }
    return mapping.get(sev.lower(), AlertSeverity.info)


def create_alert_for_vulnerability(db: Session, vuln: Vulnerability) -> Optional[Alert]:
    if vuln.severity.value not in ("critical", "high"):
        return None

    alert = Alert(
        vulnerability_id=vuln.id,
        scan_id=vuln.scan_id,
        title=f"[{vuln.severity.value.upper()}] {vuln.title}",
        message=(
            f"Vulnerability detected on {vuln.affected_host or 'unknown host'}. "
            f"CVE: {vuln.cve_id or 'N/A'}. CVSS: {vuln.cvss_score or 'N/A'}. "
            f"Engine: {vuln.source_engine}."
        ),
        severity=severity_to_alert_severity(vuln.severity.value),
        source=vuln.source_engine,
    )
    db.add(alert)
    db.commit()
    db.refresh(alert)

    # Fire notifications in background
    asyncio.create_task(_send_notifications(alert))
    return alert


async def _send_notifications(alert: Alert):
    tasks = []
    if settings.smtp_host and settings.smtp_user:
        tasks.append(_send_email(alert))
    if settings.slack_webhook_url:
        tasks.append(_send_slack(alert))
    if tasks:
        await asyncio.gather(*tasks, return_exceptions=True)


async def _send_email(alert: Alert):
    try:
        msg = EmailMessage()
        msg["From"] = settings.alert_from_email
        msg["To"] = settings.smtp_user
        msg["Subject"] = f"[iSecNet EYE Pro] {alert.title}"
        msg.set_content(
            f"SECURITY ALERT\n\n"
            f"Severity: {alert.severity.value.upper()}\n"
            f"Alert: {alert.title}\n"
            f"Details: {alert.message}\n\n"
            f"Log in to your iSecNet EYE Pro dashboard to view full details and remediation steps.\n\n"
            f"— iSecNet EYE Pro Automated Alert System"
        )
        await aiosmtplib.send(
            msg,
            hostname=settings.smtp_host,
            port=settings.smtp_port,
            username=settings.smtp_user,
            password=settings.smtp_password,
            start_tls=True,
        )
        logger.info(f"Alert email sent for alert {alert.id}")
    except Exception as e:
        logger.error(f"Failed to send alert email: {e}")


async def _send_slack(alert: Alert):
    try:
        color_map = {
            "critical": "#FF0000",
            "high": "#FF6600",
            "warning": "#FFB300",
            "info": "#0080FF",
        }
        color = color_map.get(alert.severity.value, "#808080")

        payload = {
            "attachments": [{
                "color": color,
                "title": f"🚨 {alert.title}",
                "text": alert.message,
                "fields": [
                    {"title": "Severity", "value": alert.severity.value.upper(), "short": True},
                    {"title": "Engine", "value": alert.source or "N/A", "short": True},
                ],
                "footer": "iSecNet EYE Pro",
            }]
        }
        async with httpx.AsyncClient() as client:
            await client.post(settings.slack_webhook_url, json=payload, timeout=10)
        logger.info(f"Slack alert sent for alert {alert.id}")
    except Exception as e:
        logger.error(f"Failed to send Slack alert: {e}")


def get_unread_alerts(db: Session, limit: int = 50) -> List[Alert]:
    return db.query(Alert).filter(
        Alert.status == AlertStatus.unread
    ).order_by(Alert.created_at.desc()).limit(limit).all()
