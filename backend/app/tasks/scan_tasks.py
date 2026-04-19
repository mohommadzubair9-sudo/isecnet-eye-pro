from app.core.celery_app import celery_app
from app.database import SessionLocal
from app.models.scan import Scan, ScanStatus
from app.models.target import Target
from app.services.scan_service import run_full_scan
from datetime import datetime
from croniter import croniter
import logging

logger = logging.getLogger(__name__)


@celery_app.task(bind=True, max_retries=2)
def execute_scan(self, scan_id: str):
    db = SessionLocal()
    try:
        scan = db.query(Scan).filter(Scan.id == scan_id).first()
        if not scan:
            logger.error(f"Scan {scan_id} not found")
            return

        target = db.query(Target).filter(Target.id == scan.target_id).first()
        if not target:
            logger.error(f"Target not found for scan {scan_id}")
            return

        scan.celery_task_id = self.request.id
        db.commit()

        run_full_scan(db, scan, target)
        logger.info(f"Scan {scan_id} completed successfully")

    except Exception as exc:
        db.rollback()
        scan = db.query(Scan).filter(Scan.id == scan_id).first()
        if scan:
            scan.status = ScanStatus.failed
            scan.error_message = str(exc)
            scan.completed_at = datetime.utcnow()
            db.commit()
        logger.error(f"Scan {scan_id} failed: {exc}")
        raise self.retry(exc=exc, countdown=60)
    finally:
        db.close()


@celery_app.task
def run_scheduled_scans():
    """Called every minute by beat to fire scans whose cron schedule matches."""
    db = SessionLocal()
    try:
        now = datetime.utcnow()
        targets = db.query(Target).filter(
            Target.is_active == True,
            Target.scan_schedule.isnot(None),
        ).all()

        for target in targets:
            try:
                cron = croniter(target.scan_schedule, now)
                prev = cron.get_prev(datetime)
                # Fire if the previous cron tick is within the last 60 seconds
                if (now - prev).total_seconds() <= 60:
                    from app.models.user import User
                    owner = db.query(User).filter(User.id == target.owner_id).first()
                    if not owner:
                        continue
                    scan = Scan(
                        target_id=target.id,
                        created_by=owner.id,
                    )
                    db.add(scan)
                    db.flush()
                    execute_scan.delay(str(scan.id))
                    db.commit()
                    logger.info(f"Scheduled scan triggered for target {target.name}")
            except Exception as e:
                logger.error(f"Scheduled scan error for {target.name}: {e}")
    finally:
        db.close()


@celery_app.task
def check_certificate_expiry():
    """Daily check for SSL certificates expiring within 30 days."""
    from app.engines.sslyze_engine import SSLyzeEngine
    from app.models.alert import Alert, AlertSeverity
    from app.models.target import TargetType

    db = SessionLocal()
    try:
        ssl_targets = db.query(Target).filter(
            Target.is_active == True,
            Target.target_type.in_([TargetType.domain, TargetType.url]),
        ).all()

        engine = SSLyzeEngine()
        for target in ssl_targets:
            try:
                result = engine.run(target.value)
                cert = result.get("certificate", {})
                days = cert.get("days_remaining")
                if days is not None and days <= 30:
                    alert = Alert(
                        title=f"SSL Certificate Expiring in {days} Days: {target.value}",
                        message=f"Certificate for {target.value} expires in {days} days. Renew immediately.",
                        severity=AlertSeverity.critical if days <= 7 else AlertSeverity.warning,
                        source="sslyze",
                    )
                    db.add(alert)
            except Exception as e:
                logger.error(f"Cert check failed for {target.value}: {e}")

        db.commit()
    finally:
        db.close()
