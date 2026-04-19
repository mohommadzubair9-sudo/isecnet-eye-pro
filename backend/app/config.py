from pydantic_settings import BaseSettings
from typing import Optional


class Settings(BaseSettings):
    app_name: str = "iSecNet EYE Pro"
    version: str = "1.0.0"

    database_url: str = "postgresql://isecnet:isecnet_secret@localhost:5432/isecnetdb"
    redis_url: str = "redis://localhost:6379/0"
    secret_key: str = "supersecretkey_change_in_prod"
    algorithm: str = "HS256"
    access_token_expire_minutes: int = 60 * 24  # 24 hours

    gemini_api_key: Optional[str] = None

    smtp_host: Optional[str] = None
    smtp_port: int = 587
    smtp_user: Optional[str] = None
    smtp_password: Optional[str] = None
    alert_from_email: str = "alerts@isecnet.io"

    slack_webhook_url: Optional[str] = None

    zap_api_key: str = "isecnet_zap_key"
    zap_host: str = "http://zap:8080"

    scan_results_dir: str = "/app/scan_results"

    class Config:
        env_file = ".env"
        extra = "ignore"


settings = Settings()
