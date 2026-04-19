from fastapi import FastAPI, WebSocket, WebSocketDisconnect, Depends
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from contextlib import asynccontextmanager
import logging
import os

from app.database import create_tables
from app.config import settings
from app.core.websocket import manager
from app.core.security import decode_token
from app.api import auth, targets, scans, vulnerabilities, dashboard, alerts, reports

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI):
    create_tables()
    logger.info("iSecNet EYE Pro started — tables created")
    os.makedirs(settings.scan_results_dir, exist_ok=True)
    yield
    logger.info("iSecNet EYE Pro shutting down")


app = FastAPI(
    title="iSecNet EYE Pro API",
    description="AI-Powered Automated VAPT & Security Visibility Platform",
    version=settings.version,
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:3000", "http://localhost:5173", "*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Register all routers
app.include_router(auth.router)
app.include_router(targets.router)
app.include_router(scans.router)
app.include_router(vulnerabilities.router)
app.include_router(dashboard.router)
app.include_router(alerts.router)
app.include_router(reports.router)


@app.get("/health")
def health():
    return {"status": "ok", "app": settings.app_name, "version": settings.version}


@app.websocket("/ws/{org_id}")
async def websocket_endpoint(websocket: WebSocket, org_id: str):
    """
    Real-time WebSocket for live scan updates and alerts.
    Connect with: ws://host/ws/{organization_id}?token=<jwt>
    """
    token = websocket.query_params.get("token")
    if not token or not decode_token(token):
        await websocket.close(code=4001)
        return

    await manager.connect(websocket, org_id)
    try:
        while True:
            data = await websocket.receive_text()
            # Heartbeat
            if data == "ping":
                await websocket.send_text("pong")
    except WebSocketDisconnect:
        manager.disconnect(websocket, org_id)
