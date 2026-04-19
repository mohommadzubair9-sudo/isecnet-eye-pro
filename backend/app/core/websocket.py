from typing import Dict, Set
from fastapi import WebSocket
import json


class ConnectionManager:
    def __init__(self):
        # org_id -> set of websockets
        self.active_connections: Dict[str, Set[WebSocket]] = {}

    async def connect(self, websocket: WebSocket, org_id: str):
        await websocket.accept()
        if org_id not in self.active_connections:
            self.active_connections[org_id] = set()
        self.active_connections[org_id].add(websocket)

    def disconnect(self, websocket: WebSocket, org_id: str):
        if org_id in self.active_connections:
            self.active_connections[org_id].discard(websocket)

    async def broadcast_to_org(self, org_id: str, message: dict):
        if org_id not in self.active_connections:
            return
        dead = set()
        for ws in self.active_connections[org_id]:
            try:
                await ws.send_text(json.dumps(message))
            except Exception:
                dead.add(ws)
        self.active_connections[org_id] -= dead

    async def broadcast_all(self, message: dict):
        for org_id in list(self.active_connections.keys()):
            await self.broadcast_to_org(org_id, message)


manager = ConnectionManager()
