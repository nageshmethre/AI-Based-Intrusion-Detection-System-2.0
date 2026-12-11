"""WebSocket Manager for Live Real-Time SOC Dashboard Updates."""

import asyncio
import json
import logging
import time
import uuid
from datetime import datetime
from typing import List, Dict, Any, Optional
from fastapi import APIRouter, WebSocket, WebSocketDisconnect
from fastapi.responses import StreamingResponse

logger = logging.getLogger("WebSocketManager")
ws_router = APIRouter()


class ConnectionManager:
    """Manages active WebSocket/SSE clients, heartbeats, and thread-safe event dispatching."""

    def __init__(self):
        self.active_connections: List[WebSocket] = []
        self.sse_queues: List[asyncio.Queue] = []
        self._loop: Optional[asyncio.AbstractEventLoop] = None
        self._seq: int = 0

    def set_loop(self, loop: asyncio.AbstractEventLoop):
        self._loop = loop

    def _enrich_message(self, message: Dict[str, Any]) -> Dict[str, Any]:
        """Attach unique event_id, sequence number, and UTC timestamp for deduplication."""
        self._seq += 1
        enriched = dict(message)
        enriched.setdefault("event_id", f"evt-{self._seq}-{uuid.uuid4().hex[:8]}")
        enriched.setdefault("seq", self._seq)
        enriched.setdefault("server_time", datetime.utcnow().isoformat() + "Z")
        return enriched

    async def connect(self, websocket: WebSocket):
        await websocket.accept()
        self.active_connections.append(websocket)
        logger.info(f"WebSocket client connected. Total clients: {len(self.active_connections)}")

    def disconnect(self, websocket: WebSocket):
        if websocket in self.active_connections:
            self.active_connections.remove(websocket)
            logger.info(f"WebSocket client disconnected. Remaining clients: {len(self.active_connections)}")

    async def broadcast_json(self, message: Dict[str, Any]):
        """Broadcast enriched message to all connected WebSocket & SSE clients."""
        enriched = self._enrich_message(message)
        serialized = json.dumps(enriched)

        disconnected = []
        for connection in list(self.active_connections):
            try:
                await connection.send_text(serialized)
            except Exception as e:
                logger.warning(f"Failed to send WS message to client: {e}")
                disconnected.append(connection)

        for dead_conn in disconnected:
            self.disconnect(dead_conn)

        # Also fan out to any SSE listeners
        for q in list(self.sse_queues):
            try:
                if q.qsize() < 200:
                    q.put_nowait(serialized)
            except Exception:
                pass

    def dispatch_from_thread(self, event_type: str, data: Dict[str, Any]):
        """Thread-safe dispatch from background sniffer/ML/test threads into async event loop."""
        if not self._loop or self._loop.is_closed():
            return
        if not self.active_connections and not self.sse_queues:
            return

        payload = {
            "type": event_type,
            "data": data
        }

        try:
            asyncio.run_coroutine_threadsafe(self.broadcast_json(payload), self._loop)
        except Exception as e:
            logger.debug(f"Could not dispatch event {event_type}: {e}")

    def get_health(self) -> Dict[str, Any]:
        return {
            "websocket_clients": len(self.active_connections),
            "sse_clients": len(self.sse_queues),
            "total_events_dispatched": self._seq,
            "loop_active": bool(self._loop and not self._loop.is_closed())
        }


ws_manager = ConnectionManager()


@ws_router.websocket("/ws/soc")
async def websocket_soc_endpoint(websocket: WebSocket):
    """Real-time bidirectional WebSocket endpoint for SOC dashboard clients."""
    await ws_manager.connect(websocket)
    try:
        await websocket.send_text(json.dumps(ws_manager._enrich_message({
            "type": "CONNECTION_ESTABLISHED",
            "data": {
                "status": "CONNECTED",
                "service": "CyberShield AI Real-Time SOC Stream",
                "heartbeat_interval_ms": 10000
            }
        })))

        while True:
            raw_msg = await websocket.receive_text()
            if raw_msg == "ping":
                await websocket.send_text(json.dumps(ws_manager._enrich_message({
                    "type": "PONG",
                    "data": {"timestamp": time.time()}
                })))
            else:
                try:
                    parsed = json.loads(raw_msg)
                    if parsed.get("type") == "PING":
                        await websocket.send_text(json.dumps(ws_manager._enrich_message({
                            "type": "PONG",
                            "data": {"client_ts": parsed.get("ts")}
                        })))
                except Exception:
                    pass

    except WebSocketDisconnect:
        ws_manager.disconnect(websocket)
    except Exception as e:
        logger.debug(f"WebSocket closed: {e}")
        ws_manager.disconnect(websocket)


@ws_router.get("/api/stream/sse")
async def sse_soc_stream():
    """Server-Sent Events (SSE) fallback stream for environments restricting WebSockets."""
    queue: asyncio.Queue = asyncio.Queue()
    ws_manager.sse_queues.append(queue)

    async def event_generator():
        try:
            handshake = json.dumps(ws_manager._enrich_message({
                "type": "CONNECTION_ESTABLISHED",
                "data": {"status": "CONNECTED", "transport": "SSE"}
            }))
            yield f"data: {handshake}\n\n"
            while True:
                try:
                    msg = await asyncio.wait_for(queue.get(), timeout=12.0)
                    yield f"data: {msg}\n\n"
                except asyncio.TimeoutError:
                    heartbeat = json.dumps(ws_manager._enrich_message({
                        "type": "HEARTBEAT",
                        "data": {"ts": time.time()}
                    }))
                    yield f"data: {heartbeat}\n\n"
        finally:
            if queue in ws_manager.sse_queues:
                ws_manager.sse_queues.remove(queue)

    return StreamingResponse(event_generator(), media_type="text/event-stream")
