import asyncio
from datetime import datetime, timezone

from fastapi import WebSocket


class EventHub:
    def __init__(self):
        self.clients: set[WebSocket] = set()
        self._sequence = 0

    async def connect(self, socket: WebSocket, *, accepted: bool = False):
        if not accepted:
            await socket.accept()
        self.clients.add(socket)

    async def disconnect(self, socket: WebSocket):
        self.clients.discard(socket)

    async def publish(self, event_type: str, data: dict):
        self._sequence += 1
        message = {"event_id": self._sequence, "type": event_type, "timestamp": datetime.now(timezone.utc).isoformat(), "data": data}
        clients = list(self.clients)
        if clients:
            results = await asyncio.gather(*(client.send_json(message) for client in clients), return_exceptions=True)
            for client, result in zip(clients, results):
                if isinstance(result, Exception):
                    await self.disconnect(client)


event_hub = EventHub()
