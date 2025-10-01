# src/secure_chat_app/connection_manager.py

from fastapi import WebSocket

class ConnectionManager:
    def __init__(self):
        # This will store active connections, mapping user_id to WebSocket
        self.active_connections: dict[int, WebSocket] = {}

    async def connect(self, user_id: int, websocket: WebSocket):
        await websocket.accept()
        self.active_connections[user_id] = websocket

    def disconnect(self, user_id: int):
        if user_id in self.active_connections:
            del self.active_connections[user_id]

    async def broadcast(self, message: str):
        # Send a message to all connected clients
        for connection in self.active_connections.values():
            await connection.send_text(message)

    async def send_personal_message(self, message: str, user_id: int):
        # Send a message to a specific client
        if user_id in self.active_connections:
            websocket = self.active_connections[user_id]
            await websocket.send_text(message)

# Create a single instance of the manager to be used in our app
manager = ConnectionManager() 