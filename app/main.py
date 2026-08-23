import json
from datetime import datetime
from typing import List, Optional
from fastapi import FastAPI, Depends, WebSocket, WebSocketDisconnect, HTTPException
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from sqlalchemy.orm import Session
from sqlalchemy import func

from app.db import get_db, engine
from app import models
from app.log_parser import LogParser
from app.threat_detector import ThreatDetector

models.Base.metadata.create_all(bind=engine)

app = FastAPI(title="Security Log & Threat Intelligence Engine")

# Mount Static directory for CSS and JS files
app.mount("/static", StaticFiles(directory="static"), name="static")

# --- WebSocket Connection Manager ---
class ConnectionManager:
    def __init__(self):
        self.active_connections: List[WebSocket] = []

    async def connect(self, websocket: WebSocket):
        await websocket.accept()
        self.active_connections.append(websocket)

    def disconnect(self, websocket: WebSocket):
        self.active_connections.remove(websocket)

    async def broadcast(self, message: dict):
        for connection in self.active_connections:
            await connection.send_text(json.dumps(message))

manager = ConnectionManager()

# --- Serve Pure HTML Page ---
@app.get("/")
def read_dashboard():
    return FileResponse("templates/page.html")

# --- WebSocket Endpoint ---
@app.websocket("/ws/logs")
async def websocket_endpoint(websocket: WebSocket):
    await manager.connect(websocket)
    try:
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        manager.disconnect(websocket)

# --- Standard Log Ingestion Pipeline ---
@app.post("/api/ingest/log")
async def ingest_log(payload: dict, db: Session = Depends(get_db)):
    raw_message = payload.get("raw_message")
    log_format = payload.get("format")
    
    if not raw_message or not log_format:
        raise HTTPException(status_code=400, detail="Missing fields")

    try:
        parsed = LogParser.parse_log(raw_message, log_format)
        
        db_log = models.LogModel(
            timestamp=parsed["timestamp"],
            source_ip=parsed["source_ip"],
            destination_ip=parsed["destination_ip"],
            event_type=parsed["event_type"],
            severity=parsed["severity"],
            raw_message=raw_message,
            parsed_data=parsed["parsed_data"]
        )
        db.add(db_log)
        db.commit()
        db.refresh(db_log)

        # Broadcast new log
        await manager.broadcast({
            "event": "new_log",
            "data": {
                "id": db_log.id,
                "event_type": db_log.event_type,
                "severity": db_log.severity,
                "source_ip": db_log.source_ip,
                "timestamp": db_log.timestamp.isoformat()
            }
        })

        # Run Threat Detection Engine
        threat_evaluation = ThreatDetector.evaluate_log(parsed)
        if threat_evaluation:
            db_alert = models.ThreatAlertModel(
                log_id=db_log.id,
                threat_type=threat_evaluation["threat_type"],
                threat_score=threat_evaluation["threat_score"],
                description=threat_evaluation["description"],
                is_resolved=False
            )
            db.add(db_alert)
            db.commit()
            db.refresh(db_alert)

            # Broadcast threat alert live
            await manager.broadcast({
                "event": "threat_alert",
                "data": {
                    "alert_id": db_alert.id,
                    "threat_type": db_alert.threat_type,
                    "threat_score": float(db_alert.threat_score),
                    "description": db_alert.description
                }
            })

        return {"status": "success", "log_id": db_log.id}
    except Exception as e:
        db.rollback()
        raise HTTPException(status_code=500, detail=str(e))