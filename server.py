import json
import queue
from datetime import datetime
from flask import Flask, render_template, request, jsonify, Response
from sqlalchemy.orm import Session

from app.db import SessionLocal, engine
from app import models
from app.log_parser import LogParser
from app.threat_detector import ThreatDetector

# Create database tables automatically
models.Base.metadata.create_all(bind=engine)

app = Flask(__name__)

# Global message queue clients for Server-Sent Events (SSE)
clients = []

def broadcast_event(event_type: str, data: dict):
    message = json.dumps({"event": event_type, "data": data})
    for q in clients:
        q.put(message)

@app.route("/")
def index():
    return render_template("page.html")

@app.route("/api/logs/recent", methods=["GET"])
def get_recent_logs():
    db: Session = SessionLocal()
    try:
        logs = db.query(models.LogModel).order_by(models.LogModel.created_at.desc()).limit(20).all()
        result = []
        for log in logs:
            result.append({
                "id": log.id,
                "event_type": log.event_type,
                "severity": log.severity,
                "source_ip": log.source_ip,
                "timestamp": log.timestamp.isoformat() if log.timestamp else ""
            })
        return jsonify(result), 200
    finally:
        db.close()

@app.route("/api/stream")
def stream():
    """Server-Sent Events (SSE) endpoint for real-time dashboard updates."""
    def event_stream():
        q = queue.Queue()
        clients.append(q)
        try:
            while True:
                message = q.get()
                yield f"data: {message}\n\n"
        except GeneratorExit:
            clients.remove(q)

    return Response(event_stream(), mimetype="text/event-stream")

@app.route("/api/ingest/log", methods=["POST"])
def ingest_log():
    payload = request.get_json()
    if not payload or "raw_message" not in payload or "format" not in payload:
        return jsonify({"error": "Missing 'raw_message' or 'format'"}), 400

    raw_message = payload["raw_message"]
    log_format = payload["format"]

    db: Session = SessionLocal()
    try:
        # 1. Parse log
        parsed = LogParser.parse_log(raw_message, log_format)

        # 2. Save log into database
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

        # Broadcast new log real-time
        broadcast_event("new_log", {
            "id": db_log.id,
            "event_type": db_log.event_type,
            "severity": db_log.severity,
            "source_ip": db_log.source_ip,
            "timestamp": db_log.timestamp.isoformat()
        })

        # 3. Evaluate rules and scoring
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

            # Broadcast threat alert real-time
            broadcast_event("threat_alert", {
                "alert_id": db_alert.id,
                "threat_type": db_alert.threat_type,
                "threat_score": float(db_alert.threat_score),
                "description": db_alert.description
            })

        return jsonify({"status": "success", "log_id": db_log.id}), 201

    except Exception as e:
        db.rollback()
        return jsonify({"error": str(e)}), 500
    finally:
        db.close()