from datetime import datetime
from sqlalchemy import Column, BigInteger, String, Text, Boolean, TIMESTAMP, ForeignKey, Numeric
from sqlalchemy.dialects.postgresql import JSONB
from app.db import Base

class LogModel(Base):
    __tablename__ = "logs"

    id = Column(BigInteger, primary_key=True, index=True, autoincrement=True)
    timestamp = Column(TIMESTAMP(timezone=True), nullable=False)
    source_ip = Column(String(45))
    destination_ip = Column(String(45))
    event_type = Column(String(100), nullable=False, index=True)
    severity = Column(String(50), nullable=False, index=True)
    raw_message = Column(Text, nullable=False)
    parsed_data = Column(JSONB, default={})
    created_at = Column(TIMESTAMP(timezone=True), default=datetime.utcnow)

class ThreatAlertModel(Base):
    __tablename__ = "threat_alerts"

    id = Column(BigInteger, primary_key=True, index=True, autoincrement=True)
    log_id = Column(BigInteger, ForeignKey("logs.id", ondelete="CASCADE"), nullable=False)
    threat_type = Column(String(100), nullable=False)
    threat_score = Column(Numeric(5, 2))
    description = Column(Text)
    is_resolved = Column(Boolean, default=False, index=True)
    created_at = Column(TIMESTAMP(timezone=True), default=datetime.utcnow)