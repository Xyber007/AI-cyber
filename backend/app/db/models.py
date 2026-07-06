from sqlalchemy import Column, Integer, String, Text, DateTime, ForeignKey, Float
from sqlalchemy.orm import relationship
import datetime
from app.core.database import Base

class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    username = Column(String, unique=True, index=True, nullable=False)
    hashed_password = Column(String, nullable=False)
    role = Column(String, default="analyst") # admin, auditor, analyst
    created_at = Column(DateTime, default=datetime.datetime.utcnow)

class LogUpload(Base):
    __tablename__ = "log_uploads"

    id = Column(Integer, primary_key=True, index=True)
    filename = Column(String, nullable=False)
    file_type = Column(String, nullable=False)  # windows, linux, firewall, network, ids
    raw_content = Column(Text, nullable=False)
    upload_time = Column(DateTime, default=datetime.datetime.utcnow)
    parsed_json = Column(Text, nullable=True)  # JSON string of parsed events

    incidents = relationship("Incident", back_populates="log_upload", cascade="all, delete-orphan")

class Incident(Base):
    __tablename__ = "incidents"

    id = Column(Integer, primary_key=True, index=True)
    upload_id = Column(Integer, ForeignKey("log_uploads.id"), nullable=False)
    attack_type = Column(String, nullable=False)
    threat_score = Column(Integer, nullable=False)  # 0-100
    severity = Column(String, nullable=False)      # Low, Medium, High, Critical
    confidence = Column(String, nullable=False)    # Low, Medium, High
    predicted_probability = Column(Float, nullable=False)
    status = Column(String, default="New")        # New, Under Investigation, Resolved, Closed
    summary = Column(Text, nullable=True)
    details = Column(Text, nullable=True)
    root_cause = Column(Text, nullable=True)
    attacker_country = Column(String, nullable=True) # GeoIP country code (e.g. US, IN)
    attacker_isp = Column(String, nullable=True)     # GeoIP ISP details
    reputation_score = Column(Integer, default=0)    # IP threat abuse score (0-100)
    created_at = Column(DateTime, default=datetime.datetime.utcnow)

    log_upload = relationship("LogUpload", back_populates="incidents")
    investigation = relationship("Investigation", uselist=False, back_populates="incident", cascade="all, delete-orphan")
    chat_messages = relationship("ChatMessage", back_populates="incident", cascade="all, delete-orphan")

class Investigation(Base):
    __tablename__ = "investigations"

    id = Column(Integer, primary_key=True, index=True)
    incident_id = Column(Integer, ForeignKey("incidents.id"), unique=True, nullable=False)
    timeline_json = Column(Text, nullable=False)        # JSON list of events
    assets_json = Column(Text, nullable=False)          # JSON list of affected assets
    recommendations_json = Column(Text, nullable=False) # JSON list of mitigation text
    commands_json = Column(Text, nullable=False)        # JSON dict of commands {powershell, bash, firewall}
    agent_dialogue_json = Column(Text, nullable=True)   # JSON list of agent chat dialogue
    report_path = Column(String, nullable=True)

    incident = relationship("Incident", back_populates="investigation")

class ChatMessage(Base):
    __tablename__ = "chat_messages"

    id = Column(Integer, primary_key=True, index=True)
    incident_id = Column(Integer, ForeignKey("incidents.id"), nullable=False)
    role = Column(String, nullable=False)  # user, assistant
    message = Column(Text, nullable=False)
    timestamp = Column(DateTime, default=datetime.datetime.utcnow)

    incident = relationship("Incident", back_populates="chat_messages")

class AuditLog(Base):
    __tablename__ = "audit_logs"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    incident_id = Column(Integer, ForeignKey("incidents.id"), nullable=True)
    action = Column(String, nullable=False) # e.g. "Block Attacker IP", "Lock User Account"
    status = Column(String, nullable=False) # Simulated, Success, Failed
    details = Column(Text, nullable=True)
    timestamp = Column(DateTime, default=datetime.datetime.utcnow)

class KnowledgeBaseRule(Base):
    __tablename__ = "kb_rules"

    id = Column(Integer, primary_key=True, index=True)
    title = Column(String, nullable=False)
    content = Column(Text, nullable=False)
    category = Column(String, default="general") # firewall, passwords, access, general


