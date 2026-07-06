from fastapi import APIRouter, Depends, HTTPException, UploadFile, File, Form, status
from sqlalchemy.orm import Session
import json
from typing import List, Dict, Any, Optional
from app.core.database import get_db
from app.core.security import get_current_user
from app.db import models
from app.parsers.factory import get_parser
from app.ml.classifier import classifier
from pydantic import BaseModel
from datetime import datetime

router = APIRouter(prefix="/api/logs", tags=["logs"])

class IncidentResponse(BaseModel):
    id: int
    upload_id: int
    attack_type: str
    threat_score: int
    severity: str
    confidence: str
    predicted_probability: float
    status: str
    attacker_country: Optional[str] = None
    attacker_isp: Optional[str] = None
    reputation_score: Optional[int] = 0
    created_at: datetime

    class Config:
        from_attributes = True

@router.post("/upload", response_model=IncidentResponse)
def upload_log(
    file: UploadFile = File(...),
    file_type: str = Form(...), # windows, linux, firewall, network, ids
    db: Session = Depends(get_db),
    current_user: models.User = Depends(get_current_user)
):
    try:
        content_bytes = file.file.read()
        raw_content = content_bytes.decode("utf-8", errors="replace")
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Failed to read file: {str(e)}"
        )
        
    # Auto-detect log format based on filename patterns
    fn = file.filename.lower()
    detected_type = file_type.lower()
    if "windows" in fn or "win" in fn:
        detected_type = "windows"
    elif "linux" in fn or "syslog" in fn or "auth" in fn:
        detected_type = "linux"
    elif "firewall" in fn or "fw" in fn:
        detected_type = "firewall"
    elif "network" in fn or "ddos" in fn or fn.endswith(".csv"):
        detected_type = "network"
    elif "ids" in fn or "snort" in fn or "sql_injection" in fn or "sql" in fn:
        detected_type = "ids"

    # Get parser
    try:
        parser = get_parser(detected_type)
        parsed_events = parser.parse(raw_content)
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Error parsing log file: {str(e)}"
        )
        
    if not parsed_events:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Log file parsed into zero structured events. Please check format/type."
        )

    # Run ML prediction
    try:
        prediction = classifier.predict(parsed_events)
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"ML classification failed: {str(e)}"
        )
        
    attack_type = prediction["attack_type"]
    prob = prediction["probability"]
    sev = prediction["severity"]
    conf = prediction["confidence"]
    
    # Calculate Threat Score (0-100) based on ML category and parsed log metrics
    features = prediction.get("features", {})
    event_count = features.get("event_count", 0)
    unique_ports = features.get("unique_ports", 0)
    unique_ips = features.get("unique_ips", 0)
    failure_rate = features.get("failure_rate", 0.0)
    payload_score = features.get("payload_score", 0.0)
    alert_count = features.get("alert_count", 0)

    if attack_type == "Normal Traffic":
        threat_score = int(prob * 10 + failure_rate * 5)
    elif attack_type == "Port Scan":
        port_factor = min(unique_ports / 150, 1.0)
        threat_score = int(35 + prob * 15 + port_factor * 20)
    elif attack_type == "Brute Force":
        attempts_factor = min(event_count / 100, 1.0)
        threat_score = int(55 + prob * 15 + attempts_factor * 10 + failure_rate * 10)
    elif attack_type == "SQL Injection":
        payload_factor = min(payload_score * 3.0, 1.0)
        threat_score = int(65 + prob * 15 + payload_factor * 10 + min(alert_count * 5, 10))
    elif attack_type == "DDoS":
        vol_factor = min(event_count / 3000, 1.0)
        threat_score = int(75 + prob * 10 + vol_factor * 15)
    elif attack_type == "Botnet Activity":
        ip_factor = min(unique_ips / 8, 1.0)
        threat_score = int(80 + prob * 10 + ip_factor * 10)
    else:
        threat_score = 50
        
    threat_score = min(max(threat_score, 0), 100) # enforce bounds

    # Save LogUpload record
    log_upload = models.LogUpload(
        filename=file.filename,
        file_type=detected_type,
        raw_content=raw_content,
        parsed_json=json.dumps(parsed_events)
    )
    db.add(log_upload)
    db.commit()
    db.refresh(log_upload)
    
    # Identify primary attacker IP
    attacker_ip = ""
    for ev in parsed_events:
        sip = ev.get("source_ip")
        if sip and sip not in ["127.0.0.1", "::1", "localhost", ""]:
            attacker_ip = sip
            break
            
    # Fetch Threat Intel details
    from app.services.threat_intel import ThreatIntelService
    intel = ThreatIntelService.get_ip_reputation(attacker_ip)
    
    # Save Incident record
    incident = models.Incident(
        upload_id=log_upload.id,
        attack_type=attack_type,
        threat_score=threat_score,
        severity=sev,
        confidence=conf,
        predicted_probability=prob,
        status="New",
        summary="",
        details="",
        root_cause="",
        attacker_country=intel.get("country_code"),
        attacker_isp=intel.get("isp"),
        reputation_score=intel.get("abuse_score", 0)
    )
    db.add(incident)
    db.commit()
    db.refresh(incident)
    
    return incident

@router.get("/incidents", response_model=List[IncidentResponse])
def get_incidents(db: Session = Depends(get_db), current_user: models.User = Depends(get_current_user)):
    return db.query(models.Incident).order_by(models.Incident.created_at.desc()).all()

@router.get("/incidents/{incident_id}")
def get_incident_detail(incident_id: int, db: Session = Depends(get_db), current_user: models.User = Depends(get_current_user)):
    incident = db.query(models.Incident).filter(models.Incident.id == incident_id).first()
    if not incident:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Incident not found"
        )
        
    # Load raw parsed events from associated LogUpload record
    log_upload = db.query(models.LogUpload).filter(models.LogUpload.id == incident.upload_id).first()
    events = json.loads(log_upload.parsed_json) if log_upload and log_upload.parsed_json else []
    
    # Check if investigation has been done
    investigation = db.query(models.Investigation).filter(models.Investigation.incident_id == incident.id).first()
    investigation_data = None
    if investigation:
        investigation_data = {
            "summary": incident.summary,
            "root_cause": incident.root_cause,
            "risk_explanation": incident.details,
            "timeline": json.loads(investigation.timeline_json),
            "affected_assets": json.loads(investigation.assets_json),
            "recommendations": json.loads(investigation.recommendations_json),
            "commands": json.loads(investigation.commands_json),
            "report_path": investigation.report_path,
            "agent_dialogue": json.loads(investigation.agent_dialogue_json) if investigation.agent_dialogue_json else None
        }
        
    return {
        "incident": incident,
        "filename": log_upload.filename if log_upload else "Unknown",
        "file_type": log_upload.file_type if log_upload else "Unknown",
        "events": events,
        "investigation": investigation_data
    }

@router.delete("/incidents/{incident_id}")
def delete_incident(incident_id: int, db: Session = Depends(get_db), current_user: models.User = Depends(get_current_user)):
    incident = db.query(models.Incident).filter(models.Incident.id == incident_id).first()
    if not incident:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Incident not found"
        )
    # Also delete associated log upload
    log_upload = db.query(models.LogUpload).filter(models.LogUpload.id == incident.upload_id).first()
    if log_upload:
        db.delete(log_upload)
    db.delete(incident)
    db.commit()
    return {"detail": "Incident deleted successfully"}
