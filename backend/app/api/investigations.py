from fastapi import APIRouter, Depends, HTTPException, status, Header
from sqlalchemy.orm import Session
import json
from typing import Optional
from app.core.database import get_db
from app.core.security import get_current_user
from app.db import models
from app.ai.investigator import investigator
from app.services.report_generator import generate_pdf_report
from pydantic import BaseModel

router = APIRouter(prefix="/api/investigations", tags=["investigations"])

class InvestigationTriggerRequest(BaseModel):
    api_key: Optional[str] = None

@router.post("/trigger/{incident_id}")
def trigger_investigation(
    incident_id: int,
    payload: Optional[InvestigationTriggerRequest] = None,
    db: Session = Depends(get_db),
    current_user: models.User = Depends(get_current_user)
):
    incident = db.query(models.Incident).filter(models.Incident.id == incident_id).first()
    if not incident:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Incident not found"
        )
        
    log_upload = db.query(models.LogUpload).filter(models.LogUpload.id == incident.upload_id).first()
    if not log_upload:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Log upload data missing"
        )
        
    events = json.loads(log_upload.parsed_json) if log_upload.parsed_json else []
    
    # Get custom API key if provided in payload
    api_key = payload.api_key if payload else None
    
    # Run the AI Investigation
    try:
        report = investigator.investigate(
            attack_type=incident.attack_type,
            severity=incident.severity,
            confidence=incident.confidence,
            probability=incident.predicted_probability,
            events=events,
            api_key=api_key
        )
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Investigation engine failed: {str(e)}"
        )
        
    # Update incident main columns
    incident.summary = report.get("summary", "")
    incident.root_cause = report.get("root_cause", "")
    incident.details = report.get("risk_explanation", "")
    incident.status = "Under Investigation"
    db.commit()
    
    # Run Multi-Agent SOC Team Dialogue
    from app.services.soc_agents import SOCAgentTeam
    kb_rules = db.query(models.KnowledgeBaseRule).all()
    agent_dialogue = SOCAgentTeam.run_investigation(
        incident=incident,
        events=events,
        kb_rules=kb_rules,
        api_key=api_key
    )
    dialogue_str = json.dumps(agent_dialogue)

    # Check if investigation record exists
    db_investigation = db.query(models.Investigation).filter(models.Investigation.incident_id == incident.id).first()
    
    timeline_str = json.dumps(report.get("timeline", []))
    assets_str = json.dumps(report.get("affected_assets", []))
    recs_str = json.dumps(report.get("recommendations", []))
    cmds_str = json.dumps(report.get("commands", {}))
    
    if db_investigation:
        db_investigation.timeline_json = timeline_str
        db_investigation.assets_json = assets_str
        db_investigation.recommendations_json = recs_str
        db_investigation.commands_json = cmds_str
        db_investigation.agent_dialogue_json = dialogue_str
    else:
        db_investigation = models.Investigation(
            incident_id=incident.id,
            timeline_json=timeline_str,
            assets_json=assets_str,
            recommendations_json=recs_str,
            commands_json=cmds_str,
            agent_dialogue_json=dialogue_str
        )
        db.add(db_investigation)
    db.commit()
    db.refresh(db_investigation)
    
    # Generate PDF Report
    try:
        incident_dict = {
            "id": incident.id,
            "attack_type": incident.attack_type,
            "threat_score": incident.threat_score,
            "severity": incident.severity,
            "confidence": incident.confidence,
            "predicted_probability": incident.predicted_probability,
            "created_at": incident.created_at
        }
        pdf_path = generate_pdf_report(incident_dict, report)
        db_investigation.report_path = pdf_path
        db.commit()
    except Exception as e:
        print(f"Failed to generate PDF Report: {e}")
        
    return {
        "summary": incident.summary,
        "root_cause": incident.root_cause,
        "risk_explanation": incident.details,
        "timeline": report.get("timeline", []),
        "affected_assets": report.get("affected_assets", []),
        "recommendations": report.get("recommendations", []),
        "commands": report.get("commands", {}),
        "report_path": db_investigation.report_path,
        "agent_dialogue": agent_dialogue
    }
