import json
from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session
from pydantic import BaseModel
from typing import List, Dict, Any, Optional
from app.core.database import get_db
from app.core.security import get_current_user
from app.db import models
from app.ai.investigator import investigator

router = APIRouter(prefix="/api/interviews", tags=["interviews"])

class AnswerItem(BaseModel):
    question_id: str
    question_text: str
    selected_option: str

class SubmitInterviewPayload(BaseModel):
    answers: List[AnswerItem]
    api_key: Optional[str] = None

@router.get("/questions/{incident_id}")
def get_interview_questions(
    incident_id: int,
    db: Session = Depends(get_db),
    current_user: models.User = Depends(get_current_user)
):
    incident = db.query(models.Incident).filter(models.Incident.id == incident_id).first()
    if not incident:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Incident not found"
        )

    # Contextual questions based on attack vector
    attack = incident.attack_type.lower()
    
    if "brute force" in attack or "auth" in attack:
        return [
            {
                "id": "bf_q1",
                "question": "Is the targeted user account considered a high-privilege/critical asset?",
                "options": ["Yes, it is a critical system account.", "No, it is a standard non-admin account.", "Unknown"],
            },
            {
                "id": "bf_q2",
                "question": "Are there scheduled SSH/RDP maintenance activities active right now?",
                "options": ["Yes, there is an active maintenance window.", "No scheduled maintenance exists.", "Unknown"],
            },
            {
                "id": "bf_q3",
                "question": "Select the preferred mitigation containment strategy:",
                "options": [
                    "Isolate IP + Lock User Account immediately (Recommended)",
                    "Isolate IP on edge firewall only",
                    "Do not isolate, monitor traffic logs further"
                ]
            }
        ]
    elif "sql" in attack or "injection" in attack or "web" in attack:
        return [
            {
                "id": "sql_q1",
                "question": "Does this database/web application store sensitive customer data (PII/Financial)?",
                "options": ["Yes, contains highly sensitive PII data.", "No, contains general public-facing catalog data.", "Unknown"],
            },
            {
                "id": "sql_q2",
                "question": "Are database queries in this application parameterized?",
                "options": ["No, queries use dynamic SQL concatenation.", "Yes, parameterized prepared statements are enforced.", "Partially implemented"],
            },
            {
                "id": "sql_q3",
                "question": "Select the preferred containment strategy:",
                "options": [
                    "Block IP + Place Web App in Maintenance Mode (Recommended)",
                    "Block IP at WAF/Firewall only",
                    "Monitor queries without blocking"
                ]
            }
        ]
    elif "ddos" in attack or "flood" in attack:
        return [
            {
                "id": "ddos_q1",
                "question": "Is this web server behind a Content Delivery Network (CDN) or DDoS protection (e.g. Cloudflare)?",
                "options": ["Yes, CDN is active.", "No CDN proxy is configured.", "In process of migrating"],
            },
            {
                "id": "ddos_q2",
                "question": "Select the preferred volumetric containment strategy:",
                "options": [
                    "Apply rate-limiting + Block top attacker subnet (Recommended)",
                    "Block single source IP only",
                    "Default policies, do not execute firewall blocks"
                ]
            }
        ]
    else:
        # Default fallback questions
        return [
            {
                "id": "gen_q1",
                "question": "Is this host system currently handling active production workloads?",
                "options": ["Yes, active production host.", "No, staging/development environment.", "Unknown"],
            },
            {
                "id": "gen_q2",
                "question": "What level of containment would you like to apply?",
                "options": [
                    "Recommend Firewall block (Default)",
                    "Recommend complete Host Shutdown/Isolation",
                    "No active block, flag for inspection"
                ]
            }
        ]

@router.post("/submit/{incident_id}")
def submit_interview(
    incident_id: int,
    payload: SubmitInterviewPayload,
    db: Session = Depends(get_db),
    current_user: models.User = Depends(get_current_user)
):
    incident = db.query(models.Incident).filter(models.Incident.id == incident_id).first()
    if not incident:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Incident not found"
        )
        
    db_investigation = db.query(models.Investigation).filter(models.Investigation.incident_id == incident_id).first()
    if not db_investigation:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="No prior investigation exists. Run AI analysis first."
        )

    # Retrieve logs parsed json
    log_upload = db.query(models.LogUpload).filter(models.LogUpload.id == incident.upload_id).first()
    events = json.loads(log_upload.parsed_json) if log_upload and log_upload.parsed_json else []

    # Compile the human analyst answers into context instructions
    analyst_context = "\nHuman Analyst Interview Input:\n"
    escalate_severity = False
    restrict_containment = False
    
    for ans in payload.answers:
        analyst_context += f"- {ans.question_text}: {ans.selected_option}\n"
        opt = ans.selected_option.lower()
        if "critical" in opt or "sensitive" in opt:
            escalate_severity = True
        if "do not isolate" in opt or "monitor" in opt:
            restrict_containment = True

    # Adjust severity dynamically if critical inputs provided
    if escalate_severity and incident.severity != "Critical":
        incident.severity = "Critical"
        incident.threat_score = min(incident.threat_score + 15, 100)

    # Re-run investigation with custom prompt context
    try:
        report = investigator.investigate(
            attack_type=incident.attack_type,
            severity=incident.severity,
            confidence=incident.confidence,
            probability=incident.predicted_probability,
            events=events,
            api_key=payload.api_key,
            custom_instruction=f"IMPORTANT: Tailor recommendations and code blocks according to this analyst decisions:\n{analyst_context}"
        )
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to re-evaluate investigation with interview input: {str(e)}"
        )

    # Update database records
    incident.summary = report.get("summary", "")
    incident.root_cause = report.get("root_cause", "")
    incident.details = report.get("risk_explanation", "")
    
    # Save investigation
    db_investigation.timeline_json = json.dumps(report.get("timeline", []))
    db_investigation.assets_json = json.dumps(report.get("affected_assets", []))
    db_investigation.recommendations_json = json.dumps(report.get("recommendations", []))
    
    # If user restricted containment, overwrite commands with safe indicators
    if restrict_containment:
        report["commands"] = {
            "firewall": "# Firewall containment disabled by analyst directive.",
            "bash": "# Active host containment disabled by analyst directive.",
            "powershell": "# PowerShell containment disabled by analyst directive."
        }
        
    db_investigation.commands_json = json.dumps(report.get("commands", {}))
    
    # Also update multi-agent dialogue based on new interview parameters
    from app.services.soc_agents import SOCAgentTeam
    kb_rules = db.query(models.KnowledgeBaseRule).all()
    agent_dialogue = SOCAgentTeam.run_investigation(
        incident=incident,
        events=events,
        kb_rules=kb_rules,
        api_key=payload.api_key
    )
    db_investigation.agent_dialogue_json = json.dumps(agent_dialogue)
    
    db.commit()
    
    # Recompile PDF Report with new interview context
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
        from app.services.reporter import generate_pdf_report
        pdf_path = generate_pdf_report(incident_dict, report)
        db_investigation.report_path = pdf_path
        db.commit()
    except Exception as e:
        print(f"Failed to re-generate PDF Report: {e}")

    return {
        "incident": incident,
        "investigation": {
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
    }
