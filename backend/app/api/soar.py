import os
import json
import subprocess
from datetime import datetime
from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session
from pydantic import BaseModel
from typing import List, Optional
from app.core.database import get_db
from app.core.security import require_admin, require_analyst
from app.db import models

router = APIRouter(prefix="/api/soar", tags=["soar"])

class SoarExecutePayload(BaseModel):
    action_type: str # firewall, bash, powershell

class AuditLogResponse(BaseModel):
    id: int
    user_id: int
    incident_id: Optional[int] = None
    action: str
    status: str
    details: Optional[str] = None
    timestamp: datetime

    class Config:
        from_attributes = True

@router.post("/execute/{incident_id}", response_model=AuditLogResponse)
def execute_containment(
    incident_id: int,
    payload: SoarExecutePayload,
    db: Session = Depends(get_db),
    admin_user: models.User = Depends(require_admin)
):
    # Verify incident and its investigation exist
    incident = db.query(models.Incident).filter(models.Incident.id == incident_id).first()
    if not incident:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Incident not found"
        )
        
    investigation = db.query(models.Investigation).filter(models.Investigation.incident_id == incident.id).first()
    if not investigation:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="No AI investigation exists for this incident. Run AI reasoning first."
        )

    # Extract the generated command
    try:
        commands = json.loads(investigation.commands_json)
    except Exception:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to parse incident remediation commands"
        )
        
    cmd_text = commands.get(payload.action_type, "").strip()
    if not cmd_text or cmd_text.startswith("# Insufficient evidence") or cmd_text.startswith("# No containment"):
         raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"No active containment script available for action type: {payload.action_type}"
        )

    action_name = f"Execute Containment Script ({payload.action_type.upper()})"
    
    # Check if we should run in simulation mode
    simulate = os.getenv("SIMULATE_SOAR", "True").lower() == "true"
    
    if simulate:
        # Dry-run Simulation Mode
        status_val = "Simulated Success"
        details_val = f"CONTAINMENT SIMULATOR AUDIT:\nRole: Admin ({admin_user.username})\nTarget Host: {incident.attacker_country or 'Unknown Host'}\nCommand Code Block:\n{cmd_text}\n\nExecution status: SIMULATED SUCCESS (SANDBOX ACTIVE)"
        
        # Update incident status
        incident.status = "Contained"
        db.commit()
    else:
        # Live System Execution Mode
        # WARNING: This runs commands on the hosting system. Handle with extreme caution.
        try:
            # We must execute commands in shell mode safely
            # Note: ReportLab generates recommendations but they should only block the actual attacker IP
            # Filter empty lines and comments before executing (or run uvicorn shell script directly)
            clean_cmd = "\n".join(line for line in cmd_text.splitlines() if line.strip() and not line.strip().startswith("#"))
            
            if not clean_cmd:
                status_val = "Simulated Success"
                details_val = "Script contained only comments. No commands were executed."
            else:
                result = subprocess.run(
                    clean_cmd,
                    shell=True,
                    text=True,
                    capture_output=True,
                    timeout=10.0
                )
                if result.returncode == 0:
                    status_val = "Success"
                    details_val = f"Command output:\n{result.stdout}\nExit Code: 0"
                    incident.status = "Contained"
                    db.commit()
                else:
                    status_val = "Failed"
                    details_val = f"Command failed:\n{result.stderr}\nExit Code: {result.returncode}"
        except Exception as e:
            status_val = "Failed"
            details_val = f"System process execution crashed: {str(e)}"
            
    # Record AuditLog
    audit_entry = models.AuditLog(
        user_id=admin_user.id,
        incident_id=incident.id,
        action=action_name,
        status=status_val,
        details=details_val
    )
    db.add(audit_entry)
    db.commit()
    db.refresh(audit_entry)
    
    return audit_entry

@router.get("/audit-logs", response_model=List[AuditLogResponse])
def get_soar_audit_logs(
    db: Session = Depends(get_db),
    current_user: models.User = Depends(require_analyst)
):
    # Analysts and Admins can view audit logs
    return db.query(models.AuditLog).order_by(models.AuditLog.timestamp.desc()).all()
