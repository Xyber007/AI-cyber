from fastapi import APIRouter, Depends, HTTPException, status
from fastapi.responses import FileResponse
from sqlalchemy.orm import Session
import os
from app.core.database import get_db
from app.core.security import get_current_user
from app.db import models

router = APIRouter(prefix="/api/reports", tags=["reports"])

@router.get("/download/{incident_id}")
def download_incident_report(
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
        
    investigation = db.query(models.Investigation).filter(models.Investigation.incident_id == incident.id).first()
    if not investigation or not investigation.report_path:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Incident report PDF has not been generated yet. Please run AI investigation first."
        )
        
    if not os.path.exists(investigation.report_path):
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="PDF Report file missing from server disk"
        )
        
    filename = f"Incident_Report_ID_{incident.id}_{incident.attack_type.replace(' ', '_')}.pdf"
    
    return FileResponse(
        path=investigation.report_path,
        media_type="application/pdf",
        filename=filename
    )
