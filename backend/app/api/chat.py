from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session
import json
from typing import List, Dict, Any, Optional
from app.core.database import get_db
from app.core.security import get_current_user
from app.db import models
from app.ai.investigator import investigator
from pydantic import BaseModel
from datetime import datetime

router = APIRouter(prefix="/api/chat", tags=["chat"])

class ChatMessagePayload(BaseModel):
    message: str
    api_key: Optional[str] = None

class ChatMessageResponse(BaseModel):
    id: int
    incident_id: int
    role: str
    message: str
    timestamp: datetime

    class Config:
        from_attributes = True

@router.get("/history/{incident_id}", response_model=List[ChatMessageResponse])
def get_chat_history(
    incident_id: int,
    db: Session = Depends(get_db),
    current_user: models.User = Depends(get_current_user)
):
    # Verify incident exists
    incident = db.query(models.Incident).filter(models.Incident.id == incident_id).first()
    if not incident:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Incident not found"
        )
        
    messages = db.query(models.ChatMessage)\
                 .filter(models.ChatMessage.incident_id == incident_id)\
                 .order_by(models.ChatMessage.timestamp.asc())\
                 .all()
    return messages

@router.post("/message/{incident_id}", response_model=ChatMessageResponse)
def post_chat_message(
    incident_id: int,
    payload: ChatMessagePayload,
    db: Session = Depends(get_db),
    current_user: models.User = Depends(get_current_user)
):
    incident = db.query(models.Incident).filter(models.Incident.id == incident_id).first()
    if not incident:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Incident not found"
        )
        
    # Check if an investigation has been run yet
    investigation = db.query(models.Investigation).filter(models.Investigation.incident_id == incident.id).first()
    if not investigation:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Incident must be investigated by AI analyst before starting chat dialogue."
        )

    # Save user message to database
    user_msg = models.ChatMessage(
        incident_id=incident_id,
        role="user",
        message=payload.message
    )
    db.add(user_msg)
    db.commit()
    db.refresh(user_msg)
    
    # Gather historical context for the LLM prompt
    history_records = db.query(models.ChatMessage)\
                        .filter(models.ChatMessage.incident_id == incident_id)\
                        .order_by(models.ChatMessage.timestamp.asc())\
                        .all()
                        
    chat_history = [{"role": msg.role, "message": msg.message} for msg in history_records]
    
    # Prepare incident summary data for prompt
    incident_data = {
        "summary": incident.summary,
        "attack_type": incident.attack_type,
        "severity": incident.severity,
        "confidence": incident.confidence,
        "root_cause": incident.root_cause,
        "risk_explanation": incident.details,
        "affected_assets": json.loads(investigation.assets_json) if investigation.assets_json else [],
        "recommendations": json.loads(investigation.recommendations_json) if investigation.recommendations_json else [],
        "commands": json.loads(investigation.commands_json) if investigation.commands_json else {}
    }
    
    # Generate response
    try:
        reply = investigator.chat_explain(
            question=payload.message,
            incident_data=incident_data,
            chat_history=chat_history[:-1], # Exclude the user message we just saved to avoid duplication
            api_key=payload.api_key
        )
    except Exception as e:
        # Cleanup user message if AI response fails, or keep it. Let's keep it but output error.
        reply = f"Sorry, I encountered an error during investigation: {str(e)}"
        
    # Save assistant message to database
    assistant_msg = models.ChatMessage(
        incident_id=incident_id,
        role="assistant",
        message=reply
    )
    db.add(assistant_msg)
    db.commit()
    db.refresh(assistant_msg)
    
    return assistant_msg
