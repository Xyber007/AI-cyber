import os
import sys
import json
from datetime import datetime

# Add backend directory to path
sys.path.append(os.path.dirname(os.path.abspath(__file__)))

from app.core.database import SessionLocal, engine, Base
from app.db import models
from app.services.threat_intel import ThreatIntelService

def run_diagnostics():
    print("=" * 60)
    print("      AEGIS ENGINE - PHASE 2 DIAGNOSTIC VERIFICATION      ")
    print("=" * 60)

    db = SessionLocal()
    errors = 0

    # 1. Verify User Role Column
    try:
        print("[CHECK 1] Verifying User table 'role' column...")
        user = db.query(models.User).filter(models.User.username == "admin").first()
        if user:
            print(f"  -> SUCCESS: Found user 'admin' with role: '{user.role}'")
        else:
            print("  -> WARNING: Default admin user not found in DB.")
            errors += 1
    except Exception as e:
        print(f"  -> FAIL: Failed to query User.role: {e}")
        errors += 1

    # 2. Verify Incident Threat Intel Columns
    try:
        print("[CHECK 2] Verifying Incident table Threat Intel columns...")
        # Create a temp incident to test columns
        temp_incident = models.Incident(
            upload_id=1,
            attack_type="Diagnostics Test",
            threat_score=10,
            severity="Low",
            confidence="High",
            predicted_probability=0.99,
            status="New",
            attacker_country="US",
            attacker_isp="Cloudflare Inc",
            reputation_score=15
        )
        db.add(temp_incident)
        db.commit()
        
        # Verify retrieve
        queried = db.query(models.Incident).filter(models.Incident.attack_type == "Diagnostics Test").first()
        if queried and queried.attacker_country == "US" and queried.reputation_score == 15:
            print(f"  -> SUCCESS: Threat Intel columns are fully functional in SQLite.")
        else:
            print("  -> FAIL: Retrieve matched data mismatch.")
            errors += 1
            
        # Clean up
        db.delete(queried)
        db.commit()
    except Exception as e:
        print(f"  -> FAIL: Failed to verify Incident Threat Intel columns: {e}")
        errors += 1

    # 3. Verify AuditLog Table
    try:
        print("[CHECK 3] Verifying AuditLog table...")
        audit = models.AuditLog(
            user_id=1,
            incident_id=None,
            action="Diagnostics Verification Run",
            status="Simulated",
            details="System verify_phase2.py automated script run."
        )
        db.add(audit)
        db.commit()
        
        # Retrieve and verify
        log = db.query(models.AuditLog).filter(models.AuditLog.action == "Diagnostics Verification Run").first()
        if log and log.status == "Simulated":
            print(f"  -> SUCCESS: AuditLog table successfully created and queried.")
        else:
            print("  -> FAIL: Failed to fetch matching audit log record.")
            errors += 1
            
        # Clean up
        db.delete(log)
        db.commit()
    except Exception as e:
        print(f"  -> FAIL: AuditLog verification crashed: {e}")
        errors += 1

    # 4. Verify ThreatIntelService Resolution
    try:
        print("[CHECK 4] Verifying ThreatIntelService resolution...")
        ip = "185.190.140.2"
        res = ThreatIntelService.get_ip_reputation(ip)
        if res.get("country_code") == "UA" and res.get("abuse_score") == 98:
            print(f"  -> SUCCESS: ThreatIntel resolved simulated IP '{ip}' to: Country={res.get('country_code')}, Score={res.get('abuse_score')}%")
        else:
            print(f"  -> FAIL: ThreatIntel returned unexpected result: {res}")
            errors += 1
            
        # Test default fallback
        fallback_ip = "8.8.8.8"
        res_fall = ThreatIntelService.get_ip_reputation(fallback_ip)
        print(f"  -> SUCCESS: ThreatIntel fallback resolved '{fallback_ip}' to: Country={res_fall.get('country_code')}, ISP={res_fall.get('isp')}")
    except Exception as e:
        print(f"  -> FAIL: ThreatIntelService resolution crashed: {e}")
        errors += 1

    db.close()
    
    print("-" * 60)
    if errors == 0:
        print("RESULT: ALL DIAGNOSTICS PASSED (100% SUCCESS)")
        print("=" * 60)
        sys.exit(0)
    else:
        print(f"RESULT: DIAGNOSTICS COMPLETED WITH {errors} ERROR(S)")
        print("=" * 60)
        sys.exit(1)

if __name__ == "__main__":
    run_diagnostics()
