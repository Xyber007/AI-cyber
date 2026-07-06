import os
import sys
import json

# Add backend directory to path
sys.path.append(os.path.dirname(os.path.abspath(__file__)))

from app.core.database import SessionLocal, engine, Base
from app.db import models
from app.services.soc_agents import SOCAgentTeam

def run_diagnostics():
    print("=" * 60)
    print("      AEGIS ENGINE - PHASE 3 DIAGNOSTIC VERIFICATION      ")
    print("=" * 60)

    db = SessionLocal()
    errors = 0

    # 1. Verify Playbook Rules Seeding
    try:
        print("[CHECK 1] Verifying Knowledge Base playbooks...")
        count = db.query(models.KnowledgeBaseRule).count()
        if count >= 3:
            print(f"  -> SUCCESS: Found {count} playbook rules loaded in database.")
            for r in db.query(models.KnowledgeBaseRule).all():
                print(f"     * [{r.category.upper()}] {r.title}")
        else:
            print(f"  -> FAIL: Seeding count mismatch. Expected at least 3, found: {count}")
            errors += 1
    except Exception as e:
        print(f"  -> FAIL: Failed to query KnowledgeBaseRule: {e}")
        errors += 1

    # 2. Verify Investigation Dialogue column
    try:
        print("[CHECK 2] Verifying agent dialogue column exists...")
        # Create temp incident and investigation
        temp_incident = models.Incident(
            upload_id=1,
            attack_type="DDoS",
            threat_score=80,
            severity="High",
            confidence="High",
            predicted_probability=0.95,
            status="New",
            attacker_country="RU"
        )
        db.add(temp_incident)
        db.commit()

        kb_rules = db.query(models.KnowledgeBaseRule).all()
        dialogue = SOCAgentTeam.run_investigation(
            incident=temp_incident,
            events=[{"source_ip": "203.0.113.52", "dest_port": 80, "message": "SYN Flood"}],
            kb_rules=kb_rules
        )
        dialogue_str = json.dumps(dialogue)

        temp_inv = models.Investigation(
            incident_id=temp_incident.id,
            timeline_json="[]",
            assets_json="[]",
            recommendations_json="[]",
            commands_json="{}",
            agent_dialogue_json=dialogue_str
        )
        db.add(temp_inv)
        db.commit()

        # Retrieve and verify
        queried = db.query(models.Investigation).filter(models.Investigation.incident_id == temp_incident.id).first()
        if queried and queried.agent_dialogue_json:
            parsed = json.loads(queried.agent_dialogue_json)
            if len(parsed) == 4 and parsed[0]["agent"] == "Forensics Agent":
                print(f"  -> SUCCESS: Agent dialogue JSON saved and retrieved cleanly.")
            else:
                print(f"  -> FAIL: Dialogue list parsing failed or roles mismatched: {parsed}")
                errors += 1
        else:
            print("  -> FAIL: Dialogue column returned empty.")
            errors += 1

        # Clean up
        db.delete(temp_inv)
        db.delete(temp_incident)
        db.commit()
    except Exception as e:
        print(f"  -> FAIL: Agent dialogue table query crashed: {e}")
        errors += 1

    # 3. Verify Campaign Clustering Heuristics
    try:
        print("[CHECK 3] Verifying subnet threat campaign clustering...")
        # Insert 2 mock incidents sharing same subnet range
        inc1 = models.Incident(
            upload_id=1,
            attack_type="Brute Force",
            threat_score=60,
            severity="Medium",
            confidence="High",
            predicted_probability=0.9,
            status="New",
            attacker_country="CN",
            attacker_isp="Chinanet"
        )
        inc2 = models.Incident(
            upload_id=1,
            attack_type="Port Scan",
            threat_score=50,
            severity="Low",
            confidence="High",
            predicted_probability=0.85,
            status="New",
            attacker_country="CN",
            attacker_isp="Chinanet"
        )
        db.add(inc1)
        db.add(inc2)
        db.commit()

        # Check trends API logic
        from app.api.analytics import get_analytics_trends
        analytics_result = get_analytics_trends(db=db, current_user=None)
        
        # Verify campaign lists
        campaigns = analytics_result.get("campaigns", [])
        if len(campaigns) >= 1:
            print(f"  -> SUCCESS: Clustering engine successfully identified coordinated campaigns.")
            for c in campaigns:
                print(f"     * Campaign: '{c['name']}' | Subnet: {c['subnet']} | Count: {c['incidents_count']} incidents")
        else:
            print(f"  -> FAIL: Did not find any campaigns clustered.")
            errors += 1

        # Clean up
        db.delete(inc1)
        db.delete(inc2)
        db.commit()
    except Exception as e:
        print(f"  -> FAIL: Campaign clustering diagnostics crashed: {e}")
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
