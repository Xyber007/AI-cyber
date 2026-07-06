import sys
import os
import json
from datetime import datetime

# Add backend to path
sys.path.append(os.path.join(os.path.dirname(__file__), "backend"))

from app.core.database import engine, Base, SessionLocal
from app.db import models
from app.parsers.factory import get_parser
from app.ml.classifier import classifier
from app.ai.vector_store import LogVectorStore
from app.ai.investigator import investigator
from app.services.report_generator import generate_pdf_report

def run_tests():
    print("="*60)
    print("      AEGIS SECURITY REASONING ENGINE - DIAGNOSTIC SYSTEM")
    print("="*60)
    
    # 1. Database and Schema Initialization
    print("\n[+] Step 1: Initializing Database & Tables...")
    Base.metadata.create_all(bind=engine)
    db = SessionLocal()
    
    # Add dummy user if not exists
    user = db.query(models.User).filter(models.User.username == "test_analyst").first()
    if not user:
        user = models.User(username="test_analyst", hashed_password="mock_hashed_password")
        db.add(user)
        db.commit()
    print("    [Success] Database and tables mapped successfully.")
    
    # 2. Test Parsers
    print("\n[+] Step 2: Testing Modular Log Parsers...")
    
    # A. Windows Log
    win_raw = """
Log Name: Security
Source: Microsoft-Windows-Security-Auditing
Date: 2026-06-30T21:22:31
Event ID: 4625
Task Category: Logon
Level: Information
Keywords: Audit Failure
Description:
An account failed to log on.
Subject:
	Security ID:  SYSTEM
	Account Name:  DESKTOP-ABC$
Account For Which Logon Failed:
	Account Name:  admin_attacker
	Account Domain:  WORKGROUP
Logon Type:  3
Failure Information:
	Failure Reason:  Unknown user name or bad password.
Process Information:
	Caller Process ID:  0x2b0
	Caller Process Name:  C:\\Windows\\System32\\lsass.exe
Network Information:
	Workstation Name:  DESKTOP-ABC
	Source Network Address:  198.51.100.42
	Source Port:  49204
    """
    win_parser = get_parser("windows")
    win_events = win_parser.parse(win_raw)
    assert len(win_events) > 0, "Windows parser returned zero events"
    assert win_events[0]["user"] == "admin_attacker", f"User parsing failed: got {win_events[0]['user']}"
    assert win_events[0]["source_ip"] == "198.51.100.42", f"IP parsing failed: got {win_events[0]['source_ip']}"
    assert win_events[0]["action"] == "Logon" and win_events[0]["status"] == "Failure", "Action/Status parsing failed"
    print("    [Success] Windows Event Log parser active.")

    # B. Linux Log
    linux_raw = "Jun 30 12:34:56 mailserver sshd[2314]: Failed password for invalid user daemon from 203.0.113.12 port 58941 ssh2"
    linux_parser = get_parser("linux")
    linux_events = linux_parser.parse(linux_raw)
    assert len(linux_events) > 0
    assert linux_events[0]["user"] == "daemon"
    assert linux_events[0]["source_ip"] == "203.0.113.12"
    assert linux_events[0]["status"] == "Failure"
    print("    [Success] Linux Syslog/auth.log parser active.")

    # C. Firewall Log
    firewall_raw = "date=2026-06-30 time=21:22:31 devname=FG100 action=deny srcip=185.190.140.5 dstip=10.0.0.8 sport=52123 dport=23 proto=6 msg=\"IP block list\""
    firewall_parser = get_parser("firewall")
    firewall_events = firewall_parser.parse(firewall_raw)
    assert len(firewall_events) > 0
    assert firewall_events[0]["source_ip"] == "185.190.140.5"
    assert firewall_events[0]["dest_port"] == "23"
    assert firewall_events[0]["status"] == "Blocked"
    print("    [Success] Firewall Key-Value log parser active.")

    # D. Network CSV
    csv_raw = "Timestamp,Source,Destination,Protocol,Length,Info\n1719772951,192.168.1.100,10.0.0.5,TCP,1500,HTTP GET /index.html"
    csv_parser = get_parser("network")
    csv_events = csv_parser.parse(csv_raw)
    assert len(csv_events) > 0
    assert csv_events[0]["source_ip"] == "192.168.1.100"
    assert csv_events[0]["dest_ip"] == "10.0.0.5"
    assert csv_events[0]["message"] == "HTTP GET /index.html"
    print("    [Success] Network Traffic CSV parser active.")

    # E. IDS Alert Log
    ids_raw = "06/30-21:22:31.999 [**] [1:200321:3] ET SCAN Suspicious Nmap Port Scan [**] [Classification: Attempted Recon] [Priority: 2] {TCP} 198.51.100.99:45213 -> 10.0.0.4:80"
    ids_parser = get_parser("ids")
    ids_events = ids_parser.parse(ids_raw)
    assert len(ids_events) > 0
    assert ids_events[0]["source_ip"] == "198.51.100.99"
    assert ids_events[0]["action"] == "Alert: ET SCAN Suspicious Nmap Port Scan"
    print("    [Success] IDS Signature Alert parser active.")

    # 3. Test Machine Learning Module
    print("\n[+] Step 3: Verifying Machine Learning Module...")
    # Simulate a brute force log set (many logon failures)
    brute_force_logs = []
    for i in range(100):
        brute_force_logs.append({
            "timestamp": "2026-06-30T21:22:31",
            "source_ip": "198.51.100.42",
            "dest_ip": "10.0.0.8",
            "source_port": "45123",
            "dest_port": "22",
            "user": "root",
            "action": "SSH Logon",
            "status": "Failure",
            "message": "Failed password",
            "raw": "Failed password for root from 198.51.100.42"
        })
    prediction = classifier.predict(brute_force_logs)
    print(f"    - Predictions: Category: {prediction['attack_type']} | Severity: {prediction['severity']} | Confidence: {prediction['confidence']} | Prob: {prediction['probability']:.2f}")
    assert prediction["attack_type"] == "Brute Force", "ML classification error: failed to classify Brute Force"
    print("    [Success] ML Classifier inference evaluated correctly.")

    # 4. Test Vector Search
    print("\n[+] Step 4: Testing TF-IDF Vector Search Index...")
    vector_store = LogVectorStore()
    vector_store.index_events(brute_force_logs)
    results = vector_store.search("root password fail", top_k=3)
    assert len(results) > 0
    assert "root" in results[0]["raw"] or "fail" in results[0]["raw"].lower()
    print("    [Success] Vector search index query complete.")

    # 5. Test AI Investigation Engine (Offline Fallback)
    print("\n[+] Step 5: Testing AI Investigation Engine (Offline Fallback)...")
    report = investigator.investigate(
        attack_type=prediction["attack_type"],
        severity=prediction["severity"],
        confidence=prediction["confidence"],
        probability=prediction["probability"],
        events=brute_force_logs,
        api_key=None # enforce mock mode
    )
    assert "brute-force" in report["summary"].lower(), "AI summary missing expected description details"
    assert len(report["recommendations"]) > 0, "AI recommendations list empty"
    assert report["commands"]["firewall"] != "", "AI firewall rules empty"
    print("    [Success] Generative AI offline fallback completed analysis.")

    # 6. Test PDF Report Generation
    print("\n[+] Step 6: Testing PDF Report Generation...")
    incident_dict = {
        "id": 999,
        "attack_type": prediction["attack_type"],
        "threat_score": 85,
        "severity": prediction["severity"],
        "confidence": prediction["confidence"],
        "predicted_probability": prediction["probability"],
        "created_at": datetime.utcnow()
    }
    pdf_path = generate_pdf_report(incident_dict, report)
    assert os.path.exists(pdf_path), "PDF Report was not generated on disk"
    assert os.path.getsize(pdf_path) > 0, "Generated PDF is empty (0 bytes)"
    print(f"    - Saved PDF Report: {pdf_path}")
    print("    [Success] ReportLab PDF compilation validated.")

    print("\n" + "="*60)
    print("  [PASSED] ALL COMPONENT LOGIC COMPILED & VERIFIED SUCCESSFULLY!")
    print("="*60)
    
    db.close()

if __name__ == "__main__":
    run_tests()
