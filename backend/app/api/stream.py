import asyncio
import json
import random
from datetime import datetime
from fastapi import APIRouter, WebSocket, WebSocketDisconnect
from app.ml.classifier import classifier

router = APIRouter(prefix="/api/stream", tags=["stream"])

# Lists of raw log templates to stream dynamically
_NORMAL_LOG_TEMPLATES = [
    "2026-06-30 21:22:31 ALLOW TCP 192.168.1.15 10.0.0.8 51042 443",
    "2026-06-30 21:22:34 ALLOW UDP 192.168.1.20 8.8.8.8 54312 53",
    "Jun 30 21:22:35 mailserver sshd[14512]: Accepted publickey for system_user from 192.168.1.5 port 53214 ssh2",
    "2026-06-30 21:22:40 ALLOW TCP 192.168.1.8 10.0.0.2 60231 80",
    "Jun 30 21:22:42 secure-host sudo: pam_unix(sudo:session): session opened for user root by admin(uid=1000)"
]

_THREAT_LOG_TEMPLATES = [
    # 1. Brute force
    {
        "type": "linux",
        "logs": [
            "Jun 30 21:22:50 secure-host sshd[14812]: Failed password for invalid user root from 203.0.113.52 port 48214 ssh2",
            "Jun 30 21:22:51 secure-host sshd[14812]: Failed password for invalid user root from 203.0.113.52 port 48216 ssh2",
            "Jun 30 21:22:52 secure-host sshd[14812]: Failed password for invalid user root from 203.0.113.52 port 48218 ssh2"
        ]
    },
    # 2. Port scan
    {
        "type": "firewall",
        "logs": [
            "date=2026-06-30 time=21:22:55 action=deny srcip=198.51.100.5 dstip=10.0.0.10 sport=54321 dport=22 proto=6",
            "date=2026-06-30 time=21:22:56 action=deny srcip=198.51.100.5 dstip=10.0.0.10 sport=54321 dport=80 proto=6",
            "date=2026-06-30 time=21:22:57 action=deny srcip=198.51.100.5 dstip=10.0.0.10 sport=54321 dport=443 proto=6"
        ]
    },
    # 3. SQL Injection
    {
        "type": "ids",
        "logs": [
            "06/30-21:22:59.102 [**] [1:2001928:2] ET WEB SQL Injection Attempt [**] [Classification: Web App Attack] [Priority: 1] {TCP} 198.51.100.42:52134 -> 10.0.0.4:80"
        ]
    },
    # 4. DDoS
    {
        "type": "network",
        "logs": [
            "1719772951.101,185.190.140.2,10.0.0.8,TCP,1450,SYN Flood attack packet",
            "1719772951.102,185.190.140.2,10.0.0.8,TCP,1450,SYN Flood attack packet",
            "1719772951.103,185.190.140.2,10.0.0.8,TCP,1450,SYN Flood attack packet"
        ]
    }
]

@router.websocket("/logs")
async def websocket_stream_logs(websocket: WebSocket):
    await websocket.accept()
    print("WebSocket client connected to threat stream console.")
    
    # Import parsers to parse streamed lines
    from app.parsers.factory import get_parser
    
    try:
        while True:
            # Randomly decide whether to stream a threat event or normal log line
            # 80% normal traffic, 20% security threat
            is_threat = random.random() < 0.22
            
            if is_threat:
                # Select a random threat template
                threat = random.choice(_THREAT_LOG_TEMPLATES)
                file_type = threat["type"]
                lines = threat["logs"]
                raw_block = "\n".join(lines)
                
                # Parse
                parser = get_parser(file_type)
                parsed_events = parser.parse(raw_block)
                
                # Predict threat metrics using ML
                prediction = classifier.predict(parsed_events)
                attack_type = prediction["attack_type"]
                severity = prediction["severity"]
                prob = prediction["probability"]
                
                # Calculate Threat Score
                features = prediction.get("features", {})
                event_count = features.get("event_count", 0)
                unique_ports = features.get("unique_ports", 0)
                unique_ips = features.get("unique_ips", 0)
                failure_rate = features.get("failure_rate", 0.0)
                payload_score = features.get("payload_score", 0.0)
                alert_count = features.get("alert_count", 0)
                
                if attack_type == "Normal Traffic":
                    threat_score = int(prob * 10)
                elif attack_type == "Port Scan":
                    threat_score = int(35 + prob * 15 + min(unique_ports/150, 1.0)*20)
                elif attack_type == "Brute Force":
                    threat_score = int(55 + prob * 15 + min(event_count/100, 1.0)*10 + failure_rate*10)
                elif attack_type == "SQL Injection":
                    threat_score = int(65 + prob * 15 + min(payload_score*3.0, 1.0)*10 + min(alert_count*5, 10))
                elif attack_type == "DDoS":
                    threat_score = int(75 + prob * 10 + min(event_count/3000, 1.0)*15)
                elif attack_type == "Botnet Activity":
                    threat_score = int(80 + prob * 10 + min(unique_ips/8, 1.0)*10)
                else:
                    threat_score = 50
                    
                threat_score = min(max(threat_score, 0), 100)
                
                # Attacker IP resolver
                attacker_ip = "192.168.1.1"
                for ev in parsed_events:
                    sip = ev.get("source_ip")
                    if sip:
                        attacker_ip = sip
                        break
                
                # Push threat data to client
                for line in lines:
                    payload = {
                        "timestamp": datetime.utcnow().isoformat(),
                        "raw": line,
                        "attack_type": attack_type,
                        "threat_score": threat_score,
                        "severity": severity,
                        "source_ip": attacker_ip,
                        "is_threat": True
                    }
                    await websocket.send_json(payload)
                    await asyncio.sleep(0.3) # short delay between consecutive threat logs
            else:
                # Normal operational log line
                log_line = random.choice(_NORMAL_LOG_TEMPLATES)
                payload = {
                    "timestamp": datetime.utcnow().isoformat(),
                    "raw": log_line,
                    "attack_type": "Normal Traffic",
                    "threat_score": 5,
                    "severity": "Low",
                    "source_ip": "",
                    "is_threat": False
                }
                await websocket.send_json(payload)
                
            # Wait 3 seconds before sending the next log payload
            await asyncio.sleep(3.0)
            
    except WebSocketDisconnect:
        print("WebSocket client disconnected.")
    except Exception as e:
        print(f"WebSocket execution exception: {e}")
