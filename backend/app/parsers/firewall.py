import re
from datetime import datetime
from typing import List, Dict, Any
from app.parsers.base import BaseLogParser

class FirewallLogParser(BaseLogParser):
    def parse(self, content: str) -> List[Dict[str, Any]]:
        parsed_events = []
        lines = content.splitlines()
        
        # Pattern 1: key=value pairs (common in pfSense, Sophos, FortiGate)
        # e.g., action=deny src=192.168.1.10 dst=10.0.0.5 sport=49202 dport=443 proto=tcp
        kv_pattern = re.compile(r"([a-zA-Z_]+)=([^\s]+)")
        
        # Pattern 2: Space separated columns: Date Time Action Proto SrcIP DstIP SrcPort DstPort
        # e.g., 2026-06-30 12:34:56 ALLOW TCP 192.168.1.5 10.0.0.8 4521 80
        space_pattern = re.compile(
            r"^(\d{4}-\d{2}-\d{2})\s+(\d{2}:\d{2}:\d{2})\s+([A-Z]+)\s+([A-Z]+)\s+([0-9a-fA-F\.\:]+)\s+([0-9a-fA-F\.\:]+)\s+(\d+)\s+(\d+)"
        )
        
        for line in lines:
            line_str = line.strip()
            if not line_str:
                continue
                
            event = {
                "timestamp": datetime.utcnow().isoformat(),
                "source_ip": "",
                "dest_ip": "",
                "source_port": "",
                "dest_port": "",
                "user": "Network",
                "action": "Traffic Flow",
                "status": "Success",
                "message": line_str,
                "raw": line_str
            }
            
            # Try Pattern 2: Space separated columns
            space_match = space_pattern.match(line_str)
            if space_match:
                date_val, time_val, action, proto, src_ip, dst_ip, sport, dport = space_match.groups()
                event["timestamp"] = f"{date_val}T{time_val}"
                event["source_ip"] = src_ip
                event["dest_ip"] = dst_ip
                event["source_port"] = sport
                event["dest_port"] = dport
                event["action"] = f"Network Connection ({proto})"
                event["status"] = "Allowed" if action.upper() in ["ALLOW", "ACCEPT", "PASS"] else "Blocked"
                event["message"] = f"Traffic {event['status'].lower()} from {src_ip}:{sport} -> {dst_ip}:{dport} ({proto})"
                parsed_events.append(event)
                continue
                
            # Try Pattern 1: Key-Value pairs
            kv_pairs = dict(kv_pattern.findall(line_str))
            if kv_pairs and any(x in kv_pairs for x in ["src", "dst", "source", "destination", "srcip", "dstip"]):
                # We found key-values
                src = kv_pairs.get("src") or kv_pairs.get("source") or kv_pairs.get("srcip") or kv_pairs.get("src_ip", "")
                dst = kv_pairs.get("dst") or kv_pairs.get("destination") or kv_pairs.get("dstip") or kv_pairs.get("dst_ip", "")
                sport = kv_pairs.get("sport") or kv_pairs.get("srcport") or kv_pairs.get("source_port", "")
                dport = kv_pairs.get("dport") or kv_pairs.get("dstport") or kv_pairs.get("dest_port", "")
                action = kv_pairs.get("action") or kv_pairs.get("act") or kv_pairs.get("status", "ALLOW")
                proto = kv_pairs.get("proto") or kv_pairs.get("protocol") or kv_pairs.get("service", "TCP")
                
                # Check for timestamp keys
                date_key = kv_pairs.get("date")
                time_key = kv_pairs.get("time")
                if date_key and time_key:
                    event["timestamp"] = f"{date_key}T{time_key}"
                elif date_key:
                    event["timestamp"] = date_key
                
                event["source_ip"] = src
                event["dest_ip"] = dst
                event["source_port"] = sport
                event["dest_port"] = dport
                event["action"] = f"Network Connection ({proto})"
                event["status"] = "Allowed" if action.upper() in ["ALLOW", "ACCEPT", "PASS", "PERMIT"] else "Blocked"
                event["message"] = f"Traffic {event['status'].lower()} from {src}:{sport} -> {dst}:{dport} ({proto})"
                parsed_events.append(event)
                continue
                
            # Fallback if neither matches but we have some standard text
            # E.g. "ALLOW TCP 192.168.1.1:1234 -> 10.0.0.1:80"
            ip_ports = re.findall(r"([0-9a-fA-F\.\:]+):(\d+)", line_str)
            actions = re.findall(r"\b(ALLOW|DENY|BLOCK|ACCEPT|DROP|PASS)\b", line_str, re.IGNORECASE)
            
            if len(ip_ports) >= 2:
                event["source_ip"], event["source_port"] = ip_ports[0]
                event["dest_ip"], event["dest_port"] = ip_ports[1]
                if actions:
                    act = actions[0].upper()
                    event["status"] = "Allowed" if act in ["ALLOW", "ACCEPT", "PASS"] else "Blocked"
                event["action"] = "Network Connection"
                event["message"] = f"Traffic parsed from line: {line_str[:80]}"
                parsed_events.append(event)
            else:
                # Add default event
                parsed_events.append(event)
                
        return parsed_events
