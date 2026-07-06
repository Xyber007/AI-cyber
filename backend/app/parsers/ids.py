import re
from datetime import datetime
from typing import List, Dict, Any
from app.parsers.base import BaseLogParser

class IdsAlertParser(BaseLogParser):
    def parse(self, content: str) -> List[Dict[str, Any]]:
        parsed_events = []
        lines = content.splitlines()
        
        # Snort alert format:
        # 06/30-21:22:31.123456  [**] [1:2001234:5] ET SCAN Potential SSH Scan [**] [Classification: Attempted Info Leak] [Priority: 2] {TCP} 192.168.1.100:45213 -> 10.0.0.8:22
        # Pattern components:
        # 1. Date/Time: (06/30-21:22:31.123456)
        # 2. Signature message: [**] [1:2001234:5] (ET SCAN Potential SSH Scan) [**]
        # 3. Priority/Classification: [Classification: ...] [Priority: ...]
        # 4. Protocol: {TCP}
        # 5. IP/Ports: 192.168.1.100:45213 -> 10.0.0.8:22
        ids_pattern = re.compile(
            r"^(\d{2}/\d{2}-\d{2}:\d{2}:\d{2}\.\d+)\s+\[\*\*\]\s+\[\d+:\d+:\d+\]\s+(.*?)\s+\[\*\*\]"
            r"(?:\s+\[Classification:\s*(.*?)\])?(?:\s+\[Priority:\s*(\d+)\])?"
            r"(?:\s+\{([A-Z]+)\})?\s+([0-9a-fA-F\.]+)(?::(\d+))?\s+->\s+([0-9a-fA-F\.]+)(?::(\d+))?"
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
                "user": "IDS",
                "action": "IDS Alert",
                "status": "Blocked", # Or Alerted
                "message": line_str,
                "raw": line_str
            }
            
            match = ids_pattern.match(line_str)
            if match:
                time_str, sig_msg, classification, priority, proto, src_ip, sport, dst_ip, dport = match.groups()
                
                # Format time: 06/30-21:22:31.123456
                try:
                    current_year = datetime.utcnow().year
                    parsed_time = datetime.strptime(f"{current_year}/{time_str.split('.')[0]}", "%Y/%m/%d-%H:%M:%S")
                    event["timestamp"] = parsed_time.isoformat()
                except Exception:
                    event["timestamp"] = time_str
                    
                event["source_ip"] = src_ip or ""
                event["dest_ip"] = dst_ip or ""
                event["source_port"] = sport or ""
                event["dest_port"] = dport or ""
                event["action"] = f"Alert: {sig_msg}"
                event["status"] = f"Priority {priority or 'Unknown'}"
                event["message"] = f"[{classification or 'Attack'}] {sig_msg} from {src_ip}:{sport or ''} -> {dst_ip}:{dport or ''}"
                parsed_events.append(event)
            else:
                # Basic string splits if regex fails
                if "classification" in line_str.lower() or "priority" in line_str.lower():
                    # Simple extracts
                    ip_matches = re.findall(r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b", line_str)
                    if len(ip_matches) >= 2:
                        event["source_ip"] = ip_matches[0]
                        event["dest_ip"] = ip_matches[1]
                    event["action"] = "IDS Trigger"
                    event["message"] = line_str[:120]
                parsed_events.append(event)
                
        return parsed_events
