import re
from datetime import datetime
from typing import List, Dict, Any
from app.parsers.base import BaseLogParser

class WindowsLogParser(BaseLogParser):
    def parse(self, content: str) -> List[Dict[str, Any]]:
        parsed_events = []
        # Support both newlines and carriage returns
        lines = content.splitlines()
        
        current_event = {}
        for line in lines:
            line = line.strip()
            if not line:
                continue
                
            # If line signals start of a new Event block in typical text dump
            if line.startswith("Log Name:") or line.startswith("Event["):
                if current_event:
                    # Finalize previous event
                    self._finalize_event(current_event)
                    parsed_events.append(current_event)
                    current_event = {}
                
                current_event = {
                    "timestamp": datetime.utcnow().isoformat(),
                    "source_ip": "",
                    "dest_ip": "",
                    "source_port": "",
                    "dest_port": "",
                    "user": "System",
                    "action": "Unknown",
                    "status": "Success",
                    "message": line,
                    "raw": line
                }
                continue
                
            if not current_event:
                # Initialize an event if we encounter text before headers
                current_event = {
                    "timestamp": datetime.utcnow().isoformat(),
                    "source_ip": "",
                    "dest_ip": "",
                    "source_port": "",
                    "dest_port": "",
                    "user": "System",
                    "action": "Unknown",
                    "status": "Success",
                    "message": line,
                    "raw": line
                }
            
            # Accumulate raw content
            current_event["raw"] += "\n" + line
            
            # Extract timestamp
            if line.startswith("Date:"):
                current_event["timestamp"] = line.split("Date:", 1)[1].strip()
                
            # Extract common Windows event details
            # Event ID
            event_id_match = re.search(r"(?:Event ID|EventID):\s*(\d+)", line, re.IGNORECASE)
            if event_id_match:
                eid = event_id_match.group(1)
                current_event["event_id"] = eid
                if eid == "4624":
                    current_event["action"] = "Logon"
                    current_event["status"] = "Success"
                elif eid == "4625":
                    current_event["action"] = "Logon"
                    current_event["status"] = "Failure"
                elif eid == "4634" or eid == "4647":
                    current_event["action"] = "Logoff"
                    current_event["status"] = "Success"
                elif eid == "4720":
                    current_event["action"] = "User Created"
                    current_event["status"] = "Success"
                elif eid == "7045":
                    current_event["action"] = "Service Created"
                    current_event["status"] = "Success"
                    
            # User Name
            user_match = re.search(r"(?:Account Name|TargetUserName|User):\s*([^\s\n\r]+)", line, re.IGNORECASE)
            if user_match:
                username = user_match.group(1).replace("'", "").strip()
                if username and username != "-" and not username.endswith("$"):
                    current_event["user"] = username
                    
            # Source IP (Logon Network Address)
            ip_match = re.search(r"(?:Source Network Address|IpAddress|Client Address):\s*([0-9a-fA-F\.\:]+)", line, re.IGNORECASE)
            if ip_match:
                ip = ip_match.group(1).strip()
                if ip and ip != "-" and ip != "127.0.0.1" and ip != "::1":
                    current_event["source_ip"] = ip
            
            # Workstation / Source Computer Name
            workstation_match = re.search(r"(?:Workstation Name|Source Computer):\s*([^\s\n\r]+)", line, re.IGNORECASE)
            if workstation_match:
                current_event["dest_ip"] = workstation_match.group(1).strip()
                
            # Message field improvements
            if "Event ID" in line or "Description:" in line:
                current_event["message"] = line

        # Add the last event
        if current_event:
            self._finalize_event(current_event)
            parsed_events.append(current_event)
            
        return parsed_events
        
    def _finalize_event(self, event: Dict[str, Any]):
        eid = event.get("event_id", "Unknown")
        user = event.get("user", "System")
        status = event.get("status", "Success")
        src_ip = event.get("source_ip", "")
        
        if eid == "4625":
            event["message"] = f"Failed logon attempt for user '{user}' from IP {src_ip or 'unknown'}"
        elif eid == "4624":
            event["message"] = f"Successful logon for user '{user}' from IP {src_ip or 'local'}"
        elif eid == "4720":
            event["message"] = f"New user account created: '{user}'"
        elif eid == "7045":
            event["message"] = f"New system service installed: '{user}'"
        else:
            # Shorten the raw line for message if it's too long
            raw_lines = event["raw"].splitlines()
            event["message"] = raw_lines[0][:120] if raw_lines else "Windows Security Event Log"
