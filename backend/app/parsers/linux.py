import re
from datetime import datetime
from typing import List, Dict, Any
from app.parsers.base import BaseLogParser

class LinuxSyslogParser(BaseLogParser):
    def parse(self, content: str) -> List[Dict[str, Any]]:
        parsed_events = []
        lines = content.splitlines()
        
        # Example Syslog pattern: Jun 30 12:34:56 hostname process[123]: message
        syslog_pattern = re.compile(
            r"^([A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2})\s+([^\s]+)\s+([^:\[]+)(?:\[(\d+)\])?:\s*(.*)$"
        )
        
        for line in lines:
            line_str = line.strip()
            if not line_str:
                continue
                
            match = syslog_pattern.match(line_str)
            
            # Default template
            event = {
                "timestamp": datetime.utcnow().isoformat(),
                "source_ip": "",
                "dest_ip": "",
                "source_port": "",
                "dest_port": "",
                "user": "System",
                "action": "System Event",
                "status": "Success",
                "message": line_str,
                "raw": line_str
            }
            
            if match:
                timestamp_str, hostname, process, pid, message = match.groups()
                
                # Approximate year to current year since syslog usually omits it
                try:
                    current_year = datetime.utcnow().year
                    parsed_time = datetime.strptime(f"{timestamp_str} {current_year}", "%b %d %H:%M:%S %Y")
                    event["timestamp"] = parsed_time.isoformat()
                except Exception:
                    event["timestamp"] = timestamp_str
                    
                event["dest_ip"] = hostname
                event["message"] = f"[{process}] {message}"
                
                # Extract sshd details (logins, failed passwords)
                if "sshd" in process.lower():
                    # Failed logon
                    if "failed password" in message.lower():
                        event["action"] = "SSH Logon"
                        event["status"] = "Failure"
                        # User
                        user_match = re.search(r"for\s+(?:invalid\s+user\s+)?([^\s]+)", message, re.IGNORECASE)
                        if user_match:
                            event["user"] = user_match.group(1)
                        # Source IP
                        ip_match = re.search(r"from\s+([0-9a-fA-F\.\:]+)", message, re.IGNORECASE)
                        if ip_match:
                            event["source_ip"] = ip_match.group(1)
                        # Source Port
                        port_match = re.search(r"port\s+(\d+)", message, re.IGNORECASE)
                        if port_match:
                            event["source_port"] = port_match.group(1)
                            
                    # Accepted logon
                    elif "accepted" in message.lower():
                        event["action"] = "SSH Logon"
                        event["status"] = "Success"
                        # User
                        user_match = re.search(r"for\s+([^\s]+)", message, re.IGNORECASE)
                        if user_match:
                            event["user"] = user_match.group(1)
                        # Source IP
                        ip_match = re.search(r"from\s+([0-9a-fA-F\.\:]+)", message, re.IGNORECASE)
                        if ip_match:
                            event["source_ip"] = ip_match.group(1)
                        # Source Port
                        port_match = re.search(r"port\s+(\d+)", message, re.IGNORECASE)
                        if port_match:
                            event["source_port"] = port_match.group(1)
                            
                    # Connection closed / disconnect
                    elif "disconnected" in message.lower() or "connection closed" in message.lower():
                        event["action"] = "SSH Disconnect"
                        event["status"] = "Success"
                        ip_match = re.search(r"(?:from|by)\s+([0-9a-fA-F\.\:]+)", message, re.IGNORECASE)
                        if ip_match:
                            event["source_ip"] = ip_match.group(1)
                
                # Extract sudo details
                elif "sudo" in process.lower():
                    event["action"] = "Privilege Escalation"
                    event["status"] = "Success"
                    if "pam_unix(sudo:session)" in message:
                        user_match = re.search(r"opened\s+for\s+user\s+([^\s]+)\s+by\s+([^\s\(]+)", message)
                        if user_match:
                            event["user"] = user_match.group(2)  # who did it
                            event["message"] = f"User '{user_match.group(2)}' elevated privileges to '{user_match.group(1)}'"
            else:
                # Custom parse fallback for auth log if syslog format differs slightly
                if "failed password" in line_str.lower():
                    event["action"] = "SSH Logon"
                    event["status"] = "Failure"
                    ip_match = re.search(r"from\s+([0-9a-fA-F\.\:]+)", line_str, re.IGNORECASE)
                    if ip_match:
                        event["source_ip"] = ip_match.group(1)
                    user_match = re.search(r"for\s+(?:invalid\s+user\s+)?([^\s]+)", line_str, re.IGNORECASE)
                    if user_match:
                        event["user"] = user_match.group(1)

            parsed_events.append(event)
            
        return parsed_events
