import csv
import io
from datetime import datetime
from typing import List, Dict, Any
from app.parsers.base import BaseLogParser

class NetworkTrafficCsvParser(BaseLogParser):
    def parse(self, content: str) -> List[Dict[str, Any]]:
        parsed_events = []
        
        # Read the CSV content
        f = io.StringIO(content.strip())
        reader = csv.reader(f)
        
        try:
            headers = next(reader)
        except StopIteration:
            return []
            
        # Clean headers (strip spaces and lowercase)
        headers = [h.strip().lower() for h in headers]
        
        # Map headers to indices
        idx_map = {}
        for idx, h in enumerate(headers):
            if any(x in h for x in ["time", "timestamp", "date"]):
                idx_map["timestamp"] = idx
            elif any(x in h for x in ["src", "source_ip", "sourceip", "source"]):
                idx_map["source_ip"] = idx
            elif any(x in h for x in ["dst", "destination_ip", "destinationip", "destination"]):
                idx_map["dest_ip"] = idx
            elif any(x in h for x in ["sport", "srcport", "source_port", "sourceport"]):
                idx_map["source_port"] = idx
            elif any(x in h for x in ["dport", "dstport", "dest_port", "destinationport"]):
                idx_map["dest_port"] = idx
            elif any(x in h for x in ["proto", "protocol"]):
                idx_map["protocol"] = idx
            elif any(x in h for x in ["len", "length", "size", "bytes"]):
                idx_map["length"] = idx
            elif any(x in h for x in ["info", "msg", "message", "description"]):
                idx_map["info"] = idx
                
        for row in reader:
            if not row:
                continue
                
            # Helper to retrieve index
            def val(key, default=""):
                if key in idx_map and idx_map[key] < len(row):
                    return row[idx_map[key]].strip()
                return default
                
            timestamp = val("timestamp")
            if not timestamp:
                timestamp = datetime.utcnow().isoformat()
            else:
                # Try parsing timestamp
                try:
                    # If it's a Unix timestamp
                    float(timestamp)
                    timestamp = datetime.fromtimestamp(float(timestamp)).isoformat()
                except ValueError:
                    pass # Keep string format
                    
            proto = val("protocol", "TCP")
            length = val("length", "0")
            info = val("info", "")
            
            src_ip = val("source_ip", "")
            dest_ip = val("dest_ip", "")
            sport = val("source_port", "")
            dport = val("dest_port", "")
            
            # Form message
            msg = info if info else f"Packet transfer ({length} bytes): {proto} {src_ip}:{sport} -> {dest_ip}:{dport}"
            
            event = {
                "timestamp": timestamp,
                "source_ip": src_ip,
                "dest_ip": dest_ip,
                "source_port": sport,
                "dest_port": dport,
                "user": "Network",
                "action": "Packet Exchange",
                "status": "Success",
                "message": msg,
                "raw": ",".join(row)
            }
            parsed_events.append(event)
            
        return parsed_events
