from abc import ABC, abstractmethod
from typing import List, Dict, Any

class BaseLogParser(ABC):
    """
    Abstract base class for all log parsers.
    Each parser takes a raw log string and yields a list of parsed logs
    matching the unified internal schema:
    {
        "timestamp": str,      # ISO format or raw string
        "source_ip": str,      # source IP if available, else ""
        "dest_ip": str,        # destination IP if available, else ""
        "source_port": str,    # source port or ""
        "dest_port": str,      # dest port or ""
        "user": str,           # username or system account
        "action": str,         # e.g., Logon, Connection, Denied, Execute
        "status": str,         # e.g., Success, Failure, Allowed, Blocked
        "message": str,        # parsed summary message
        "raw": str             # original log line
    }
    """
    @abstractmethod
    def parse(self, content: str) -> List[Dict[str, Any]]:
        pass
