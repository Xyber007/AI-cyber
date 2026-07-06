from typing import Dict, Type
from app.parsers.base import BaseLogParser
from app.parsers.windows import WindowsLogParser
from app.parsers.linux import LinuxSyslogParser
from app.parsers.firewall import FirewallLogParser
from app.parsers.network import NetworkTrafficCsvParser
from app.parsers.ids import IdsAlertParser

_PARSER_MAP: Dict[str, Type[BaseLogParser]] = {
    "windows": WindowsLogParser,
    "linux": LinuxSyslogParser,
    "firewall": FirewallLogParser,
    "network": NetworkTrafficCsvParser,
    "ids": IdsAlertParser
}

def get_parser(file_type: str) -> BaseLogParser:
    """
    Returns parser instance for specified file type.
    """
    parser_cls = _PARSER_MAP.get(file_type.lower())
    if not parser_cls:
        raise ValueError(f"No parser available for type: {file_type}. Supported types: {list(_PARSER_MAP.keys())}")
    return parser_cls()
