import httpx
from typing import Dict, Any, Optional

# Simulated threat intelligence lookup data for mock sample attacker IPs
_MOCK_INTEL_DB: Dict[str, Dict[str, Any]] = {
    "198.51.100.25": {
        "abuse_score": 85,
        "country_code": "CN",
        "country_name": "China",
        "isp": "Chinanet",
        "domain": "chinanet.cn"
    },
    "203.0.113.52": {
        "abuse_score": 90,
        "country_code": "RU",
        "country_name": "Russian Federation",
        "isp": "Rostelecom",
        "domain": "rt.ru"
    },
    "198.51.100.5": {
        "abuse_score": 75,
        "country_code": "NL",
        "country_name": "Netherlands",
        "isp": "Leaseweb",
        "domain": "leaseweb.com"
    },
    "185.190.140.2": {
        "abuse_score": 98,
        "country_code": "UA",
        "country_name": "Ukraine",
        "isp": "HostKey LLC",
        "domain": "hostkey.com"
    },
    "198.51.100.42": {
        "abuse_score": 92,
        "country_code": "US",
        "country_name": "United States",
        "isp": "DigitalOcean LLC",
        "domain": "digitalocean.com"
    }
}

class ThreatIntelService:
    @staticmethod
    def get_ip_reputation(ip: str, api_key: Optional[str] = None) -> Dict[str, Any]:
        """
        Retrieves reputation, country flag, and ISP details for an IP address.
        Uses AbuseIPDB API if key is provided, otherwise resolves using simulated DB or generic fallbacks.
        """
        if not ip or ip in ["127.0.0.1", "::1", "localhost"]:
            return {
                "abuse_score": 0,
                "country_code": "LOCAL",
                "country_name": "Local Loopback",
                "isp": "Internal Network",
                "domain": "localhost"
            }

        # 1. Check official AbuseIPDB if key is available
        if api_key:
            try:
                headers = {
                    "Key": api_key,
                    "Accept": "application/json"
                }
                params = {
                    "ipAddress": ip,
                    "maxAgeInDays": "90",
                    "verbose": ""
                }
                response = httpx.get(
                    "https://api.abuseipdb.com/api/v2/check",
                    headers=headers,
                    params=params,
                    timeout=5.0
                )
                if response.status_code == 200:
                    data = response.json().get("data", {})
                    return {
                        "abuse_score": data.get("abuseConfidenceScore", 0),
                        "country_code": data.get("countryCode", "US"),
                        "country_name": data.get("countryName", "United States"),
                        "isp": data.get("isp", "Unknown Provider"),
                        "domain": data.get("domain", "")
                    }
            except Exception as e:
                print(f"AbuseIPDB lookup failed: {e}. Falling back...")

        # 2. Check local simulated database
        if ip in _MOCK_INTEL_DB:
            return _MOCK_INTEL_DB[ip]

        # 3. Default fallback for standard clean IPs
        # Generate a deterministic hash-based score so it looks consistent
        hash_val = sum(ord(c) for c in ip)
        simulated_score = hash_val % 15 # 0 to 14
        
        # Simulated country rotation
        countries = [
            ("US", "United States", "Comcast Cable"),
            ("GB", "United Kingdom", "British Telecom"),
            ("DE", "Germany", "Deutsche Telekom"),
            ("FR", "France", "Orange SA")
        ]
        country_code, country_name, isp = countries[hash_val % len(countries)]

        return {
            "abuse_score": simulated_score,
            "country_code": country_code,
            "country_name": country_name,
            "isp": isp,
            "domain": ""
        }
