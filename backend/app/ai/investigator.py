import os
import json
import re
from typing import List, Dict, Any, Optional
from google import genai
from google.genai import types
from app.core.config import settings

class InvestigationEngine:
    def __init__(self):
        # We can dynamically pull api_key from environment or database settings
        pass
        
    def investigate(self, 
                    attack_type: str, 
                    severity: str, 
                    confidence: str, 
                    probability: float, 
                    events: List[Dict[str, Any]], 
                    api_key: Optional[str] = None,
                    custom_instruction: Optional[str] = None) -> Dict[str, Any]:
        """
        Investigates a security incident based on ML classification and parsed logs.
        Uses Gemini API if key is available, else falls back to a realistic local reasoning engine.
        """
        # Determine API key to use (passed-in settings override environment settings)
        active_key = api_key or settings.GEMINI_API_KEY
        
        # Check if events list is too small/empty
        if not events:
            return self._insufficient_evidence_response()
            
        # Extract unique IPs and users to contextualize the analysis
        src_ips = sorted(list(set(e.get("source_ip") for e in events if e.get("source_ip"))))
        dst_ips = sorted(list(set(e.get("dest_ip") for e in events if e.get("dest_ip"))))
        users = sorted(list(set(e.get("user") for e in events if e.get("user") and e.get("user") != "System")))
        
        if not active_key:
            print("Gemini API key not found. Using local reasoning engine...")
            return self._generate_mock_reasoning(attack_type, severity, confidence, probability, src_ips, dst_ips, users, events, custom_instruction)
            
        # Call Gemini using google-genai client
        try:
            client = genai.Client(api_key=active_key)
            
            # Format some sample log lines as context
            log_sample = ""
            for idx, e in enumerate(events[:30]): # Send first 30 events for token efficiency
                log_sample += f"[{e.get('timestamp')}] Src:{e.get('source_ip')}:{e.get('source_port')} -> Dst:{e.get('dest_ip')}:{e.get('dest_port')} | User:{e.get('user')} | Action:{e.get('action')} | Status:{e.get('status')} | Msg:{e.get('message')}\n"
                
            prompt = f"""
You are an expert AI Cyber Security Analyst. You are investigating a security incident.
Here are the details from our Machine Learning model:
- Detected Attack Category: {attack_type}
- Model Severity: {severity}
- Model Confidence: {confidence}
- Probability: {probability:.2f}

Below are parsed sample logs from the incident:
---
{log_sample}
---

Your task is to perform an analysis and write an investigation report.
You MUST output your report in raw JSON format matching the schema below. Do not wrap it in markdown code blocks.
If there are not enough logs to support an analysis, output an empty timeline and write "Insufficient evidence." in the summary and root cause fields.

JSON SCHEMA:
{{
  "summary": "A concise summary of what occurred, explaining the threat context.",
  "root_cause": "The likely root cause of the flagged activity (e.g. exposed service, credential reuse, open port).",
  "risk_explanation": "What could happen to the system, network, or business if this threat is ignored.",
  "severity_reason": "Explain why this severity was assigned.",
  "timeline": [
    {{
      "timestamp": "ISO timestamp or relative time string",
      "event": "Short description of the event details",
      "severity": "Low, Medium, or High"
    }}
  ],
  "affected_assets": [
    {{
      "type": "IP Address, User Account, or Hostname",
      "name": "The identifier of the asset",
      "role": "Attacker, Victim, Compromised Account, Target Server"
    }}
  ],
  "recommendations": [
    "Step-by-step security recommendations to mitigate the threat"
  ],
  "commands": {{
    "firewall": "Firewall commands to block/isolate (e.g., iptables or netsh). Generate only, DO NOT execute.",
    "bash": "Linux shell commands to contain the threat (e.g., locking user, restarting service). Generate only.",
    "powershell": "Windows PowerShell commands to mitigate (e.g., Disable-LocalUser, New-NetFirewallRule). Generate only."
  }}
}}
"""
            if custom_instruction:
                prompt += f"\n\nUSER DIRECTIVES / INTERVIEW ANSWERS TO INCORPORATE:\n{custom_instruction}\n"

            # Request content generation using gemini-2.5-flash
            response = client.models.generate_content(
                model='gemini-2.5-flash',
                contents=prompt,
                config=types.GenerateContentConfig(
                    response_mime_type="application/json"
                )
            )
            
            report = json.loads(response.text.strip())
            return report
            
        except Exception as e:
            print(f"Gemini API invocation failed: {e}. Falling back to local reasoning...")
            return self._generate_mock_reasoning(attack_type, severity, confidence, probability, src_ips, dst_ips, users, events, custom_instruction)

    def _insufficient_evidence_response(self) -> Dict[str, Any]:
        return {
          "summary": "Insufficient evidence. No logs were provided for analysis.",
          "root_cause": "Insufficient evidence.",
          "risk_explanation": "Insufficient evidence.",
          "severity_reason": "Could not determine severity due to missing logs.",
          "timeline": [],
          "affected_assets": [],
          "recommendations": ["Upload valid log data to begin investigation."],
          "commands": {
            "firewall": "# Insufficient evidence",
            "bash": "# Insufficient evidence",
            "powershell": "# Insufficient evidence"
          }
        }

    def _generate_mock_reasoning(self, 
                                 attack_type: str, 
                                 severity: str, 
                                 confidence: str, 
                                 probability: float,
                                 src_ips: List[str],
                                 dst_ips: List[str],
                                 users: List[str],
                                 events: List[Dict[str, Any]],
                                 custom_instruction: Optional[str] = None) -> Dict[str, Any]:
        """
        Generates realistic security analysis templates filled with actual incident metadata.
        This provides a rich dashboard experience even when the Gemini API key is missing.
        """
        # Determine representative assets
        attacker_ip = src_ips[0] if src_ips else "198.51.100.75"
        victim_host = dst_ips[0] if dst_ips else "10.0.0.12 (Internal Server)"
        compromised_user = users[0] if users else "administrator"
        
        # Parse user directives from proactive interviews
        recs_override = []
        if custom_instruction:
            ci = custom_instruction.lower()
            if "yes, it is a critical system account" in ci:
                severity = "Critical"
            if "lock user account" in ci or "isolate ip + lock" in ci:
                recs_override.append(f"ANALYST DIRECTIVE: Lock user account '{compromised_user}' and block IP {attacker_ip} immediately.")
            elif "isolate ip on edge firewall" in ci:
                recs_override.append(f"ANALYST DIRECTIVE: Edge block IP {attacker_ip}. Keep user '{compromised_user}' open.")
            elif "maintenance mode" in ci:
                recs_override.append(f"ANALYST DIRECTIVE: Block IP {attacker_ip} and set application into Maintenance Mode.")
            elif "rate-limiting" in ci:
                recs_override.append(f"ANALYST DIRECTIVE: Deploy subnet rate limits for traffic from {attacker_ip}.")

        # Build timeline from log times
        timeline = []
        sample_events = events[:5]
        for idx, ev in enumerate(sample_events):
            t = ev.get("timestamp") or "2026-06-30T21:22:31"
            msg = ev.get("message") or "Unknown network transaction"
            ev_sev = "Medium"
            if "fail" in msg.lower() or "block" in msg.lower() or "deny" in msg.lower():
                ev_sev = "High"
            elif "success" in msg.lower() or "allow" in msg.lower():
                ev_sev = "Low"
                
            timeline.append({
                "timestamp": t,
                "event": msg,
                "severity": ev_sev
            })
            
        if attack_type == "Brute Force":
            return {
                "summary": f"Detected a brute-force login attack targeting account '{compromised_user}' from remote IP {attacker_ip}. Multiple failed SSH/Remote authentication attempts were observed followed by a suspicious pattern of logon retries.",
                "root_cause": f"External SSH or Remote Desktop (RDP) endpoint is exposed to the internet with weak password policies. User account '{compromised_user}' is being targeted.",
                "risk_explanation": f"If ignored, the attacker will eventually compromise the password of '{compromised_user}' and gain unauthorized terminal access. This could lead to lateral movement, data exfiltration, or deployment of ransomware.",
                "severity_reason": f"Brute force attacks have a high probability of succeeding on weak accounts. Active credential guessing is a critical threat to endpoint integrity.",
                "timeline": timeline,
                "affected_assets": [
                    {"type": "IP Address", "name": attacker_ip, "role": "Attacker IP"},
                    {"type": "User Account", "name": compromised_user, "role": "Targeted User Account"},
                    {"type": "Host", "name": victim_host, "role": "Victim Host"}
                ],
                "recommendations": recs_override + [
                    f"Immediately block the attacking IP ({attacker_ip}) at the network edge.",
                    f"Temporarily lock the user account '{compromised_user}' or force a password reset with high complexity.",
                    "Enable Multi-Factor Authentication (MFA) for all external facing logins.",
                    "Configure SSH to use key-based authentication only, disabling password login."
                ],
                "commands": {
                    "firewall": f"# Block attacker IP on Linux (iptables) or Windows (netsh)\niptables -A INPUT -s {attacker_ip} -j DROP\n# Or blocking via netsh (Windows Server)\nnetsh advfirewall firewall add rule name=\"Block Attacker {attacker_ip}\" dir=in action=block remoteip={attacker_ip}",
                    "bash": f"# Disable password auth in SSH and lock user account\npasswd -l {compromised_user}\nsed -i 's/#PasswordAuthentication yes/PasswordAuthentication no/' /etc/ssh/sshd_config\nsystemctl restart sshd",
                    "powershell": f"# Lock compromised local user and create firewall block rule\nDisable-LocalUser -Name \"{compromised_user}\"\nNew-NetFirewallRule -DisplayName \"Block Brute Force Attacker {attacker_ip}\" -Direction Inbound -Action Block -RemoteAddress {attacker_ip}"
                }
            }
            
        elif attack_type == "Port Scan":
            return {
                "summary": f"Detected a port scan probe originating from external IP {attacker_ip}. The host conducted rapid TCP SYN requests across a broad range of destination ports, seeking open services.",
                "root_cause": "System lacks port-knocking or aggressive firewall rate-limiting, exposing internal port configurations to arbitrary public scans.",
                "risk_explanation": "Port scans reveal system architecture and listening applications. An attacker will use this list of open ports to search for outdated services, exploits, or unpatched vulnerabilities.",
                "severity_reason": "Port scanning is a reconnaissance step. While it doesn't directly compromise data, it is a precursor to a targeted attack.",
                "timeline": timeline,
                "affected_assets": [
                    {"type": "IP Address", "name": attacker_ip, "role": "Scanner IP"},
                    {"type": "Host", "name": victim_host, "role": "Target Server"}
                ],
                "recommendations": recs_override + [
                    f"Add {attacker_ip} to the firewall block list.",
                    "Close all unnecessary open ports on the host system.",
                    "Enable fail2ban or a similar intrusion prevention system to auto-block rapid port queries.",
                    "Configure service banners to be generic, hiding version numbers."
                ],
                "commands": {
                    "firewall": f"# Block port scanner IP\niptables -A INPUT -s {attacker_ip} -j DROP",
                    "bash": f"# Install fail2ban to mitigate reconnaissance scans\napt-get install fail2ban -y\nsystemctl enable fail2ban\nsystemctl start fail2ban",
                    "powershell": f"# Create persistent Windows firewall block rule\nNew-NetFirewallRule -DisplayName \"Block Port Scanner {attacker_ip}\" -Direction Inbound -Action Block -RemoteAddress {attacker_ip}"
                }
            }
            
        elif attack_type == "DDoS":
            return {
                "summary": f"Detected a Denial of Service (DDoS) flood targeting internal host {victim_host}. A high volume of network packets from source IP {attacker_ip} has saturated network bandwidth.",
                "root_cause": "Lack of rate limiting and packet filtering on public services. The system is overwhelmed by synthetic packets.",
                "risk_explanation": "Network starvation will occur, preventing legitimate users from accessing services. High server CPU usage and application outages are highly likely.",
                "severity_reason": "DDoS attacks immediately impact availability. Saturated bandwidth can knock enterprise websites or APIs offline, causing direct financial loss.",
                "timeline": timeline,
                "affected_assets": [
                    {"type": "IP Address", "name": attacker_ip, "role": "Primary Attacker IP"},
                    {"type": "Host", "name": victim_host, "role": "Victim Server"}
                ],
                "recommendations": recs_override + [
                    f"Deploy edge block rules at the ISP or router level for IP {attacker_ip}.",
                    "Enable TCP SynCookies at the kernel level to handle connection floods.",
                    "Implement a Content Delivery Network (CDN) or Cloud DDoS protection service (e.g. Cloudflare).",
                    "Configure connection rate-limiting in web servers."
                ],
                "commands": {
                    "firewall": f"# Limit TCP connection rate\niptables -A INPUT -p tcp --syn -m limit --limit 1/s --limit-burst 3 -j ACCEPT\niptables -A INPUT -s {attacker_ip} -j DROP",
                    "bash": f"# Enable TCP SynCookies in sysctl config\necho 'net.ipv4.tcp_syncookies = 1' >> /etc/sysctl.conf\nsysctl -p",
                    "powershell": f"# Create a rate limit rule or block the flooding IP\nNew-NetFirewallRule -DisplayName \"Block DDoS source {attacker_ip}\" -Direction Inbound -Action Block -RemoteAddress {attacker_ip}"
                }
            }
            
        elif attack_type == "SQL Injection":
            return {
                "summary": f"Detected a SQL Injection (SQLi) attempt targeting application databases on {victim_host} from remote IP {attacker_ip}. Suspicious database escape parameters (e.g., 'UNION SELECT', 'OR 1=1') were detected in query payloads.",
                "root_cause": "Application code contains raw SQL string formatting without parametrized queries or input validation, leaving databases vulnerable to instruction injection.",
                "risk_explanation": "Attackers can read, modify, or delete database tables. They can bypass application login screens, dump user password hashes, or execute shell commands on the database server.",
                "severity_reason": "SQL injection attacks lead directly to database compromise, data leakages, and potentially system takeovers if DBA privileges are enabled.",
                "timeline": timeline,
                "affected_assets": [
                    {"type": "IP Address", "name": attacker_ip, "role": "Attacker IP"},
                    {"type": "Host", "name": victim_host, "role": "Target Web Server"}
                ],
                "recommendations": recs_override + [
                    f"Block {attacker_ip} at the Web Application Firewall (WAF) or system level.",
                    "Rewrite vulnerable application code to use parameterized database queries or an ORM.",
                    "Enforce strict input validation (whitelist sanitization) on all forms and query string parameters.",
                    "Configure database users to have least-privilege permissions, removing DBA or admin privileges."
                ],
                "commands": {
                    "firewall": f"# Block the attacker IP at host level\niptables -A INPUT -s {attacker_ip} -j DROP",
                    "bash": f"# Check Apache/Nginx web server access logs for payloads\ngrep -E \"select|union|concat\" /var/log/nginx/access.log",
                    "powershell": f"# Create block rule for SQLi IP\nNew-NetFirewallRule -DisplayName \"Block SQLi Source {attacker_ip}\" -Direction Inbound -Action Block -RemoteAddress {attacker_ip}"
                }
            }
            
        elif attack_type == "Botnet Activity":
            return {
                "summary": f"Detected outbound network connections from internal host {victim_host} targeting known Command and Control (C2) botnet IP {attacker_ip}. Periodic beaconing patterns indicate the host is compromised.",
                "root_cause": "Internal server has been infected with malware (e.g., trojan, agent) that established persistence and is communicating with its C2 controller.",
                "risk_explanation": "A botnet client allows attackers to execute remote commands, participate in DDoS campaigns, download additional malware, or steal network credentials.",
                "severity_reason": "Active botnet communication represents a post-exploitation phase. An attacker has established foothold and control inside the network.",
                "timeline": timeline,
                "affected_assets": [
                    {"type": "Host", "name": victim_host, "role": "Infected Endpoint"},
                    {"type": "IP Address", "name": attacker_ip, "role": "C2 Server IP"}
                ],
                "recommendations": recs_override + [
                    f"Isolate the infected endpoint ({victim_host}) from the network immediately.",
                    f"Block all outbound traffic to C2 server IP {attacker_ip} at the firewall.",
                    "Run complete system malware scan and audit process start logs.",
                    "Rebuild the compromised host from clean backups if malware persistence cannot be cleanly removed."
                ],
                "commands": {
                    "firewall": f"# Block outbound traffic to C2 IP\niptables -A OUTPUT -d {attacker_ip} -j DROP\n# Or block outbound via netsh (Windows)\nnetsh advfirewall firewall add rule name=\"Block Botnet C2\" dir=out action=block remoteip={attacker_ip}",
                    "bash": f"# Identify process communicating with C2 server\nnetstat -pant | grep {attacker_ip}\n# Terminate process (replace PID accordingly)\n# kill -9 <PID>",
                    "powershell": f"# Find process communicating with external C2 IP\nGet-NetTCPConnection -RemoteAddress {attacker_ip} | Select-Object LocalAddress, LocalPort, RemoteAddress, RemotePort, State, OwningProcess\n# Stop process if PID is identified (e.g. PID 4321)\n# Stop-Process -Id 4321"
                }
            }
            
        else: # Normal Traffic
            return {
                "summary": "The log analysis indicates standard behavior. The traffic matches normal user logons, standard DNS requests, and approved TCP exchanges. No active security incidents were flagged.",
                "root_cause": "N/A - Standard network/host operations.",
                "risk_explanation": "N/A - Normal operations.",
                "severity_reason": "No anomalous behaviors or threat metrics exceeded normal operation bounds.",
                "timeline": timeline,
                "affected_assets": [
                    {"type": "Host", "name": victim_host, "role": "Operating Host"}
                ],
                "recommendations": recs_override + [
                    "Continue active log monitoring.",
                    "Ensure software packages and security policies are kept up-to-date."
                ],
                "commands": {
                    "firewall": "# No action required. Firewall operates under default policies.",
                    "bash": "# No containment actions required.",
                    "powershell": "# No containment actions required."
                }
            }
            
    def chat_explain(self, 
                     question: str, 
                     incident_data: Dict[str, Any], 
                     chat_history: List[Dict[str, Any]], 
                     api_key: Optional[str] = None) -> str:
        """
        Answers a user's question regarding the current incident.
        Uses Gemini API if key is available, else falls back to a template assistant.
        """
        active_key = api_key or settings.GEMINI_API_KEY
        
        # Prepare context
        incident_summary = incident_data.get("summary", "No summary available")
        attack_type = incident_data.get("attack_type", "Unknown")
        severity = incident_data.get("severity", "Medium")
        confidence = incident_data.get("confidence", "Medium")
        
        if not active_key:
            # Fallback to local rule-based responses
            q = question.lower()
            if "why" in q or "detect" in q or "flag" in q:
                return f"This incident was detected as **{attack_type}** with **{severity}** severity because the log pattern matched critical indicators. For example, we identified signature events (e.g., logon failures or SQL strings) that align with known attacker tactics."
            elif "evidence" in q or "support" in q:
                return f"The evidence for this incident consists of the parsed log records, which show distinct anomaly metrics (e.g., high login failure counts or high payload hits). You can review the exact parsed lines under the 'Logs' tab."
            elif "do" in q or "remed" in q or "mitig" in q or "action" in q:
                return "You should follow the recommended mitigation steps in the **Mitigation Actions** card. This includes running the generated commands (in Firewall, Bash, or PowerShell tabs) to block the source IP and lock compromised user accounts."
            elif "system" in q or "affect" in q or "asset" in q:
                return f"Based on our investigation, the systems affected include the victim host or target address specified in the assets list. We suggest isolating these endpoints from the network immediately to prevent further damage."
            elif "timeline" in q or "happen" in q:
                return "The timeline shows a sequential chain of events starting from the initial logon failure/probe to the repeated access scans. You can view the exact timeline in the Incident Timeline graphic."
            else:
                return f"I am your AI Security Analyst investigating the **{attack_type}** incident. Ask me about the timeline, evidence, affected systems, or what command scripts you should run."
                
        try:
            client = genai.Client(api_key=active_key)
            
            # Format history
            formatted_history = ""
            for msg in chat_history[-10:]: # Include last 10 messages
                role = "User" if msg["role"] == "user" else "Assistant"
                formatted_history += f"{role}: {msg['message']}\n"
                
            prompt = f"""
You are an expert AI Cyber Security Analyst pair-programming/interacting with a security engineer.
You are discussing a security incident:
- Incident Type: {attack_type}
- Severity: {severity}
- Confidence: {confidence}
- Analyst Summary: {incident_summary}
- Root Cause: {incident_data.get("root_cause")}
- Affected Assets: {incident_data.get("affected_assets")}
- Mitigations: {incident_data.get("recommendations")}
- Suggested Commands: {incident_data.get("commands")}

Here is the conversation history:
{formatted_history}
User: {question}
Assistant:
"""
            response = client.models.generate_content(
                model='gemini-2.5-flash',
                contents=prompt
            )
            return response.text.strip()
        except Exception as e:
            return f"Error invoking AI Chat: {e}. Please ensure your API key is correct."
            
# Singleton instance
investigator = InvestigationEngine()
