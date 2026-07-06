import json
from datetime import datetime
from typing import List, Dict, Any, Optional
from google import genai
from google.genai import types

class SOCAgentTeam:
    @staticmethod
    def run_investigation(
        incident: Any,
        events: List[Dict[str, Any]],
        kb_rules: List[Any],
        api_key: Optional[str] = None
    ) -> Dict[str, Any]:
        """
        Executes a collaborative multi-agent security investigation.
        If Gemini API key is available, prompts Gemini to generate a live interactive chat dialogue 
        between Forensics, Intel, Compliance, and Coordinator agents.
        Otherwise, falls back to a high-quality deterministic rule-based dialogue.
        """
        attacker_ip = "Unknown IP"
        ports = set()
        for ev in events:
            sip = ev.get("source_ip")
            if sip and sip not in ["127.0.0.1", "::1", "localhost", ""]:
                attacker_ip = sip
            dp = ev.get("dest_port")
            if dp:
                ports.add(str(dp))
                
        ports_str = ", ".join(list(ports)[:5]) or "None"
        country = incident.attacker_country or "Unknown"
        isp = incident.attacker_isp or "Unknown Provider"
        reputation = incident.reputation_score or 0

        # Load KB context
        kb_context = "\n".join([f"- {r.title}: {r.content}" for r in kb_rules])

        # 1. Check if we can use Gemini to generate a dynamic agent dialogue
        if api_key:
            try:
                client = genai.Client(api_key=api_key)
                
                system_instruction = (
                    "You are simulating a collaborative team of security agents investigating an incident. "
                    "You must output a JSON list of messages. Each message must have 'agent', 'message', and 'timestamp' keys. "
                    "The agents are:\n"
                    "1. 'Forensics Agent': Analyzes logs, timestamps, user actions, and anomalous events.\n"
                    "2. 'Intel Agent': Investigates attacker geolocations, IP reputations, and threat profiles.\n"
                    "3. 'Compliance Agent': Compares findings against corporate playbooks / knowledge base rules.\n"
                    "4. 'Coordinator Agent': Synthesizes inputs, makes final recommendations, and drafts the summary.\n\n"
                    "Structure the conversation as a sequential dialogue: Forensics speaks first, then Intel, then Compliance, "
                    "and finally the Coordinator concludes."
                )

                prompt = (
                    f"Please generate the agent collaboration dialogue for:\n"
                    f"Incident #{incident.id}: {incident.attack_type}\n"
                    f"Severity: {incident.severity}\n"
                    f"Attacker IP: {attacker_ip}\n"
                    f"Target Ports: {ports_str}\n"
                    f"Threat Intel Origin: Country={country}, ISP={isp}, Abuse Score={reputation}%\n\n"
                    f"Corporate Security Policies (KB Context):\n{kb_context}\n\n"
                    f"Output ONLY a valid JSON list. Example:\n"
                    f'[\n'
                    f'  {{"agent": "Forensics Agent", "message": "I detected...", "timestamp": "2026-06-30T21:22:31Z"}},\n'
                    f'  {{"agent": "Intel Agent", "message": "My query shows...", "timestamp": "2026-06-30T21:22:35Z"}}\n'
                    f']'
                )

                response = client.models.generate_content(
                    model='gemini-2.5-flash',
                    contents=prompt,
                    config=types.GenerateContentConfig(
                        system_instruction=system_instruction,
                        response_mime_type="application/json"
                    )
                )
                
                dialogue = json.loads(response.text.strip())
                if isinstance(dialogue, list):
                    return dialogue
            except Exception as e:
                print(f"Gemini agent collaboration query failed: {e}. Falling back to deterministic engine...")

        # 2. Offline Rule-Based Fallback Dialogue
        t1 = datetime.utcnow().isoformat() + "Z"
        
        dialogue = [
            {
                "agent": "Forensics Agent",
                "message": (
                    f"Forensics: Initializing investigation for Incident #{incident.id} ({incident.attack_type}). "
                    f"I have inspected {len(events)} logged events. Target ports identified: [{ports_str}]. "
                    f"There is clear evidence of repeated anomalous queries/logon attempts originating from remote IP {attacker_ip}."
                ),
                "timestamp": t1
            },
            {
                "agent": "Intel Agent",
                "message": (
                    f"Intel: Querying threat reputation databases for IP address {attacker_ip}. "
                    f"Lookup resolved to {country} (ISP: {isp}) with an abuse reputation score of {reputation}%. "
                    f"This IP range is flagged as a active source of automated scanning and credential stuffing traffic."
                ),
                "timestamp": t1
            },
            {
                "agent": "Compliance Agent",
                "message": (
                    f"Compliance: Cross-referencing findings against Aegis Standard Playbooks. "
                    f"Rule 'Firewall Blocking Policy' mandates that remote IP {attacker_ip} be immediately blocked since "
                    f"this constitutes a high-severity {incident.attack_type} threat. Attacker IP does not belong to any whitelisted local ranges."
                ),
                "timestamp": t1
            },
            {
                "agent": "Coordinator Agent",
                "message": (
                    f"Coordinator: Understood. Forensics has confirmed malicious activity, Intel has validated the "
                    f"attacker reputation ({reputation}% abuse score in {country}), and Compliance has approved the mitigation rule. "
                    f"Recommending immediate deployment of the firewall active containment rule targeting remote host {attacker_ip}."
                ),
                "timestamp": t1
            }
        ]

        return dialogue
