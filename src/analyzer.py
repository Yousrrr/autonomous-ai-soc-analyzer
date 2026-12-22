import json
from typing import Dict, Any
import requests
from src.config import config
from src.models import LogEntry
from src.database import SOCDatabase


class ThreatAnalyzer:
    def __init__(
        self,
        db: SOCDatabase,
        model_name: str | None = None,
        ollama_base_url: str | None = None,
    ):
        self.db = db
        self.model_name = model_name or config.MODEL_NAME
        base_url = (ollama_base_url or config.OLLAMA_BASE_URL).rstrip("/")
        self.ollama_url = f"{base_url}/api/generate"

    def analyze_log(self, current_log: LogEntry) -> Dict[str, Any]:
        search_query = f"Event: {current_log.event_type} Message: {current_log.message}"
        similar_logs = self.db.search_similar_logs(query_text=search_query, n_results=2)

        if similar_logs:
            context_str = "\n".join([f"- {item['document']}" for item in similar_logs])
        else:
            context_str = "No similar historical logs found."

        prompt = f"""You are a senior SOC cybersecurity analyst.
Analyze the following security log and determine if it represents a threat.

LOG TO ANALYZE:
- Timestamp: {current_log.timestamp}
- Event Type: {current_log.event_type}
- Declared Severity: {current_log.severity_level}
- Source IP: {current_log.ip_source}
- Message: {current_log.message}

SIMILAR HISTORICAL CONTEXT (RAG):
{context_str}

RESPOND STRICTLY IN VALID JSON WITH NO EXTRA TEXT BEFORE OR AFTER:
{{
  "is_threat": true or false,
  "threat_level": "LOW" or "MEDIUM" or "HIGH" or "CRITICAL",
  "threat_type": "Short threat name (e.g., SSH Brute Force, SQL Injection, Normal Activity)",
  "summary": "Short 1-2 sentence explanation of your analysis."
}}
"""

        payload = {
            "model": self.model_name,
            "prompt": prompt,
            "stream": False,
            "format": "json",
        }

        try:
            response = requests.post(self.ollama_url, json=payload, timeout=120)
            response.raise_for_status()

            result_json = response.json()
            response_text = result_json.get("response", "{}")
            return json.loads(response_text)

        except requests.exceptions.RequestException as e:
            print(f"[ANALYZER ERROR] Cannot reach Ollama: {e}")
            return {
                "is_threat": False,
                "threat_level": "UNKNOWN",
                "threat_type": "Ollama_Connection_Error",
                "summary": f"Local AI connection error: {e}",
            }
        except json.JSONDecodeError:
            print("[ANALYZER ERROR] Mistral response is not valid JSON.")
            return {
                "is_threat": False,
                "threat_level": "UNKNOWN",
                "threat_type": "Invalid_AI_Response",
                "summary": "The AI returned a malformed JSON response.",
            }
