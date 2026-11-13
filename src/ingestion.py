import json
from pathlib import Path
from typing import List, Dict, Any
from pydantic import ValidationError

from src.models import LogEntry


def parse_log_raw(data: Dict[str, Any]) -> LogEntry:

    return LogEntry(**data)
def load_raw_logs(file_path: str) -> List[LogEntry]:
    path = Path(file_path)
    if not path.exists():
        raise FileNotFoundError(f"Le fichier de logs est introuvable : {file_path}")
    with open(path, "r", encoding="utf-8") as f:
        raw_data = json.load(f)

    valid_logs: List[LogEntry] = []
    for index, raw_log in enumerate(raw_data):
        try:
    
            validated_log = parse_log_raw(raw_log)
            valid_logs.append(validated_log)
        except ValidationError as e:
            print(f"[AVERTISSEMENT] Log invalide ignoré à l'index {index} : {e}")

    return valid_logs