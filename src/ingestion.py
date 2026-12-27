import re
from pathlib import Path
from typing import Iterator, Optional

from src.models import LogEntry
from typing import Any, Dict


def parse_log_raw(data: Dict[str, Any]) -> LogEntry:
    return LogEntry(**data)

TIMESTAMP_RE = re.compile(r"^(\w{3}\s+\d+\s+\d{2}:\d{2}:\d{2})")
FAILED_RE = re.compile(
    r"Failed\s+password\s+for\s+(?:invalid\s+user\s+)?(\S+)\s+from\s+(\S+)\s+port\s+(\d+)"
)
ACCEPTED_RE = re.compile(
    r"Accepted\s+password\s+for\s+(\S+)\s+from\s+(\S+)\s+port\s+(\d+)"
)
INVALID_RE = re.compile(r"Invalid\s+user\s+(\S+)\s+from\s+(\S+)")


def parse_line(line: str) -> Optional[LogEntry]:
    line = line.strip()
    ts = TIMESTAMP_RE.search(line)
    timestamp = ts.group(1) if ts else "inconnu"

    failed = FAILED_RE.search(line)
    if failed:
        user, ip, _port = failed.groups()
        return LogEntry(
            timestamp=timestamp,
            ip_source=ip,
            event_type="SSH_LOGIN_FAILED",
            severity_level="HIGH",
            message=line,
            user=user,
        )

    accepted = ACCEPTED_RE.search(line)
    if accepted:
        user, ip, _port = accepted.groups()
        return LogEntry(
            timestamp=timestamp,
            ip_source=ip,
            event_type="SSH_LOGIN_SUCCESS",
            severity_level="LOW",
            message=line,
            user=user,
        )
    invalid = INVALID_RE.search(line)
    if invalid:
        user, ip = invalid.groups()
        return LogEntry(
            timestamp=timestamp,
            ip_source=ip,
            event_type="SSH_INVALID_USER",
            severity_level="MEDIUM",
            message=line,
            user=user,
        )

    return None


def load_raw_logs(file_path: str) -> Iterator[LogEntry]:
    path = Path(file_path)
    if not path.exists():
        raise FileNotFoundError(f"Le fichier de logs est introuvable : {file_path}")

    with open(path, "r", encoding="utf-8", errors="replace") as f:
        for line in f:
            entry = parse_line(line)
            if entry is not None:
                yield entry