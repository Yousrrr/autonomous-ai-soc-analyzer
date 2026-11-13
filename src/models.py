from datetime import datetime, timezone
from typing import Optional
from pydantic import BaseModel, Field


class LogEntry(BaseModel):
    timestamp: str = Field(default_factory=lambda: datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"))
    ip_source: str
    event_type: str
    severity_level: str
    message: str
    user: Optional[str] = None


class AnalysisResult(BaseModel):
    threat_category: str
    severity_score: int = Field(..., ge=0, le=100)
    summary: str
    action_recommended: str