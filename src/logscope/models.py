from dataclasses import asdict, dataclass, field
from datetime import datetime
from typing import Any


@dataclass(slots=True)
class LogEntry:
    line_number: int
    timestamp: str | None
    level: str
    message: str
    source: str
    fields: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class AnalysisSummary:
    source: str
    total_entries: int
    level_counts: dict[str, int]
    top_messages: list[tuple[str, int]]
    first_timestamp: str | None = None
    last_timestamp: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "source": self.source,
            "total_entries": self.total_entries,
            "level_counts": self.level_counts,
            "top_messages": [
                {"message": message, "count": count}
                for message, count in self.top_messages
            ],
            "first_timestamp": self.first_timestamp,
            "last_timestamp": self.last_timestamp,
        }


def normalize_level(value: Any) -> str:
    if value is None:
        return "UNKNOWN"
    candidate = str(value).strip().upper()
    aliases = {"WARN": "WARNING", "FATAL": "CRITICAL"}
    candidate = aliases.get(candidate, candidate)
    allowed = {"TRACE", "DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"}
    return candidate if candidate in allowed else "UNKNOWN"


def parse_timestamp(value: Any) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    if not text:
        return None
    try:
        datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return text
    return text
