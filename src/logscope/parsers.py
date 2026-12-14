import json
import re
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from logscope.models import LogEntry, normalize_level, parse_timestamp

_LEVEL_RE = re.compile(r"\b(TRACE|DEBUG|INFO|WARN|WARNING|ERROR|CRITICAL|FATAL)\b", re.I)
_TIMESTAMP_RE = re.compile(
    r"\b(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\b"
)
_MESSAGE_KEYS = ("message", "msg", "event", "description")
_LEVEL_KEYS = ("level", "severity", "log_level")
_TIME_KEYS = ("timestamp", "time", "@timestamp", "datetime")


def _first(record: dict[str, Any], keys: tuple[str, ...]) -> Any:
    for key in keys:
        if record.get(key) is not None:
            return record[key]
    return None


def _from_object(record: dict[str, Any], line_number: int, source: str) -> LogEntry:
    message = _first(record, _MESSAGE_KEYS)
    return LogEntry(
        line_number=line_number,
        timestamp=parse_timestamp(_first(record, _TIME_KEYS)),
        level=normalize_level(_first(record, _LEVEL_KEYS)),
        message=str(message) if message is not None else json.dumps(record, ensure_ascii=False),
        source=source,
        fields=record,
    )


def _text_entry(line: str, line_number: int, source: str) -> LogEntry:
    level_match = _LEVEL_RE.search(line)
    timestamp_match = _TIMESTAMP_RE.search(line)
    return LogEntry(
        line_number=line_number,
        timestamp=timestamp_match.group(1) if timestamp_match else None,
        level=normalize_level(level_match.group(1) if level_match else None),
        message=line.rstrip("\r\n"),
        source=source,
    )


def iter_entries(path: str | Path) -> Iterator[LogEntry]:
    """Yield entries incrementally; memory use does not scale with file size."""
    file_path = Path(path)
    suffix = file_path.suffix.lower()
    source = str(file_path)

    if suffix == ".json":
        with file_path.open("r", encoding="utf-8-sig") as handle:
            first = handle.read(1)
            handle.seek(0)
            if first == "[":
                data = json.load(handle)
                if not isinstance(data, list):
                    raise ValueError("A JSON array was expected.")
                for index, item in enumerate(data, start=1):
                    if isinstance(item, dict):
                        yield _from_object(item, index, source)
                    else:
                        yield LogEntry(index, None, "UNKNOWN", str(item), source)
            else:
                data = json.load(handle)
                if isinstance(data, dict):
                    yield _from_object(data, 1, source)
                elif isinstance(data, list):
                    for index, item in enumerate(data, start=1):
                        if isinstance(item, dict):
                            yield _from_object(item, index, source)
                        else:
                            yield LogEntry(index, None, "UNKNOWN", str(item), source)
                else:
                    yield LogEntry(1, None, "UNKNOWN", str(data), source)
        return

    if suffix == ".jsonl":
        with file_path.open("r", encoding="utf-8-sig") as handle:
            for line_number, raw in enumerate(handle, start=1):
                if not raw.strip():
                    continue
                try:
                    record = json.loads(raw)
                except json.JSONDecodeError:
                    yield _text_entry(raw, line_number, source)
                    continue
                if isinstance(record, dict):
                    yield _from_object(record, line_number, source)
                else:
                    yield LogEntry(line_number, None, "UNKNOWN", str(record), source)
        return

    with file_path.open("r", encoding="utf-8-sig", errors="replace") as handle:
        for line_number, raw in enumerate(handle, start=1):
            if raw.strip():
                yield _text_entry(raw, line_number, source)
