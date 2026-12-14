import json

from logscope.parsers import iter_entries


def test_text_parser_detects_level_and_timestamp(tmp_path):
    path = tmp_path / "app.log"
    path.write_text(
        "2026-01-02 03:04:05 ERROR database unavailable\nplain message\n",
        encoding="utf-8",
    )
    entries = list(iter_entries(path))
    assert len(entries) == 2
    assert entries[0].level == "ERROR"
    assert entries[0].timestamp == "2026-01-02 03:04:05"
    assert entries[1].level == "UNKNOWN"


def test_jsonl_parser_preserves_extra_fields(tmp_path):
    path = tmp_path / "app.jsonl"
    record = {
        "timestamp": "2026-01-02T03:04:05Z",
        "level": "warn",
        "message": "slow",
        "host": "node-a",
    }
    path.write_text(json.dumps(record) + "\n", encoding="utf-8")
    entry = next(iter_entries(path))
    assert entry.level == "WARNING"
    assert entry.message == "slow"
    assert entry.fields["host"] == "node-a"


def test_json_array_parser(tmp_path):
    path = tmp_path / "app.json"
    records = [{"level": "ERROR", "message": "failed"}]
    path.write_text(json.dumps(records), encoding="utf-8")
    assert next(iter_entries(path)).message == "failed"


def test_jsonl_malformed_line_is_retained(tmp_path):
    path = tmp_path / "app.jsonl"
    path.write_text(
        '{"level":"INFO","message":"ok"}\nnot-json\n', encoding="utf-8"
    )
    entries = list(iter_entries(path))
    assert len(entries) == 2
    assert entries[1].message == "not-json"
