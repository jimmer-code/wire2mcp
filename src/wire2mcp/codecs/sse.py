from __future__ import annotations

import json
from typing import Any

from wire2mcp.ir import SseEvent


def _parse_json_data(data: str) -> Any:
    try:
        return json.loads(data)
    except (ValueError, TypeError):
        return None


def parse_sse(raw: bytes) -> tuple[SseEvent, ...]:
    """Parse a `text/event-stream` payload using the standard SSE field semantics."""

    text = raw.decode("utf-8", errors="replace")
    events: list[SseEvent] = []

    event_name: str | None = None
    data_lines: list[str] = []
    event_id: str | None = None
    retry: int | None = None
    has_fields = False

    def flush() -> None:
        nonlocal event_name, data_lines, event_id, retry, has_fields
        if not has_fields:
            return
        data = "\n".join(data_lines)
        events.append(
            SseEvent(
                event=event_name if event_name else "message",
                data=data,
                id=event_id,
                retry=retry,
                parsed_json=_parse_json_data(data) if data else None,
            )
        )
        event_name = None
        data_lines = []
        event_id = None
        retry = None
        has_fields = False

    for line in text.splitlines():
        if line == "":
            flush()
            continue
        if line.startswith(":"):
            continue
        if ":" in line:
            field, value = line.split(":", 1)
            if value.startswith(" "):
                value = value[1:]
        else:
            field, value = line, ""

        if field == "event":
            event_name = value
            has_fields = True
        elif field == "data":
            data_lines.append(value)
            has_fields = True
        elif field == "id":
            event_id = value
            has_fields = True
        elif field == "retry" and value.isdigit():
            retry = int(value)
            has_fields = True
    flush()
    return tuple(events)
