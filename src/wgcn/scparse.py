"""Parse `sc query` output. Labels are localized; the numeric STATE is not."""

from __future__ import annotations

import re

_STATE_LINE = re.compile(r"(?:STATE|状态)\s*:\s*(\d+)", re.IGNORECASE)
_CODE_1060 = re.compile(r"\b1060\b")

_BY_NUMBER = {
    "1": "stopped",
    "2": "pending",
    "3": "pending",
    "4": "running",
    "5": "pending",
    "6": "pending",
    "7": "stopped",
}


def parse_sc_query(code: int, text: str) -> str:
    """Return missing, stopped, running, pending, or unknown."""
    blob = text or ""
    if code == 1060 or (code != 0 and _CODE_1060.search(blob)):
        return "missing"
    match = _STATE_LINE.search(blob)
    if match:
        return _BY_NUMBER.get(match.group(1), "unknown")
    upper = blob.upper()
    if "RUNNING" in upper or "正在运行" in blob:
        return "running"
    if "STOPPED" in upper or "已停止" in blob:
        return "stopped"
    if "PENDING" in upper or "挂起" in blob:
        return "pending"
    if code != 0:
        return "missing"
    return "unknown"
