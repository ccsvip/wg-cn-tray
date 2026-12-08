"""Strip WireGuard secrets before anything is logged or shown."""

from __future__ import annotations

import logging
import re

_SECRET_LINE = re.compile(
    r"(?im)^([ \t]*(?:PrivateKey|PresharedKey)[ \t]*=[ \t]*)(\S.*?)\s*$"
)
_INLINE = re.compile(r"(?i)(PrivateKey|PresharedKey)(\s*=\s*)(\S+)")


def redact_text(text: str) -> str:
    redacted = _SECRET_LINE.sub(r"\1<redacted>", text)
    return _INLINE.sub(r"\1\2<redacted>", redacted)


class RedactFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        if isinstance(record.msg, str):
            record.msg = redact_text(record.msg)
        if record.args:
            record.args = tuple(
                redact_text(item) if isinstance(item, str) else item
                for item in record.args
            )
        return True


def setup_logging(path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    handler = logging.FileHandler(path, encoding="utf-8")
    handler.addFilter(RedactFilter())
    root = logging.getLogger()
    root.setLevel(logging.INFO)
    if not any(isinstance(existing, logging.FileHandler) and existing.baseFilename == handler.baseFilename for existing in root.handlers):
        root.addHandler(handler)
        root.addFilter(RedactFilter())
    if root.handlers:
        for existing in root.handlers:
            existing.setFormatter(
                logging.Formatter("%(asctime)s %(levelname)s %(name)s %(message)s")
            )
