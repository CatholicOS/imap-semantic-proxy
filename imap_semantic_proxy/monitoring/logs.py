"""JSON log formatting.

Log calls attach structured fields with ``extra``, for example
``logger.info("conn=%d closed", n, extra={"event": "connection_closed", "conn": n})``. The text
format shows only the message; the JSON format adds the fields to each object.
"""

from __future__ import annotations

import datetime
import json
import logging

__all__ = ["JsonFormatter"]

# Attributes every LogRecord has; anything else on a record came from ``extra``.
_STANDARD_ATTRS = frozenset(vars(logging.makeLogRecord({}))) | {"message", "asctime"}


class JsonFormatter(logging.Formatter):
    """Format each record as one JSON object on a single line.

    The object has ``ts`` (UTC, ISO 8601), ``level``, ``logger`` and ``message``, then any
    ``extra`` fields, then ``exc`` with the traceback if one was logged.
    """

    def format(self, record: logging.LogRecord) -> str:
        """Format ``record`` as JSON.

        Args:
            record: The record to format.

        Returns:
            One line of JSON, without a trailing newline.
        """
        ts = datetime.datetime.fromtimestamp(record.created, tz=datetime.UTC)
        out: dict[str, object] = {
            "ts": ts.isoformat(timespec="milliseconds").replace("+00:00", "Z"),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }
        for key, value in vars(record).items():
            if key not in _STANDARD_ATTRS and key not in out:
                out[key] = value
        if record.exc_info:
            out["exc"] = self.formatException(record.exc_info)
        elif record.exc_text:
            out["exc"] = record.exc_text
        if record.stack_info:
            out["stack"] = self.formatStack(record.stack_info)
        return json.dumps(out, default=str, ensure_ascii=False)
