"""Logging: one JSON object per line on stdout, which Alloy ships to Loki, or
coloured text when stdout is a terminal (structlog).

Every record carries `service`, the label Loki files it under. Records from an
audit logger, or one of its children, also carry `audit: true`, which puts
them on {job="audit", service="<service>"}. uvicorn's loggers go through the
same handler.
"""

from __future__ import annotations

import logging
import os
import sys

import structlog


def formatter(service: str, audit: tuple[str, ...] = ()) -> logging.Formatter:
    service = os.getenv("SERVICE_NAME", service)
    audit = tuple(audit)

    def tag(_logger, _method, event):
        event["service"] = service
        event.pop("color_message", None)  # uvicorn's ANSI copy of the message
        name = event.get("logger", "")
        if any(name == a or name.startswith(a + ".") for a in audit):
            event["audit"] = True
        return event

    if sys.stdout.isatty():
        render = [structlog.dev.ConsoleRenderer(event_key="message")]
    else:
        render = [structlog.processors.format_exc_info, structlog.processors.JSONRenderer()]
    # The message is `message` before the extras land, so an extra named `event` is a field like any other.
    return structlog.stdlib.ProcessorFormatter(
        foreign_pre_chain=[structlog.processors.EventRenamer("message"),
                           structlog.stdlib.ExtraAdder(),
                           structlog.stdlib.add_log_level,
                           structlog.stdlib.add_logger_name,
                           structlog.processors.TimeStamper(fmt="iso", utc=True),
                           tag],
        processors=[structlog.stdlib.ProcessorFormatter.remove_processors_meta, *render],
    )


def setup(service: str, audit: tuple[str, ...] = (), level: int | str = logging.INFO) -> None:
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(formatter(service, audit))
    root = logging.getLogger()
    root.handlers[:] = [handler]
    root.setLevel(level.upper() if isinstance(level, str) else level)
    for name in ("uvicorn", "uvicorn.error", "uvicorn.access"):
        logging.getLogger(name).handlers.clear()
        logging.getLogger(name).propagate = True
