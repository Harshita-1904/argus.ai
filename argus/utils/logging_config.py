import json
import logging
import logging.handlers
import os
import sys
import time
from datetime import datetime
from pathlib import Path

from argus.config import OUTPUT_DIR

_CONFIGURED = False

RESERVED_LOGRECORD_KEYS = frozenset({
    "name", "msg", "args", "levelname", "levelno", "pathname", "filename",
    "module", "exc_info", "exc_text", "stack_info", "lineno", "funcName",
    "created", "msecs", "relativeCreated", "thread", "threadName",
    "processName", "process", "taskName", "getMessage",
})


class JsonFormatter(logging.Formatter):
    """Emit each log record as a single JSON line."""

    def format(self, record):
        payload = {
            "timestamp": datetime.utcfromtimestamp(record.created).isoformat() + "Z",
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }

        for key, value in record.__dict__.items():
            if key not in RESERVED_LOGRECORD_KEYS and not key.startswith("_"):
                payload[key] = value

        if record.exc_info:
            payload["exception"] = self.formatException(record.exc_info)

        return json.dumps(payload, default=str)


def setup_logging(level=None):
    """Configure the 'argus' logger hierarchy.

    - Console: human-readable colored output via RichHandler.
    - File: JSON-lines to output/logs/argus_YYYYMMDD.jsonl (daily rotation, 7-day retention).

    Only the 'argus' namespace is configured so gunicorn / Flask / werkzeug
    root-level handlers are left untouched.
    """
    global _CONFIGURED
    if _CONFIGURED:
        return
    _CONFIGURED = True

    log_level = level or os.environ.get("LOG_LEVEL", "INFO").upper()
    argus_logger = logging.getLogger("argus")
    argus_logger.setLevel(log_level)
    argus_logger.propagate = False

    if not argus_logger.handlers:
        _console_handler = _build_console_handler(log_level)
        argus_logger.addHandler(_console_handler)

        file_handler = _build_file_handler(log_level)
        if file_handler:
            argus_logger.addHandler(file_handler)

    logging.getLogger("argus").debug(
        "Logging initialised: level=%s, console=enabled, file=%s",
        log_level,
        str(OUTPUT_DIR / "logs"),
    )


def _build_console_handler(level):
    try:
        from rich.logging import RichHandler
        handler = RichHandler(
            show_time=True,
            show_level=True,
            show_path=False,
            markup=True,
            rich_tracebacks=True,
            tracebacks_show_locals=False,
        )
    except ImportError:
        handler = logging.StreamHandler(sys.stderr)
        handler.setFormatter(
            logging.Formatter("%(asctime)s %(levelname)-7s %(name)s  %(message)s")
        )

    handler.setLevel(level)
    return handler


def _build_file_handler(level):
    try:
        log_dir = OUTPUT_DIR / "logs"
        log_dir.mkdir(parents=True, exist_ok=True)
    except OSError:
        return None

    handler = logging.handlers.TimedRotatingFileHandler(
        filename=str(log_dir / "argus.log"),
        when="midnight",
        backupCount=7,
        encoding="utf-8",
    )
    handler.setLevel(level)
    handler.setFormatter(JsonFormatter())
    return handler


class log_stage:
    """Context manager that logs the start/end (with duration) of a pipeline stage.

    Usage::

        with log_stage("static_analysis", sample="foo.exe"):
            run_static_analysis(...)

    Emits ``stage_start`` on entry and ``stage_end`` (with status + duration)
    on exit — success or failure.
    """

    def __init__(self, stage, **context):
        self.stage = stage
        self.context = context
        self._t0 = 0.0
        self._logger = logging.getLogger("argus.pipeline")

    def __enter__(self):
        self._t0 = time.time()
        self._logger.info(
            f"\u25b6 {self.stage} started",
            extra={"event": "stage_start", "stage": self.stage, **self.context},
        )
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        elapsed = round(time.time() - self._t0, 2)
        if exc_type is None:
            self._logger.info(
                f"\u2714 {self.stage} completed ({elapsed}s)",
                extra={
                    "event": "stage_end",
                    "stage": self.stage,
                    "status": "success",
                    "duration_seconds": elapsed,
                    **self.context,
                },
            )
        else:
            self._logger.error(
                f"\u2718 {self.stage} failed ({elapsed}s): {exc_val}",
                extra={
                    "event": "stage_end",
                    "stage": self.stage,
                    "status": "failed",
                    "duration_seconds": elapsed,
                    "error": str(exc_val),
                    "error_type": exc_type.__name__,
                    **self.context,
                },
                exc_info=(exc_type, exc_val, exc_tb),
            )
        return False
