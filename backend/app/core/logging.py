"""Privacy-safe structured logging helpers.

ScamShield follows a zero-retention, privacy-first policy:
user-submitted messages, OTPs, account numbers, URLs, and API keys
must never be written to application logs.
"""

import logging
import re

_SECRET_PATTERN = re.compile(
    r"(?i)(api[_-]?key|token|secret|password|authorization)\s*[:=]\s*['\"]?[^\s'\"]+['\"]?"
)
_LONG_DIGIT_PATTERN = re.compile(r"\b\d{6,16}\b")


class PrivacyFilter(logging.Filter):
    """Best-effort log filter that masks secrets and long numeric sequences."""

    @staticmethod
    def _sanitize(text: str) -> str:
        sanitized = _SECRET_PATTERN.sub(r"\1=[REDACTED]", text)
        return _LONG_DIGIT_PATTERN.sub("[REDACTED_NUM]", sanitized)

    def filter(self, record: logging.LogRecord) -> bool:
        if isinstance(record.msg, str):
            record.msg = self._sanitize(record.msg)
        if isinstance(record.args, tuple):
            record.args = tuple(
                self._sanitize(arg) if isinstance(arg, str) else arg
                for arg in record.args
            )
        elif isinstance(record.args, dict):
            record.args = {
                k: (self._sanitize(v) if isinstance(v, str) else v)
                for k, v in record.args.items()
            }
        return True


def configure_logging(level: str = "INFO") -> None:
    """Configure root logger with privacy filtering."""
    numeric_level = getattr(logging, level.upper(), logging.INFO)
    handler = logging.StreamHandler()
    handler.setFormatter(
        logging.Formatter("%(asctime)s | %(levelname)s | %(name)s | %(message)s")
    )
    handler.addFilter(PrivacyFilter())

    root_logger = logging.getLogger("scamshield")
    root_logger.setLevel(numeric_level)
    if not root_logger.handlers:
        root_logger.addHandler(handler)
    root_logger.propagate = False


def get_logger(name: str) -> logging.Logger:
    """Return a namespaced logger under `scamshield`."""
    return logging.getLogger(f"scamshield.{name}")
