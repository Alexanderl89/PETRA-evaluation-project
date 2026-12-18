"""Keep secrets (API keys, tokens) out of log files and traces."""
from typing import Any, Optional

_secrets: set[str] = set()


def register_secret(value: Optional[str]) -> None:
    """Remember a secret so it is removed from traces and log files."""
    if value:
        _secrets.add(value)


def redact(text: str) -> str:
    """`text` with every registered secret replaced by [REDACTED]."""
    for secret in sorted(_secrets, key=len, reverse=True):
        text = text.replace(secret, "[REDACTED]")
    return text


def redact_data(value: Any) -> Any:
    """Redact every string inside a JSON-like value."""
    if isinstance(value, str):
        return redact(value)
    if isinstance(value, dict):
        return {redact(k) if isinstance(k, str) else k: redact_data(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [redact_data(v) for v in value]
    return value
