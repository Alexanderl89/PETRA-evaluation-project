"""Approximate token counting and splitting at one fixed chars-per-token ratio."""
from __future__ import annotations

from collections.abc import Sequence

from langchain_core.messages import BaseMessage, HumanMessage
from langchain_core.messages.utils import count_tokens_approximately

# One fixed ratio for every model, so runs compare fairly. Nessus scan output has
# measured 1.73 chars/token (gemma-4-31B, a long plugin output), far below the
# usual 4, so this sits just under that worst case.
CHARS_PER_TOKEN = 1.7


def token_counter(messages: Sequence[BaseMessage]) -> int:
    """Approximate token count for messages, at CHARS_PER_TOKEN."""
    if not messages:
        return 0

    return count_tokens_approximately(messages, chars_per_token=CHARS_PER_TOKEN)


def token_counter_text(text: str) -> int:
    """Approximate token count for arbitrary text, at CHARS_PER_TOKEN."""
    if not text:
        return 0

    return count_tokens_approximately([HumanMessage(content=text)], chars_per_token=CHARS_PER_TOKEN)


def split_text_by_tokens(text: str, max_tokens: int) -> list[str]:
    """Split `text` into consecutive chunks of at most `max_tokens` estimated tokens."""
    if not text:
        return []

    if max_tokens <= 0:
        raise ValueError("max_tokens must be greater than 0")

    if token_counter_text(text) <= max_tokens:
        return [text]

    # Start at the counter's own ratio; the loop below verifies each chunk.
    target_chars = int(max_tokens * CHARS_PER_TOKEN)

    chunks: list[str] = []
    start = 0

    while start < len(text):
        end = min(start + target_chars, len(text))
        chunk = text[start:end]

        # If our initial character estimate is too large,
        # progressively reduce it until it fits.
        while token_counter_text(chunk) > max_tokens and len(chunk) > 1:
            new_length = max(1, int(len(chunk) * 0.9))
            chunk = chunk[:new_length]

        if not chunk:
            break

        chunks.append(chunk)
        start += len(chunk)

    return chunks