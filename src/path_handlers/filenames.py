"""Turn targets and model names into safe folder names."""
import re


def to_filename(identifier: str) -> str:
    """A target's folder name: lower case, no scheme or www., dots and colons as underscores ("10.0.11.5" -> "10_0_11_5")."""
    value = identifier.strip().lower()
    if not value:
        raise ValueError("Identifier cannot be empty.")
    value = re.sub(r"(www\.|https://|http://)", "", value)
    return value.replace(".", "_").replace(":", "_")


def to_dirname(name: str) -> str:
    """A model or project folder name that keeps case and dots ("org/model:q4" -> "org__model-q4")."""
    value = name.strip().replace("/", "__")
    value = re.sub(r"[^A-Za-z0-9._-]", "-", value).lstrip(".")
    if not value or len(value) > 200:
        raise ValueError(f"Cannot build a folder name from: {name!r}")
    return value
