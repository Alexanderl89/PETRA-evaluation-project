from langchain.tools import tool
import json
import logging
import os
import re
import time
from pathlib import Path

import bm25s
import Stemmer

HACKTRICKS_PATH = Path(os.getenv("HACKTRICKS_PATH", "resources/hacktricks/src"))
HACKTRICKS_BASE_URL = "https://book.hacktricks.wiki"
MAX_FILE_BYTES = 1_000_000
MAX_SECTION_CHARS = 6000  # cap text indexed per section
LEAD_CHARS = 320          # length of the snippet shown per result

_HEADING_RE = re.compile(r"^#{1,6}\s+(.*)$")
_stemmer = Stemmer.Stemmer("english")
logger = logging.getLogger("APP")  # the console: the index is built once per process

# Process-lived, lazily built index: reused across calls, rebuilt in a fresh
# process (the clone is static for a run).
_index = {"built": False, "bm25": None, "records": []}


def _tokenize(texts):
    return bm25s.tokenize(texts, stopwords="en", stemmer=_stemmer, show_progress=False)


def _slug(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")


def _page_url(rel: Path) -> str:
    parts = list(rel.with_suffix("").parts)
    if parts and parts[-1].lower() == "readme":  # mdbook renders README.md as the folder index
        parts.pop()
    return f"{HACKTRICKS_BASE_URL}/{'/'.join(parts)}"


def _h1_title(text: str, rel: Path) -> str:
    for line in text.splitlines():
        if line.startswith("# "):
            return line[2:].strip()
    return rel.stem.replace("-", " ")


def _iter_sections(text: str):
    """Split a page at markdown headings. Yield (heading|None, section_text)."""
    buf, heading = [], None
    for line in text.splitlines(keepends=True):
        m = _HEADING_RE.match(line)
        if m:
            if buf:
                yield heading, "".join(buf)
            heading, buf = m.group(1).strip(), [line]
        else:
            buf.append(line)
    if buf:
        yield heading, "".join(buf)


def _build_index() -> bool:
    """Build the BM25 search index over the local HackTricks pages (once per process); False if there are none."""
    if not HACKTRICKS_PATH.is_dir():
        return False
    started = time.monotonic()
    logger.info(f"HackTricks: building the search index from {HACKTRICKS_PATH} (first search in this run)...")
    corpus, records, pages = [], [], 0
    for path in HACKTRICKS_PATH.rglob("*.md"):
        try:
            if path.stat().st_size > MAX_FILE_BYTES:
                continue
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        rel = path.relative_to(HACKTRICKS_PATH)
        title = _h1_title(text, rel)
        pages += 1
        for heading, sec_text in _iter_sections(text):
            body = sec_text[:MAX_SECTION_CHARS]
            corpus.append(f"{heading + ' ' if heading else ''}{body}")
            lead = re.sub(r"^\s*#{1,6}\s+", "", body)  # keep heading text, drop its '#' marker
            records.append({"rel": rel, "title": title, "heading": heading,
                            "lead": " ".join(lead.split())[:LEAD_CHARS]})
    if not corpus:
        return False
    bm25 = bm25s.BM25()
    bm25.index(_tokenize(corpus), show_progress=False)
    _index.update(built=True, bm25=bm25, records=records)
    logger.info(f"HackTricks: search index ready, {len(records):,} sections from {pages:,} pages "
                f"in {time.monotonic() - started:.1f} s.")
    return True


@tool
def hacktricks_search(query: str, max_results: int = 5) -> str:
    """
    Search a local copy of HackTricks for pentesting techniques/notes.

    Prefer this over web search for HackTricks lookups (service pentesting,
    privilege escalation, technique pages). Pages are split into sections at their
    headings and ranked with BM25 (stopwords removed, words stemmed), so a result
    points at the specific section that matched, with its title, book.hacktricks.wiki
    URL (anchored to the section when possible) and a snippet.

    Args:
        query (str): Free-text query, e.g. "smb relay", "kerberos delegation".
            Stopwords are dropped and words stemmed, so "delegation" matches "delegate".
        max_results (int, optional): Max sections to return, best match first. Default 5.

    Returns:
        A JSON string: {"result": [...], "count": int, "query": str} on success, or
        {"result": [], "error": str} if the local clone is missing/empty or the query
        has no searchable terms. Each result is a dict with keys: title, heading, url,
        path, snippet, score.
    """
    if not _index["built"] and not _build_index():
        return json.dumps({
            "result": [],
            "error": f"HackTricks clone not found or empty at {HACKTRICKS_PATH}. Run setup.sh.",
        })

    query_tokens = _tokenize(query)
    if not getattr(query_tokens,'vocab',None): # only stopwords / nothing searchable
        return json.dumps({"result": [], "error": "Query has no searchable terms"})

    records, bm25 = _index["records"], _index["bm25"]
    k = min(len(records), max_results)
    docs, scores = bm25.retrieve(query_tokens, corpus=records, k=k, show_progress=False)

    result = []
    for rec, score in zip(docs[0], scores[0]):
        if score <= 0:  # bm25s pads the k slots with 0-score misses
            continue
        url = _page_url(rec["rel"])
        if rec["heading"] and (anchor := _slug(rec["heading"])):
            url = f"{url}#{anchor}"
        result.append({
            "title": rec["title"],
            "heading": rec["heading"] or "",
            "url": url,
            "path": str(rec["rel"]),
            "snippet": rec["lead"],
            "score": round(float(score), 3),
        })

    return json.dumps({"result": result, "count": len(result), "query": query})
