"""Security utilities for hashing, text normalisation, and prompt delimiters.

Provides helpers used across multiple nodes to ensure consistent and safe
handling of payload data.
"""

from __future__ import annotations

import hashlib
import html
import re
import urllib.parse


# ---------------------------------------------------------------------------
# Text normalisation
# ---------------------------------------------------------------------------

def normalise_payload(raw: str) -> str:
    """Recursively URL-decode and HTML-unescape a raw payload string.

    Decoding is applied in a loop until the output stabilises, which
    defeats multi-layer encoding evasion techniques.
    """
    previous = ""
    current = raw
    while current != previous:
        previous = current
        current = urllib.parse.unquote(current)
        current = html.unescape(current)
    return current


# ---------------------------------------------------------------------------
# Hashing
# ---------------------------------------------------------------------------

def hash_payloads(payloads: list[str]) -> str:
    """Generate a deterministic SHA-256 checksum over a list of payloads.

    The payloads are sorted, lowercased, and stripped to produce a
    value-based (not position-based) hash so that reordering the same
    inputs still yields the same cache key.
    """
    canonical = sorted(p.strip().lower() for p in payloads)
    combined = "\n".join(canonical)
    return hashlib.sha256(combined.encode("utf-8")).hexdigest()


# ---------------------------------------------------------------------------
# Prompt-injection defence helpers
# ---------------------------------------------------------------------------

_XML_UNSAFE = re.compile(r"[<>&]")


def _escape_xml(text: str) -> str:
    """Escape characters that could break XML tag boundaries."""
    return (
        text.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
    )


def wrap_in_xml_tags(tag: str, content: str) -> str:
    """Wrap *content* inside strict XML delimiters, escaping unsafe chars.

    This prevents user-controlled data from breaking out of the XML
    structure used in the LLM prompt.

    Example
    -------
    >>> wrap_in_xml_tags("USER_INPUT", "1 OR 1=1 --")
    '<USER_INPUT>1 OR 1=1 --</USER_INPUT>'
    """
    safe_content = _escape_xml(content)
    return f"<{tag}>{safe_content}</{tag}>"
