"""Preprocess Node – Raw HTTP parsing, recursive decoding & attack surface extraction.

Responsibilities:
1. Parse the raw HTTP request **text** into a structured ``HttpRequest``.
2. Recursively decode each payload component (URL-decode, HTML-unescape, …).
3. Collect all user-controlled values (query params, body fields, header
   values, cookies) into ``normalized_payloads`` for downstream analysis.
"""

from __future__ import annotations

import json
import logging
import urllib.parse
from typing import Any

from schema.state import GraphState, HttpRequest
from utils.security import normalise_payload

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Raw HTTP request parser
# ---------------------------------------------------------------------------

def _parse_raw_http(raw_text: str) -> HttpRequest:
    """Parse a full raw HTTP request string into a structured ``HttpRequest``.

    Expected format (standard HTTP/1.1)::

        METHOD /path?query HTTP/1.1\\r\\n
        Header-Name: value\\r\\n
        ...\\r\\n
        \\r\\n
        optional body

    Also tolerates ``\\n`` only (no ``\\r``) for convenience.
    """
    # Normalise line endings
    raw_text = raw_text.replace("\r\n", "\n").strip()

    # Split head (request-line + headers) from body at the first blank line
    if "\n\n" in raw_text:
        head, body = raw_text.split("\n\n", 1)
    else:
        head, body = raw_text, None

    lines = head.split("\n")

    # --- Request line ---
    request_line = lines[0].strip()
    parts = request_line.split(None, 2)  # METHOD PATH [HTTP/x.x]
    if len(parts) < 2:
        raise ValueError(f"Malformed request line: {request_line!r}")

    method = parts[0].upper()
    path = parts[1]

    # --- Headers ---
    headers: dict[str, str] = {}
    for line in lines[1:]:
        line = line.strip()
        if not line:
            continue
        if ":" in line:
            key, value = line.split(":", 1)
            headers[key.strip()] = value.strip()

    # --- Reconstruct full URL from Host header + path ---
    host = headers.get("Host", headers.get("host", ""))
    if path.startswith("http://") or path.startswith("https://"):
        url = path  # already absolute
    elif host:
        scheme = "https" if "443" in host else "http"
        url = f"{scheme}://{host}{path}"
    else:
        url = path  # relative path only

    body_str = body.strip() if body and body.strip() else None

    return HttpRequest(method=method, url=url, headers=headers, body=body_str)


# ---------------------------------------------------------------------------
# Payload extraction helpers
# ---------------------------------------------------------------------------

def _extract_body_values(body: str, content_type: str) -> list[str]:
    """Extract individual values from common body formats."""
    values: list[str] = []
    ct = content_type.lower()

    if "application/x-www-form-urlencoded" in ct:
        parsed = urllib.parse.parse_qs(body)
        for vals in parsed.values():
            values.extend(vals)
    elif "application/json" in ct:
        try:
            obj = json.loads(body)
            _collect_json_values(obj, values)
        except (json.JSONDecodeError, TypeError):
            values.append(body)
    else:
        # Fallback: treat entire body as a single payload
        values.append(body)

    return values


def _collect_json_values(obj: Any, out: list[str]) -> None:
    """Recursively collect all string/numeric leaf values from a JSON object."""
    if isinstance(obj, dict):
        for v in obj.values():
            _collect_json_values(v, out)
    elif isinstance(obj, list):
        for item in obj:
            _collect_json_values(item, out)
    elif isinstance(obj, str):
        out.append(obj)
    elif obj is not None:
        out.append(str(obj))


# ---------------------------------------------------------------------------
# Node function
# ---------------------------------------------------------------------------

def preprocess_node(state: GraphState) -> dict[str, Any]:
    """Parse the raw HTTP text, extract and normalise all payload values.

    Reads ``raw_http_text`` from state, produces ``raw_request`` (structured)
    and ``normalized_payloads`` (decoded values for downstream analysis).
    """
    raw_text: str = state["raw_http_text"]

    # 1. Parse raw text → structured HttpRequest
    http_request = _parse_raw_http(raw_text)
    logger.info("Parsed request: %s %s", http_request.method, http_request.url)

    # 2. Extract all user-controlled payload values
    payloads: list[str] = []

    # Query-string parameters
    parsed_url = urllib.parse.urlparse(http_request.url)
    query_params = urllib.parse.parse_qs(parsed_url.query)
    for values in query_params.values():
        payloads.extend(values)

    # Header values (skip standard non-payload headers)
    _SKIP_HEADERS = {"host", "connection", "accept-encoding", "content-length"}
    for key, value in http_request.headers.items():
        if key.lower() not in _SKIP_HEADERS:
            payloads.append(value)

    # Body values (parsed by content type)
    if http_request.body:
        content_type = http_request.headers.get(
            "Content-Type", http_request.headers.get("content-type", "")
        )
        payloads.extend(_extract_body_values(http_request.body, content_type))

    # 3. Recursively decode every extracted payload
    normalized = [normalise_payload(p) for p in payloads]

    return {"raw_request": http_request, "normalized_payloads": normalized}
