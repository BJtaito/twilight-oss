"""Shared helpers for the bug bounty HAR tools (scope, JS review, comparison).

One place for reading HAR entries and for the masking rules, so every tool
hides the same things the same way.
"""

from __future__ import annotations

import base64
import binascii
import json

from twilight.web.har import _is_sensitive_query_name as is_sensitive_query_name
from twilight.web.har import _redacted_path as redacted_path

__all__ = ["HarFormatError", "decode_response_text", "har_entries", "is_sensitive_query_name", "redacted_path", "response_text"]


class HarFormatError(ValueError):
    """A file is not a HAR export Twilight can read."""


def har_entries(raw: bytes, name: str) -> list:
    try:
        entries = json.loads(raw.decode("utf-8-sig"))["log"]["entries"]
    except (UnicodeDecodeError, json.JSONDecodeError, KeyError, TypeError) as exc:
        raise HarFormatError(f"{name} is not a HAR export.") from exc
    if not isinstance(entries, list):
        raise HarFormatError(f"{name} is not a HAR export (log.entries is not a list).")
    return entries


def response_text(content: object) -> str | None:
    """The response body as text, base64 decoded when the HAR says so, or None."""
    try:
        return decode_response_text(content)
    except HarFormatError:
        return None


def decode_response_text(content: object) -> str | None:
    """Like response_text, but a body marked base64 that does not decode is an error."""
    if not isinstance(content, dict) or not isinstance(content.get("text"), str):
        return None
    text = content["text"]
    if content.get("encoding") == "base64":
        try:
            data = base64.b64decode(text, validate=True)
        except (binascii.Error, ValueError):
            raise HarFormatError("the response body is marked base64 but does not decode") from None
        try:
            return data.decode("utf-8-sig")
        except UnicodeDecodeError:
            return data.decode("latin-1")
    return text
