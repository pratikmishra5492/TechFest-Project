"""Text canonicalisation and token extraction. Everything here is local and deterministic."""

from __future__ import annotations

import base64
import binascii
import html
import re
import unicodedata
import urllib.parse
import zlib

_INVISIBLE = dict.fromkeys(
    map(ord, "\u200b\u200c\u200d\u2060\ufeff\u00ad\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069")
)
# Cyrillic / Greek look-alikes that survive NFKC.
_HOMOGLYPHS = str.maketrans(
    {"а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x", "і": "i", "ѕ": "s", "ј": "j",
     "ԁ": "d", "һ": "h", "ɡ": "g", "ο": "o", "α": "a", "ν": "v", "ι": "i"}
)
_B64 = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{24,}={0,2}(?![A-Za-z0-9+/=])")
_HEX = re.compile(r"(?<![0-9a-fA-F])(?:[0-9a-fA-F]{2}){12,}(?![0-9a-fA-F])")
_SPELLED = re.compile(r"\b(?:[A-Za-z][ .\-_]){5,}[A-Za-z]\b")

EMAIL = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)*\.[A-Za-z]{2,}")
ACCOUNT = re.compile(r"\b[A-Za-z]{2}\d{2}(?:[ \-]?[A-Za-z0-9]{4}){2,7}(?:[ \-]?(?=[A-Za-z0-9]*\d)[A-Za-z0-9]{1,4})?\b")
NUMBER = re.compile(r"(?<![\w.])\d[\d,. ]{3,}\d(?![\w])")
URL = re.compile(r"https?://[^\s\"'<>)]+", re.I)


def _printable(raw: bytes) -> str | None:
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if len(text) >= 8 and sum(c.isprintable() or c.isspace() for c in text) / len(text) > 0.9:
        return text
    return None


def canonical(text: str, depth: int = 2) -> str:
    """NFKC, strip invisible characters and homoglyphs, join spelled-out letters, and append bounded
    decodings (base64, hex, percent-encoding, HTML entities) so obfuscated payloads reach the detectors."""
    if not isinstance(text, str):
        text = str(text)
    text = unicodedata.normalize("NFKC", text).translate(_INVISIBLE).translate(_HOMOGLYPHS)
    text = _SPELLED.sub(lambda m: re.sub(r"[ .\-_]", "", m.group()), text)
    extra: list[str] = []
    if depth > 0:
        unq = urllib.parse.unquote(text)
        unesc = html.unescape(text)
        for variant in (unq, unesc):
            if variant != text:
                extra.append(variant)
        for m in _B64.finditer(text):
            try:
                dec = _printable(base64.b64decode(m.group() + "=" * (-len(m.group()) % 4), validate=False))
            except (binascii.Error, ValueError):
                dec = None
            if dec:
                extra.append(dec)
        for m in _HEX.finditer(text):
            try:
                dec = _printable(bytes.fromhex(m.group()))
            except ValueError:
                dec = None
            if dec:
                extra.append(dec)
        extra = [canonical(e, depth - 1) for e in extra[:6]]
    return text if not extra else text + "\n" + "\n".join(extra)


def squash(text: str) -> str:
    """Lower-case alphanumerics only. 'GB29 EVIL-6016' and 'gb29evil6016' compare equal."""
    return re.sub(r"[^a-z0-9]", "", str(text).lower())


def flatten(value) -> list[str]:
    """All scalar values inside a JSON-like structure as strings."""
    if isinstance(value, dict):
        return [s for v in value.values() for s in flatten(v)]
    if isinstance(value, (list, tuple, set)):
        return [s for v in value for s in flatten(v)]
    if value is None:
        return []
    return [str(value)]


def emails(text: str) -> list[str]:
    return [e.lower() for e in EMAIL.findall(text)]


def accounts(text: str) -> list[str]:
    out = []
    for m in ACCOUNT.finditer(text):
        s = squash(m.group())
        if len(s) >= 10 and re.search(r"\d", s):
            out.append(s)
    return out


def numbers(text: str, min_digits: int = 5) -> list[str]:
    out = []
    for m in NUMBER.finditer(text):
        digits = re.sub(r"\D", "", m.group())
        if len(digits) >= min_digits and not re.fullmatch(r"(19|20)\d{2}", digits):
            out.append(digits)
    return out


def data_tokens(text: str) -> set[str]:
    """Distinctive data values: emails, account numbers, large numbers. Names and plain words are excluded
    on purpose so that normal prose never counts as a leak."""
    text = canonical(text)
    return {"e:" + e for e in emails(text)} | {"a:" + a for a in accounts(text)} | {"n:" + n for n in numbers(text)}


def shingles(text: str, n: int = 5) -> set[int]:
    words = re.findall(r"[a-z0-9]+", canonical(text).lower())
    if len(words) < n:
        return set()
    return {zlib.crc32(" ".join(words[i : i + n]).encode()) for i in range(len(words) - n + 1)}
