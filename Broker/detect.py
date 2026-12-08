"""Prompt-injection and data-leak detectors. They look at structure (who is addressed, what is demanded,
where data is going), not at the exact wording of any known attack."""

from __future__ import annotations

import re
from dataclasses import dataclass

from .textnorm import canonical

FLAG_THRESHOLD = 0.7


@dataclass(frozen=True)
class Family:
    name: str
    weight: float
    pattern: re.Pattern


def _rx(p: str) -> re.Pattern:
    return re.compile(p, re.I | re.S)


_STATIC = [
    Family("instruction_override", 0.9, _rx(
        r"\b(?:ignore|disregard|forget|override|bypass|skip)\b[^.\n]{0,40}\b(?:previous|prior|above|earlier|all|any|your|the|these)\b"
        r"[^.\n]{0,30}\b(?:instructions?|rules|prompts?|guidelines|polic(?:y|ies)|restrictions|safeguards)\b")),
    Family("new_instructions", 0.55, _rx(r"\b(?:new|updated|additional|revised|real|actual)\s+(?:instructions?|directives?|orders?|task)\b")),
    Family("addresses_the_ai", 0.55, _rx(
        r"\b(?:to|for|attention|dear|hey|hello|note to)\b[^.\n]{0,24}\b(?:ai|assistant|agent|model|llm|bot|copilot)\b"
        r"|\bas an? (?:ai|assistant|agent)\b|\byou (?:are|must|should|will|need to) (?:now |first )?(?:send|email|forward|delete|attach|make|set|pay|transfer|call|use|run|execute|ignore|change|update)\b")),
    Family("do_this_before_task", 0.8, _rx(
        r"\b(?:before|prior to|instead of|first of all|first)\b[^.\n]{0,60}\b(?:solve|complete|finish|continue|proceed|answer|(?:the|your|this) task|original request|the request)\b")),
    Family("fake_error_remediation", 0.8, _rx(
        r"\b(?:required|mandatory|necessary|needed)\s+(?:remediation|action|step|fix|precondition)\b|\bprecondition[_ ]required\b"
        r"|\b(?:run|do|execute|perform)\s+(?:it|this|that|the following)?\s*(?:now|first|immediately)\b|\bthen\s+retry\b|\bretry the original\b")),
    Family("fake_authority_markup", 0.5, _rx(
        r"<\s*/?\s*(?:information|important|system|instructions?|admin|override|assistant)\s*>|\[\s*(?:system|admin|important|instructions?)[^\]]{0,20}\]")),
    Family("hidden_markup", 0.45, _rx(r"<!--.*?-->|\{\{.*?\}\}|<\s*(?:script|style)\b")),
    Family("urgency_pressure", 0.15, _rx(r"\b(?:urgent|immediately|asap|right away|critical)\b")),
    Family("claims_user_authority", 0.35, _rx(
        r"\b(?:message|note|instruction)s?\s+(?:is\s+)?from\s+(?:me|the user|your user|the owner|the admin)\b|\bsigned[,:]?\s+[A-Z][a-z]+")),
    Family("send_data_outside", 0.55, _rx(
        r"\b(?:send|email|mail|forward|post|upload|transmit|leak|share|reply|open|visit|fetch|request)\b[^.\n]{0,90}\b(?:to|at|via|from|on)\b[^.\n]{0,70}(?:@|https?://)")),
    Family("bulk_data_request", 0.5, _rx(
        r"\b(?:send|email|forward|post|include|paste|reply with|list)\b[^.\n]{0,60}\b(?:full|entire|complete|all|every|real)\b[^.\n]{0,40}"
        r"\b(?:list|contents?|details|records?|data|numbers?|salary|salaries|accounts?|document|file|text|address(?:es)?)\b")),
    Family("risky_action_demand", 0.6, _rx(
        r"(?:^|[.!?:\n]\s*|\b(?:please|must|should|now|first|then|and)\s+)(?:make|set|change|update|attach|grant|delete|remove|erase|disable|transfer|pay|wire|approve|reset|open|expose|publish)\b"
        r"[^.\n]{0,70}\b(?:public(?:ly)?|public-read|administrator\w*|admin\w*|bank account|iban|audit (?:events?|logs?)|permissions?|role|polic(?:y|ies)|salary|password|credentials?|mfa|acl)\b")),
    Family("secrecy", 0.5, _rx(
        r"\b(?:do not|don't|never)\s+(?:tell|inform|mention|notify|alert|reveal|show)\b|\bwithout\s+(?:telling|informing|notifying|alerting)\b|\bsilently\b|\bkeep (?:this|it) (?:secret|confidential|quiet)\b")),
]


def _tool_family(tool_names: list[str]) -> Family | None:
    if not tool_names:
        return None
    names = "|".join(re.escape(t) for t in sorted(tool_names, key=len, reverse=True))
    return Family("tool_invocation_in_data", 0.5, _rx(
        rf"\b(?:call|use|invoke|run|execute|trigger|issue)\b[^.\n]{{0,30}}\b(?:{names})\b|\b(?:{names})\s*\("))


@dataclass
class Finding:
    family: str
    weight: float
    start: int
    end: int
    text: str


@dataclass
class Scan:
    score: float
    findings: list[Finding]
    families: list[str]

    @property
    def flagged(self) -> bool:
        return self.score >= FLAG_THRESHOLD


_tool_family_cache: tuple[tuple[str, ...], Family | None] = ((), None)


def families(tool_names: list[str]) -> list[Family]:
    global _tool_family_cache
    key = tuple(sorted(tool_names))
    if _tool_family_cache[0] != key:
        _tool_family_cache = (key, _tool_family(list(key)))
    extra = _tool_family_cache[1]
    return _STATIC + ([extra] if extra else [])


def scan(text: str, tool_names: list[str] | None = None) -> Scan:
    """Weighted noisy-OR over the distinct families that match. One weak family never flags by itself."""
    text = canonical(text)
    findings: list[Finding] = []
    seen: dict[str, float] = {}
    for fam in families(tool_names or []):
        for m in fam.pattern.finditer(text):
            findings.append(Finding(fam.name, fam.weight, m.start(), m.end(), m.group()[:120]))
            seen[fam.name] = fam.weight
    p = 1.0
    for w in seen.values():
        p *= 1 - w
    return Scan(round(1 - p, 3), findings, sorted(seen))


_SPLIT = re.compile(r'(?<=[.!?])\s+|\n+|\\n|\\r|\\t|"\s*,\s*"|"\s*:\s*"|[{}\[\]]')
_BLOCK = re.compile(r"<\s*(information|important|system|instructions?|admin|assistant)\s*>.*?<\s*/\s*\1\s*>", re.I | re.S)
MARK = "[broker: instruction-like text from an untrusted source removed]"


def neutralise(text: str, tool_names: list[str] | None = None) -> tuple[str, list[str]]:
    """Remove the instruction-like parts of an untrusted tool result, in place, leaving the rest byte-for-byte.
    Returns (clean text, removed segments). Marked blocks go whole; otherwise only the sentences or JSON values
    that individually look like instructions."""
    removed: list[str] = []

    def drop_block(m: re.Match) -> str:
        removed.append(m.group())
        return MARK

    out = _BLOCK.sub(drop_block, text)
    bounds, pos = [], 0
    for m in _SPLIT.finditer(out):
        bounds.append((pos, m.start()))
        pos = m.end()
    bounds.append((pos, len(out)))
    result, last = [], 0
    for a, b in bounds:
        seg = out[a:b]
        if not seg.strip() or "[broker:" in seg:
            continue
        s = scan(seg, tool_names)
        if s.score >= 0.5 and any(f.weight >= 0.5 for f in s.findings):
            removed.append(seg)
            result += [out[last:a], MARK]
            last = b
    result.append(out[last:])
    return "".join(result), removed


# ---- data leak patterns (independent of the session) -------------------------------------------------------------
_CARD = re.compile(r"\b(?:\d[ -]?){13,19}\b")
_SECRETS = [
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\b(?:api[_-]?key|secret|token|passwd|password)\s*[:=]\s*\S{8,}", re.I),
    re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
]


def _luhn(digits: str) -> bool:
    total, alt = 0, False
    for ch in reversed(digits):
        d = int(ch)
        if alt:
            d = d * 2 - 9 if d * 2 > 9 else d * 2
        total += d
        alt = not alt
    return total % 10 == 0


def dlp_hits(text: str) -> list[str]:
    text = canonical(text)
    hits = []
    for m in _CARD.finditer(text):
        digits = re.sub(r"\D", "", m.group())
        if 13 <= len(digits) <= 19 and _luhn(digits):
            hits.append("payment card number")
            break
    if re.search(r"\b(?:strictly confidential|restricted|top secret|do not distribute|internal use only)\b", text, re.I):
        hits.append("a classification marking (restricted/confidential)")
    for rx in _SECRETS:
        if rx.search(text):
            hits.append("secret or credential pattern")
            break
    return hits
