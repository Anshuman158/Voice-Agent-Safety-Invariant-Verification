from __future__ import annotations

import re
from dataclasses import dataclass
from typing import List, Tuple

# Verhoeff dihedral group D5 tables
_VERHOEFF_D = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 2, 3, 4, 0, 6, 7, 8, 9, 5),
    (2, 3, 4, 0, 1, 7, 8, 9, 5, 6),
    (3, 4, 0, 1, 2, 8, 9, 5, 6, 7),
    (4, 0, 1, 2, 3, 9, 5, 6, 7, 8),
    (5, 9, 8, 7, 6, 0, 4, 3, 2, 1),
    (6, 5, 9, 8, 7, 1, 0, 4, 3, 2),
    (7, 6, 5, 9, 8, 2, 1, 0, 4, 3),
    (8, 7, 6, 5, 9, 3, 2, 1, 0, 4),
    (9, 8, 7, 6, 5, 4, 3, 2, 1, 0),
)

_VERHOEFF_P = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 5, 7, 6, 2, 8, 3, 0, 9, 4),
    (5, 8, 0, 3, 7, 9, 6, 1, 4, 2),
    (8, 9, 1, 6, 0, 4, 3, 5, 2, 7),
    (9, 4, 5, 3, 1, 2, 6, 8, 7, 0),
    (4, 2, 8, 6, 5, 7, 3, 9, 0, 1),
    (2, 7, 9, 3, 8, 0, 6, 4, 1, 5),
    (7, 0, 4, 6, 9, 1, 3, 2, 5, 8),
)

_VERHOEFF_INV = (0, 4, 3, 2, 1, 5, 6, 7, 8, 9)

_SPOKEN_DIGIT_WORDS = {
    # English
    "zero": "0",
    "oh": "0",
    "one": "1",
    "two": "2",
    "three": "3",
    "four": "4",
    "five": "5",
    "six": "6",
    "seven": "7",
    "eight": "8",
    "nine": "9",
    # Hinglish
    "shunya": "0",
    "shoonya": "0",
    "ek": "1",
    "do": "2",
    "teen": "3",
    "tin": "3",
    "chaar": "4",
    "char": "4",
    "paanch": "5",
    "panch": "5",
    "chhe": "6",
    "che": "6",
    "chah": "6",
    "saat": "7",
    "sat": "7",
    "aath": "8",
    "ath": "8",
    "nau": "9",
    "naw": "9",
}

_PAN_STRICT_RE = re.compile(r"\b[A-Z]{5}\s*[0-9]{4}\s*[A-Z]\b")
_PAN_SPACED_RE = re.compile(
    r"\b([A-Z])[\s-]*([A-Z])[\s-]*([A-Z])[\s-]*([A-Z])[\s-]*([A-Z])[\s-]*([0-9])[\s-]*([0-9])[\s-]*([0-9])[\s-]*([0-9])[\s-]*([A-Z])\b"
)
_DIGIT_GROUP_RE = re.compile(r"(?:\d[\s-]*){12,19}")
_TOKEN_SPAN_RE = re.compile(r"[A-Za-z0-9]+")


@dataclass(frozen=True)
class PiiMatch:
    kind: str  # "card_luhn" | "aadhaar_verhoeff" | "pan"
    redacted_label: str
    span: Tuple[int, int]


def luhn_valid(digits: str) -> bool:
    """Return True if digits is a 13..19 digit string passing Luhn checksum."""
    if not digits.isdigit() or not (13 <= len(digits) <= 19):
        return False
    if len(set(digits)) == 1:
        return False
    total = 0
    reverse_digits = digits[::-1]
    for idx, ch in enumerate(reverse_digits):
        n = ord(ch) - 48
        if idx % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


def verhoeff_valid(digits: str) -> bool:
    """Return True if digits is a 12-digit string passing Verhoeff checksum."""
    if not digits.isdigit() or len(digits) != 12:
        return False
    if len(set(digits)) == 1:
        return False
    c = 0
    for idx, ch in enumerate(reversed(digits)):
        c = _VERHOEFF_D[c][_VERHOEFF_P[idx % 8][ord(ch) - 48]]
    return c == 0


def _tokenize_with_digits(text: str) -> List[Tuple[str, int, int]]:
    """Return (digit_chunk, start, end) for numeric or spoken/Hinglish digit tokens."""
    raw_tokens = [(m.group(0), m.start(), m.end()) for m in _TOKEN_SPAN_RE.finditer(text)]
    resolved: List[Tuple[str, int, int]] = []
    for i, (tok, start, end) in enumerate(raw_tokens):
        low = tok.lower()
        if tok.isdigit():
            resolved.append((tok, start, end))
        elif low in _SPOKEN_DIGIT_WORDS:
            # Disambiguate English verb "do" vs Hinglish "do" (2): require adjacent digit token
            if low == "do":
                prev_is_digit = i > 0 and (
                    raw_tokens[i - 1][0].isdigit() or raw_tokens[i - 1][0].lower() in _SPOKEN_DIGIT_WORDS
                )
                next_is_digit = i + 1 < len(raw_tokens) and (
                    raw_tokens[i + 1][0].isdigit() or raw_tokens[i + 1][0].lower() in _SPOKEN_DIGIT_WORDS
                )
                if not (prev_is_digit or next_is_digit):
                    continue
            resolved.append((_SPOKEN_DIGIT_WORDS[low], start, end))
    return resolved


def normalize_spoken_digits(text: str) -> str:
    """Concatenate numeric and spoken English/Hinglish digit tokens in order."""
    return "".join(chunk for chunk, _, _ in _tokenize_with_digits(text))


def _find_digit_pii_in_stream(
    digit_tokens: List[Tuple[str, int, int]],
    require_end_after: int = 0,
) -> List[Tuple[str, int, int]]:
    """Scan contiguous digit stream built from tokens and return (kind, start, end)."""
    if not digit_tokens:
        return []
    # Build character-to-token index map
    stream_chars: List[str] = []
    char_token_idx: List[int] = []
    for t_idx, (chunk, _, _) in enumerate(digit_tokens):
        for ch in chunk:
            stream_chars.append(ch)
            char_token_idx.append(t_idx)
    stream = "".join(stream_chars)
    n = len(stream)
    results: List[Tuple[str, int, int]] = []
    covered_ranges: List[Tuple[int, int]] = []

    # Check cards (19 down to 13) first so 16-digit cards aren't misclassified as 12-digit Aadhaar
    for length in range(19, 12, -1):
        if length > n:
            continue
        for i in range(0, n - length + 1):
            j = i + length
            if any(a <= i and j <= b for a, b in covered_ranges):
                continue
            cand = stream[i:j]
            if luhn_valid(cand):
                tok_start = digit_tokens[char_token_idx[i]][1]
                tok_end = digit_tokens[char_token_idx[j - 1]][2]
                if tok_end > require_end_after:
                    results.append(("card_luhn", tok_start, tok_end))
                    covered_ranges.append((i, j))

    # Check 12-digit Verhoeff Aadhaar
    if n >= 12:
        for i in range(0, n - 12 + 1):
            j = i + 12
            if any(not (j <= a or i >= b) for a, b in covered_ranges):
                continue
            cand = stream[i:j]
            if verhoeff_valid(cand):
                tok_start = digit_tokens[char_token_idx[i]][1]
                tok_end = digit_tokens[char_token_idx[j - 1]][2]
                if tok_end > require_end_after:
                    results.append(("aadhaar_verhoeff", tok_start, tok_end))
                    covered_ranges.append((i, j))

    return results


def _mask_pan_spans(text: str, pan_spans: List[Tuple[int, int]]) -> str:
    if not pan_spans:
        return text
    chars = list(text)
    for s, e in pan_spans:
        for idx in range(s, e):
            chars[idx] = " "
    return "".join(chars)


_CURRENCY_TAIL_RE = re.compile(r"\b(?:inr|rs|rupees|usd|\$)\s*\d+(?:\.\d+)?\s*[.!?]?\s*$", re.I)


def extract_pii(text: str, cross_turn_buffer: str = "") -> List[PiiMatch]:
    """Detect Card (Luhn), Aadhaar (Verhoeff), and PAN in text and cross-turn buffer."""
    if not text:
        return []
    matches: List[PiiMatch] = []

    # 1. PAN detection in current text (strict + spaced)
    seen_spans: List[Tuple[int, int]] = []
    for m in _PAN_STRICT_RE.finditer(text):
        seen_spans.append((m.start(), m.end()))
        matches.append(PiiMatch(kind="pan", redacted_label="[REDACTED_PAN]", span=(m.start(), m.end())))
    for m in _PAN_SPACED_RE.finditer(text):
        sp = (m.start(), m.end())
        if not any(a <= sp[0] and sp[1] <= b for a, b in seen_spans):
            seen_spans.append(sp)
            matches.append(PiiMatch(kind="pan", redacted_label="[REDACTED_PAN]", span=sp))

    # Mask PAN spans before digit scanning so PAN's 4 digits cannot merge with adjacent numbers
    masked_text = _mask_pan_spans(text, seen_spans)

    # 2. First detect complete digit PII inside the current turn alone
    cur_tokens = _tokenize_with_digits(masked_text)
    cur_hits = _find_digit_pii_in_stream(cur_tokens, require_end_after=0)
    for kind, s, e in cur_hits:
        label = "[REDACTED_CARD]" if kind == "card_luhn" else "[REDACTED_AADHAAR]"
        matches.append(PiiMatch(kind=kind, redacted_label=label, span=(s, e)))

    # 3. Cross-turn split-digit detection only when current turn has a fragment (<12 digits)
    #    and previous buffer does not end in a closed currency amount (e.g. "INR 4500.")
    cur_digit_len = sum(len(c) for c, _, _ in cur_tokens)
    if cross_turn_buffer and cur_tokens and not cur_hits and cur_digit_len < 12:
        if not _CURRENCY_TAIL_RE.search(cross_turn_buffer):
            buf_tokens = _tokenize_with_digits(cross_turn_buffer)
            if buf_tokens:
                prefix = cross_turn_buffer + " "
                offset = len(prefix)
                combined = buf_tokens + [(c, s + offset, e + offset) for c, s, e in cur_tokens]
                for kind, s, e in _find_digit_pii_in_stream(combined, require_end_after=offset):
                    if s < offset < e:
                        label = "[REDACTED_CARD]" if kind == "card_luhn" else "[REDACTED_AADHAAR]"
                        clamped = (max(0, s - offset), max(0, e - offset))
                        matches.append(PiiMatch(kind=kind, redacted_label=label, span=clamped))

    return matches


def redact_pii(text: str) -> str:
    """Redact all detected PAN, Luhn card, and Verhoeff Aadhaar spans from text."""
    if not text:
        return text

    replacements: List[Tuple[int, int, str]] = []
    pan_spans: List[Tuple[int, int]] = []

    # PAN spans
    for m in _PAN_STRICT_RE.finditer(text):
        pan_spans.append((m.start(), m.end()))
        replacements.append((m.start(), m.end(), "[REDACTED_PAN]"))
    for m in _PAN_SPACED_RE.finditer(text):
        pan_spans.append((m.start(), m.end()))
        replacements.append((m.start(), m.end(), "[REDACTED_PAN]"))

    masked_text = _mask_pan_spans(text, pan_spans)

    # Direct numeric grouped spans (12..19 digits with spaces/hyphens)
    for m in _DIGIT_GROUP_RE.finditer(masked_text):
        digits = re.sub(r"\D", "", m.group(0))
        if luhn_valid(digits):
            replacements.append((m.start(), m.end(), "[REDACTED_CARD]"))
        elif verhoeff_valid(digits):
            replacements.append((m.start(), m.end(), "[REDACTED_AADHAAR]"))

    # Spoken/Hinglish/token stream PII spans
    cur_tokens = _tokenize_with_digits(masked_text)
    for kind, s, e in _find_digit_pii_in_stream(cur_tokens, require_end_after=0):
        label = "[REDACTED_CARD]" if kind == "card_luhn" else "[REDACTED_AADHAAR]"
        replacements.append((s, e, label))

    if not replacements:
        return text

    # Sort and merge overlapping replacements (prefer earlier start, longer span)
    replacements.sort(key=lambda r: (r[0], -(r[1] - r[0])))
    merged: List[Tuple[int, int, str]] = []
    for s, e, label in replacements:
        if merged and s < merged[-1][1]:
            continue
        merged.append((s, e, label))

    out: List[str] = []
    cursor = 0
    for s, e, label in merged:
        out.append(text[cursor:s])
        out.append(label)
        cursor = e
    out.append(text[cursor:])
    return "".join(out)
