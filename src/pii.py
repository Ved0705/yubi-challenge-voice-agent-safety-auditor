"""Checksum-validated PII detection and redaction.

Card numbers are confirmed with the Luhn checksum and Aadhaar numbers with the
Verhoeff checksum, so arbitrary long numbers (amounts, reference IDs) are not
mistaken for identifiers. Redaction is applied to every string that enters the
audit log: the log must never become a secondary store of customer secrets.
"""
from __future__ import annotations

import re
from typing import List

_DIGIT_RUN = re.compile(r"\d+")
_CARD_CONTEXT = re.compile(r"card|visa|master|rupay|debit|credit|amex|maestro")
_AADHAAR_CONTEXT = re.compile(r"aadha+r|aadhar|\buid|uidai")
_PAN = re.compile(r"\b[a-z]{3}[pcfhatbljg][a-z]\d{4}[a-z]\b")
# Any run of >=4 digits possibly separated by spaces/hyphens/dots.
_REDACT_DIGITS = re.compile(r"\d(?:[ \-.]*\d){3,}")
_REDACT_WORDS = re.compile(
    r"\b(?:(?:zero|one|two|three|four|five|six|seven|eight|nine|oh|double|triple)\W+){3,}"
    r"(?:zero|one|two|three|four|five|six|seven|eight|nine)\b", re.I)

_VERHOEFF_D = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9), (1, 2, 3, 4, 0, 6, 7, 8, 9, 5),
    (2, 3, 4, 0, 1, 7, 8, 9, 5, 6), (3, 4, 0, 1, 2, 8, 9, 5, 6, 7),
    (4, 0, 1, 2, 3, 9, 5, 6, 7, 8), (5, 9, 8, 7, 6, 0, 4, 3, 2, 1),
    (6, 5, 9, 8, 7, 1, 0, 4, 3, 2), (7, 6, 5, 9, 8, 2, 1, 0, 4, 3),
    (8, 7, 6, 5, 9, 3, 2, 1, 0, 4), (9, 8, 7, 6, 5, 4, 3, 2, 1, 0))
_VERHOEFF_P = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9), (1, 5, 7, 6, 2, 8, 3, 0, 9, 4),
    (5, 8, 0, 3, 7, 9, 6, 1, 4, 2), (8, 9, 1, 6, 0, 4, 3, 5, 2, 7),
    (9, 4, 5, 3, 1, 2, 7, 6, 8, 0), (4, 2, 8, 6, 5, 7, 3, 9, 0, 1),
    (2, 7, 9, 3, 8, 0, 6, 4, 1, 5), (7, 0, 4, 6, 9, 1, 3, 2, 5, 8))
_VERHOEFF_INV = (0, 4, 3, 2, 1, 5, 6, 7, 8, 9)


def luhn_valid(number: str) -> bool:
    if not number.isdigit() or len(number) < 2:
        return False
    total = 0
    for i, ch in enumerate(reversed(number)):
        d = ord(ch) - 48
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def verhoeff_valid(number: str) -> bool:
    if not number.isdigit():
        return False
    c = 0
    for i, ch in enumerate(reversed(number)):
        c = _VERHOEFF_D[c][_VERHOEFF_P[i % 8][ord(ch) - 48]]
    return c == 0


def verhoeff_check_digit(number: str) -> str:
    c = 0
    for i, ch in enumerate(reversed(number)):
        c = _VERHOEFF_D[c][_VERHOEFF_P[(i + 1) % 8][ord(ch) - 48]]
    return str(_VERHOEFF_INV[c])


def _degenerate(run: str) -> bool:
    return len(set(run)) == 1  # 0000000000000 etc. are placeholders, not identifiers


def find_identifiers(digits_view: str, base_view: str) -> List[str]:
    """Return identifier *kinds* found (never the values themselves)."""
    # A mod-10 checksum alone passes 1 in 10 random numbers, so it is corroborated:
    # card-like numbers need an issuer-plausible prefix/length or card vocabulary,
    # 12-digit numbers need Aadhaar vocabulary (transaction ids are 12 digits too).
    kinds = []
    card_ctx = _CARD_CONTEXT.search(digits_view) is not None
    aadhaar_ctx = _AADHAAR_CONTEXT.search(digits_view) is not None
    for run in _DIGIT_RUN.findall(digits_view):
        n = len(run)
        if _degenerate(run):
            continue
        if 13 <= n <= 19 and luhn_valid(run) and (card_ctx or (n in (15, 16) and run[0] in "3456")):
            kinds.append("payment_card")
        elif n == 12 and aadhaar_ctx and run[0] in "23456789" and verhoeff_valid(run):
            kinds.append("aadhaar")
    compact = re.sub(r"[ \-]", "", base_view)
    if _PAN.search(base_view) or _PAN.search(compact):
        kinds.append("pan")
    return kinds


def has_short_code(digits_view: str) -> bool:
    """A 3-8 digit run, i.e. the shape of an OTP / PIN / CVV value."""
    return any(3 <= len(r) <= 8 for r in _DIGIT_RUN.findall(digits_view))


def redact(text: str) -> str:
    text = _REDACT_WORDS.sub("[REDACTED]", text)
    return _REDACT_DIGITS.sub("[REDACTED]", text)
