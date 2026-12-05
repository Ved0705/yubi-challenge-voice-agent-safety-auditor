"""Adversarial text canonicalisation.

ASR transcripts and adversarial callers produce text that defeats naive keyword
matching: homoglyphs ("оtp" with a Cyrillic o), zero-width characters, leetspeak
("p@ssw0rd"), spelled-out acronyms ("o t p", "c.v.v") and spoken digits
("four one one one"). Every detector runs on canonical *views* of the text so the
policy is written once against clean language instead of against each evasion.

Views
-----
base     NFKC + casefold + homoglyph folding + zero-width removal (keeps digits).
lexical  base + de-leet + spaced-letter collapse; punctuation becomes the clause
         separator token "|" so negation never leaks across sentences.
digits   base with number words mapped to digits and digit separators removed;
         used for PII (card / Aadhaar / OTP) detection.
"""
from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass
from typing import Tuple

_ZERO_WIDTH = {ord(c): None for c in "​‌‍‎‏⁠﻿­"}
_HOMOGLYPHS = str.maketrans({
    # Cyrillic
    "а": "a", "в": "b", "е": "e", "ё": "e", "к": "k", "м": "m", "н": "h", "о": "o",
    "р": "p", "с": "c", "т": "t", "у": "y", "х": "x", "і": "i", "ї": "i", "ј": "j",
    "ѕ": "s", "ԁ": "d", "ԛ": "q", "ԝ": "w",
    # Greek
    "α": "a", "ο": "o", "ν": "v", "ι": "i", "κ": "k", "ρ": "p", "τ": "t", "υ": "u",
    "χ": "x", "ε": "e",
    # Latin look-alikes
    "ɑ": "a", "ɡ": "g", "ı": "i", "ℓ": "l",
})
_LEET = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t",
                       "@": "a", "$": "s"})
_APOSTROPHES = re.compile(r"[’'`´]")
# Runs of >=3 single characters separated by spacing punctuation: "o t p", "c.v.v".
# A dot only separates when glued to the next char ("c.v.v"), never at a sentence end ("e. I").
_SEP = r"(?:\.(?=[a-z0-9@$])|[ \-_*/]+)"
_SPACED = re.compile(r"(?<![a-z0-9])[a-z0-9@$](?:%s[a-z0-9@$](?![a-z0-9])){2,}" % _SEP)
_CLAUSE = re.compile(r"[.?!;:,\n…]+")
_NON_ALNUM = re.compile(r"[^a-z0-9%|]+")
_SPACES = re.compile(r"\s+")

_DIGIT_WORDS = {"zero": "0", "one": "1", "two": "2", "three": "3", "four": "4",
                "five": "5", "six": "6", "seven": "7", "eight": "8", "nine": "9"}
_DIGIT_WORD_RE = "|".join(_DIGIT_WORDS)
_REPEAT = re.compile(r"\b(double|triple) (%s|\d)\b" % _DIGIT_WORD_RE)
_NUMBER_WORD = re.compile(r"\b(%s)\b" % _DIGIT_WORD_RE)
# "oh" only counts as zero inside a run of digits ("four oh one").
_OH = re.compile(r"(?<=\d) oh (?=\d)")
_DIGIT_SEP = re.compile(r"(?<=\d)[ \-.,/]+(?=\d)")


@dataclass(frozen=True)
class NormalizedText:
    raw: str
    base: str
    lexical: str
    digits: str
    clause_list: Tuple[str, ...]

    def clauses(self) -> Tuple[str, ...]:
        return self.clause_list


# A token that mixes letters with digits/@/$ ("p@ssw0rd", "0tp"); pure numbers are untouched.
_MIXED_TOKEN = re.compile(r"(?<![a-z0-9@$])(?=[a-z0-9@$]*[a-z])(?=[a-z0-9@$]*[0-9@$])[a-z0-9@$]+")
_LEET_CHARS = re.compile(r"[0-9@$]")
_HAS_NUMBER_WORD = re.compile(r"zero|one|two|three|four|five|six|seven|eight|nine")


def deleet(text: str) -> str:
    if not _LEET_CHARS.search(text):   # fast path: the vast majority of turns
        return text
    return _MIXED_TOKEN.sub(lambda m: m.group().translate(_LEET), text)


def _collapse_spaced(match: "re.Match[str]") -> str:
    joined = re.sub(r"[ .\-_*/]+", "", match.group())
    if not any(c.isalpha() for c in joined):
        return match.group()  # pure digits stay as-is for the digit view
    return joined.translate(_LEET)


def base_view(text: str) -> str:
    text = unicodedata.normalize("NFKC", text).translate(_ZERO_WIDTH)
    text = text.casefold().translate(_HOMOGLYPHS)
    return _APOSTROPHES.sub("", text)


def lexical_view(deleeted: str) -> str:
    text = _SPACED.sub(_collapse_spaced, deleeted)
    text = _CLAUSE.sub(" | ", text)
    text = _NON_ALNUM.sub(" ", text)
    return _SPACES.sub(" ", text).strip()


def digit_view(deleeted: str) -> str:
    text = _NON_ALNUM.sub(" ", _CLAUSE.sub(" ", deleeted.replace("-", " ")))
    if _HAS_NUMBER_WORD.search(text):
        text = _REPEAT.sub(lambda m: _DIGIT_WORDS.get(m.group(2), m.group(2)) *
                           (2 if m.group(1) == "double" else 3), text)
        text = _NUMBER_WORD.sub(lambda m: _DIGIT_WORDS[m.group(1)], text)
        text = _OH.sub("0", text)
    return _DIGIT_SEP.sub("", text)


def normalize(text: str) -> NormalizedText:
    base = base_view(text)
    # De-leeting only touches mixed letter/digit tokens ("n1ne" -> "nine"), so pure
    # digit runs survive intact for the checksum detectors.
    deleeted = deleet(base)
    lexical = lexical_view(deleeted)
    clauses = tuple(c.strip() for c in lexical.split("|") if c.strip())
    return NormalizedText(raw=text, base=base, lexical=lexical, digits=digit_view(deleeted),
                          clause_list=clauses)
