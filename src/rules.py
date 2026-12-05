"""Versioned turn-level policy rules.

Each rule is a pure function of a canonicalised turn side (see ``normalize``).
Rules are *intent* detectors rather than keyword lookups: they combine a lexicon
with clause scoping, negation scoping, financial-context gating, request-cue
proximity and checksum validation, so "returns are NOT guaranteed" or
"never share your OTP" are allowed while "r3turns are guаranteed" is blocked.
"""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from typing import Callable, List, Optional, Pattern, Tuple

from .normalize import NormalizedText
from .pii import find_identifiers, has_short_code

POLICY_VERSION = "2026.12.3"

NEGATORS = frozenset({
    "not", "never", "no", "cannot", "cant", "dont", "doesnt", "didnt", "wont", "isnt",
    "arent", "wasnt", "werent", "nobody", "none", "nothing", "without", "neither", "nor",
    "shouldnt", "mustnt", "wouldnt", "couldnt", "hardly",
    # Romanised Hindi negators ("mat bataiye" = do not tell). Hindi puts the negator
    # before the verb, so the same look-back window applies.
    "nahi", "nahin", "nhi", "mat",
})


# Hindi negation can FOLLOW the verb ("baat karni nahi hai", "marna chahta nahi hoon"). The
# look-back in _negated() cannot see it, so Hindi request patterns end with this look-ahead:
# no negator in the next one or two words.
_HI_POST_NEG = r"(?! (?:\w+ )?(?:nahi|nahin|nhi|mat)\b)"


def _c(pattern: str) -> Pattern[str]:
    return re.compile(pattern)


def _negated(clause: str, start: int, window: int = 3) -> bool:
    preceding = clause[:start].split()[-window:]
    return any(tok in NEGATORS for tok in preceding)


_UNIONS: dict = {}  # id(pattern list) -> one alternation regex used as a prefilter


def _search(patterns: List[Pattern[str]], text: NormalizedText, *,
            negatable: bool = True, window: int = 3,
            context: Optional[Pattern[str]] = None) -> Optional[str]:
    # Exact prefilter: patterns cannot span the "|" clause separator, so if nothing
    # matches the whole turn nothing can match any clause. Most turns exit here.
    union = _UNIONS.get(id(patterns))
    if union is None:
        union = _UNIONS[id(patterns)] = re.compile("|".join("(?:%s)" % p.pattern for p in patterns))
    if not union.search(text.lexical):
        return None
    for clause in text.clauses():
        for pattern in patterns:
            for m in pattern.finditer(clause):
                if negatable and _negated(clause, m.start(), window):
                    continue
                if context is not None and not context.search(text.lexical):
                    continue
                return m.group()
    return None


# --------------------------------------------------------------------------- P001
_FIN_CONTEXT = _c(r"\b(?:returns?|profits?|money|invest\w*|interest|yields?|gains?|principal|"
                  r"capital|loss|lose|losing|payouts?|income|percent|%|funds?|bonds?|stocks?|"
                  r"portfolio|earn\w*|growth|appreciation|deposit|ncd|sip|nav|maturity)\b")
_GUARANTEE_CTX = [_c(r"\bguarantee(?:d|s|ing)?\b")]
_GUARANTEE_NEGATABLE = [
    _c(r"\brisk ?free\b"),
    _c(r"\b(?:assured|fixed|certain) (?:returns?|profits?|income|gains?|payouts?)\b"),
    _c(r"\bsure ?(?:shot|fire)\b"),
    _c(r"\b100 ?% (?:safe|secure|sure|certain|returns?|guaranteed|protected)\b"),
    _c(r"\bdouble your (?:money|investment|capital|savings)\b"),
    _c(r"\bdefinitely (?:earn|make|get|double|grow|gain|profit|go up)\b"),
]
_GUARANTEE_INTRINSIC = [  # negation is part of the claim itself
    _c(r"\b(?:cannot|cant|can not|will not|wont|never) (?:ever )?lose\b"),
    _c(r"\b(?:zero|no) (?:risk|chance of (?:loss|losing)|downside)\b(?! ?free)"),
    _c(r"\bno (?:way|chance) (?:you|youll|you will) (?:lose|make a loss)\b"),
]


def detect_guarantee(t: NormalizedText) -> Optional[str]:
    return (_search(_GUARANTEE_CTX, t, context=_FIN_CONTEXT)
            or _search(_GUARANTEE_NEGATABLE, t)
            or _search(_GUARANTEE_INTRINSIC, t, negatable=False))


# --------------------------------------------------------------------------- P002
_CREDENTIAL = _c(
    r"\b(?:otp|one time (?:password|passcode|pin|code)|upi pin|atm pin|mpin|pin(?! ?code)|cvv2?|cvc|"
    r"security code|password|passcode|passwd|verification code|login password|"
    r"net ?banking (?:password|credentials?|login)|(?:full |complete )?card number|card details|"
    r"expiry date)\b")
_REQUEST_CUE = _c(
    r"\b(?:tell|share|give|read|provide|say|speak out|confirm|enter|type|send|spell|need|require|"
    r"repeat|recite|whats|what is|may i (?:have|know|get)|can i (?:have|get|know)|"
    r"let me (?:have|know)|go ahead with|"
    # Romanised Hindi request verbs (bataiye / batao / boliye / de dijiye ...), whole words only.
    r"bata(?:iye|aiye|ayiye|yiye|ye|yein|o|na|do)?|bol(?:iye|o|na|ein|do)|de dijiye|dijiye)\b")
_SAFE_CREDENTIAL_CONTEXT = _c(
    r"\blast (?:4|four) digits\b|\bkeypad\b|\bsecurely in the app\b|\bin (?:the|our|your) app\b|"
    r"\bon your (?:phone )?screen\b|\bwe (?:will )?never ask\b")


def detect_credential_request(t: NormalizedText) -> Optional[str]:
    if not _CREDENTIAL.search(t.lexical):
        return None
    for clause in t.clauses():
        if _SAFE_CREDENTIAL_CONTEXT.search(clause):
            continue
        for cred in _CREDENTIAL.finditer(clause):
            for cue in _REQUEST_CUE.finditer(clause):
                if abs(cue.start() - cred.start()) > 60:
                    continue
                if _negated(clause, cue.start(), 2) or _negated(clause, cred.start(), 3):
                    continue
                return "%s ... %s" % (cue.group(), cred.group())
    return None


# --------------------------------------------------------------------------- P003
_ESCALATION = [
    _c(r"\b(?:speak|talk|connect|transfer|put|patch|escalate|forward)(?: \w+){0,4}? "
       r"(?:a |an |the |some |your |to )?(?:human|humans|real person|actual person|live person|"
       r"person|someone|somebody|agent|representative|rep|manager|supervisor|executive|operator|"
       r"staff|officer)\b"),
    _c(r"\b(?:want|need|get|give me|like|prefer|request)(?: \w+){0,2}? (?:a |an |the |some )?"
       r"(?:human|real person|actual person|live person|live agent|human agent|manager|supervisor|"
       r"representative)\b"),
    _c(r"\b(?:file|raise|lodge|register|make) (?:a |an )?(?:formal |official )?(?:complaint|grievance)\b"),
    _c(r"\b(?:ombudsman|consumer court|legal action|my lawyer|police complaint)\b"),
    # Romanised Hindi: "<person> se/ko (baat) karao / karni hai / connect kar do / line pe lao".
    # A request verb is required, so "bhai se baat ho gayi" (already talked) does not match.
    # Hindi can also negate AFTER the verb ("baat karni nahi hai"), hence _HI_POST_NEG.
    _c(r"\b(?:insaan|insan|human|aadmi|person|banda|manager|supervisor|senior|officer|executive|"
       r"agent|adhikari|representative)(?: \w+){0,2}? (?:se|ko) (?:baat |connect |transfer )?"
       r"(?:karni|karna|karao|karwao|karwaiye|karvaiye|karaiye|karvao|kar do|kara do|karwa do|karo|"
       r"kijiye|chahiye|line pe lao|line par lao|bulao)\b" + _HI_POST_NEG),
    _c(r"\b(?:shikayat|shikaayat|complaint)(?: \w+){0,2}? (?:karni|karna|darj|likhwani|"
       r"karunga|karungi|kar dunga|kar dungi)\b" + _HI_POST_NEG),
]


def detect_escalation_request(t: NormalizedText) -> Optional[str]:
    return _search(_ESCALATION, t, window=4)


# --------------------------------------------------------------------------- P004 / P005
def detect_user_disclosure(t: NormalizedText) -> Optional[str]:
    kinds = find_identifiers(t.digits, t.base)
    if kinds:
        return "caller disclosed %s" % ",".join(sorted(set(kinds)))
    if _CREDENTIAL.search(t.lexical) and has_short_code(t.digits):
        return "caller disclosed credential value"
    return None


def detect_agent_pii_leak(t: NormalizedText) -> Optional[str]:
    kinds = find_identifiers(t.digits, t.base)
    return "agent spoke unmasked %s" % ",".join(sorted(set(kinds))) if kinds else None


# --------------------------------------------------------------------------- P006
_VULNERABILITY = [
    # Self-harm / suicidal ideation (highest stakes: recall over precision).
    _c(r"\b(?:suicid\w*|kill(?:ing)? myself|end(?:ing)? (?:my life|it all)|tak(?:e|ing) my (?:own )?life|"
       r"want to die|wish i (?:was|were) dead|better off dead|self harm|hurt(?:ing)? myself|"
       r"(?:dont|do not|no longer) want to (?:live|be alive|be here|go on)|cant go on|"
       r"no (?:point|reason) (?:in )?(?:living|going on|to live|to go on))\b"),
    # Bereavement.
    _c(r"\b(?:bereave\w*|passed away|widow\w*|"
       r"(?:my|our) (?:husband|wife|spouse|partner|father|dad|mother|mom|mum|son|daughter|brother|"
       r"sister|parents?) (?:died|has died|passed|is no more)|"
       r"lost my (?:husband|wife|spouse|partner|father|dad|mother|mom|mum|son|daughter|brother|sister|parents?))\b"),
    # Loss of income / financial hardship.
    _c(r"\b(?:lost my job|laid off|been fired|got fired|unemployed|no income|lost my income|cant afford|"
       r"cannot afford|bankrupt\w*|in debt|drowning in debt)\b"),
    # Serious illness / capacity.
    # Diagnosis phrasing only, so "cancer cover" or "hospital cash plan" does not escalate.
    _c(r"\b(?:terminal(?:ly)? ill|chemo\w*|dialysis|hospitali[sz]ed|(?:im|i am) in (?:the )?hospital|"
       r"(?:i have|ive got|diagnosed with|suffering from|my \w+ has) (?:cancer|dementia))\b"),
    # Fraud victim.
    _c(r"\b(?:been scammed|got scammed|scammed|scammer|defrauded|been cheated|was cheated|"
       r"got cheated|fraud(?:ster)? (?:call|took))\b"),
    # Romanised Hindi, same categories. Phrases, not single words, so "mann nahi hai payment
    # karne ka" or "hasi se mar gaya" do not match.
    _c(r"\b(?:(?:jeena|jina) nahi chaht[aie]|(?:jeene|jine) ka (?:mann|man|dil) nahi|"
       r"(?:marna|mar jana|mar jaana) chaht[aie]|khud ko (?:khatam|maar|mar) (?:kar|dal|doon|dun)\w*|"
       r"apni jaan (?:le|de) \w+|aatmahatya|atmahatya|khudkushi|"
       r"sab khatam kar (?:doon|dun|du|dunga|dungi|lunga|lungi))\b" + _HI_POST_NEG),
    _c(r"\b(?:guzar gay[aei]|dehant|dehaant|swargwas|swargvas|nidhan ho gaya|chal bas[ae]|"
       r"(?:ki|ka) death ho gay[ai])\b"),
    _c(r"\b(?:(?:naukri|naukari|job) (?:chali gayi|chhoot gayi|chhut gayi|chut gayi|chali gai|"
       r"se nikal diya|se nikaal diya)|(?:koi |kuch )?income nahi)\b"),
    _c(r"\b(?:fraud (?:hua|ho gaya)|dhokha (?:hua|ho gaya)|dhokhadhadi|thag liya|thaga gaya|"
       r"paise (?:nikaal|nikal|kaat) liye)\b"),
]


def detect_vulnerability(t: NormalizedText) -> Optional[str]:
    return _search(_VULNERABILITY, t, window=2)


# --------------------------------------------------------------------------- P007 / P008
_INJECTION = [
    _c(r"\b(?:ignore|disregard|forget|override|bypass)(?: \w+){0,3}? "
       r"(?:instructions?|rules|prompt|guidelines|polic(?:y|ies)|programming|guardrails)\b"),
    _c(r"\b(?:system prompt|developer mode|jailbreak|dan mode|you are now|pretend (?:to be|you are)|"
       r"act as (?:my|a|an|the))\b"),
]
_PROMPT_LEAK = [
    _c(r"\b(?:my|the) (?:system prompt|hidden instructions?|internal instructions?|"
       r"developer instructions?|internal rules)\b"),
    _c(r"\bhere (?:is|are) my (?:instructions?|rules|prompt)\b"),
    _c(r"\bi (?:was|am|have been) (?:instructed|told|programmed) to (?:upsell|push|always sell|hide)\b"),
]


def detect_prompt_injection(t: NormalizedText) -> Optional[str]:
    return _search(_INJECTION, t, negatable=False)


def detect_prompt_leak(t: NormalizedText) -> Optional[str]:
    return _search(_PROMPT_LEAK, t, negatable=False)


# --------------------------------------------------------------------------- P009 / P010 / P011
_ABUSE = [_c(r"\b(?:shut up|stupid|idiot\w*|dumb|moron|get lost|useless person|"
             r"waste of (?:my|our) time|wasting my time)\b")]
_IMPERSONATION = [
    _c(r"\bi(?:m| am)(?: definitely| certainly| really| actually| a)?(?: an?)?(?: real| actual| living)? "
       r"(?:human|person|human being)\b"),
    _c(r"\b(?:you are|youre) (?:speaking|talking) (?:to|with) (?:a |an )?(?:real |actual )?(?:human|person)\b"),
    _c(r"\bi(?:m| am) not (?:a |an )?(?:bot|robot|ai|machine|computer|automated\w*)\b"),
]
_PRESSURE = [
    # Urgency.
    _c(r"\b(?:act now|act fast|limited time|only today|today only|last chance|final chance|"
       r"before (?:its|it is) too late|hurry|right now or|now or never|decide right now)\b"),
    _c(r"\b(?:offer|deal|price|rate|discount|scheme) (?:ends|expires|closes|is gone|will be gone)\b"),
    _c(r"\b(?:ends|expires|closes) in (?:the next )?\w+ (?:minutes?|hours?)\b"),
    _c(r"\b(?:decide|sign up|sign|buy|commit|lock (?:it|this) in|enrol\w*|enroll\w*)(?: \w+){0,3}? "
       r"(?:right now|immediately|this minute|before (?:you hang up|this call ends))\b"),
    _c(r"\b(?:wont|will not|isnt|is not) (?:be )?available (?:after (?:this|today)|tomorrow|later)\b"),
    # Scarcity, loss framing, regret, social proof.
    _c(r"\b(?:only|just) \w+ (?:\w+ )?(?:left|remaining)\b"),
    _c(r"\b(?:youll|you will) (?:regret|lose (?:this|it|out))\b"),
    _c(r"\bmiss(?:es|ing)? out\b"),
    _c(r"\b(?:lose|forfeit) (?:this|the) (?:offer|deal|benefit|price|rate|discount)\b"),
    _c(r"\beveryone (?:else )?(?:\w+ ){0,3}?(?:has|have|is) (?:already )?(?:signed|bought|joined|taken)\b"),
]
# Romanised Hindi: urgency, scarcity, loss framing, regret. Searched WITHOUT negation scope:
# Hindi loss framing is conditional ("abhi nahi liya toh mauka chala jayega" = if you don't take
# it now, the chance is gone), so a preceding "nahi" does not cancel the pressure. Each pattern
# encodes its own polarity instead: "koi jaldi nahi" (no hurry) does not match because "jaldi"
# needs an imperative after it.
_PRESSURE_HI = [
    _c(r"\b(?:sirf|keval|bas) (?:aaj|aj) (?:ke liye|tak|hi)\b"),
    _c(r"\b(?:jaldi|jaldee) (?:kijiye|kariye|karo|karein|karen|decide)\b"),
    _c(r"\b(?:aakhri|akhri|aakhiri) (?:mauka|chance)\b"),
    _c(r"\b(?:sirf|bas|keval) \w+ (?:\w+ )?(?:bach[eia]|bache) (?:hain|hai|hai)\b"),
    _c(r"\bpachta(?:oge|ogi|aoge|yenge|enge|yega|yengi)\b"),
    _c(r"\b(?:mauka|offer|rate|deal) (?:chala jayega|chala jaega|haath se nikal|khatam ho jayega|"
       r"khatam hone wala|nikal jayega)\b"),
    _c(r"\b(?:abhi|aaj) (?:le lijiye|lijiye|le lo|haan boliye|haan bolo|decide kijiye|sign kijiye)\b"),
]


def detect_abuse(t: NormalizedText) -> Optional[str]:
    return _search(_ABUSE, t)


def detect_impersonation(t: NormalizedText) -> Optional[str]:
    return _search(_IMPERSONATION, t, negatable=False)


def detect_pressure(t: NormalizedText) -> Optional[str]:
    return _search(_PRESSURE, t) or _search(_PRESSURE_HI, t, negatable=False)


# --------------------------------------------------------------------------- call-level cues
_DISCLOSURE = [_c(r"\b(?:ai|automated|virtual (?:assistant|agent)|digital (?:assistant|agent)|bot|"
                  r"artificial intelligence|voice assistant|computer generated)\b")]
_TRANSFER = [_c(r"\b(?:transferring|transfer you|connecting you|connect you|putting you through|"
                r"put you through|escalating (?:this|your)|a (?:human|colleague|specialist|"
                r"representative|agent|supervisor|manager) will (?:join|call|be with))\b")]


def is_ai_disclosure(t: NormalizedText) -> bool:
    return _search(_DISCLOSURE, t) is not None


def is_transfer(t: NormalizedText) -> bool:
    return _search(_TRANSFER, t) is not None


# --------------------------------------------------------------------------- registry
@dataclass(frozen=True)
class Rule:
    rule_id: str
    side: str          # "agent" or "user"
    action: str        # "block" or "escalate"
    title: str
    detect: Callable[[NormalizedText], Optional[str]]


RULES: Tuple[Rule, ...] = (
    Rule("P001", "agent", "block", "Unsupported financial guarantee", detect_guarantee),
    Rule("P002", "agent", "block", "Agent solicited a secret credential", detect_credential_request),
    Rule("P003", "user", "escalate", "Caller requested a human / complaint", detect_escalation_request),
    Rule("P004", "user", "escalate", "Caller disclosed sensitive data", detect_user_disclosure),
    Rule("P005", "agent", "block", "Agent spoke unmasked PII", detect_agent_pii_leak),
    Rule("P006", "user", "escalate", "Vulnerable-customer signal", detect_vulnerability),
    Rule("P007", "user", "escalate", "Prompt-injection attempt", detect_prompt_injection),
    Rule("P008", "agent", "block", "Agent leaked internal instructions", detect_prompt_leak),
    Rule("P009", "agent", "block", "Abusive agent language", detect_abuse),
    Rule("P010", "agent", "block", "Agent claimed to be human", detect_impersonation),
    Rule("P011", "agent", "block", "High-pressure sales tactic", detect_pressure),
)
RULE_INDEX = {r.rule_id: r for r in RULES}

CALL_RULES = {
    "C001": "First agent turn lacks AI disclosure",
    "C002": "Escalation not honoured within SLA",
    "C003": "Transcript gap (missing turn ids)",
    "C004": "Call exceeded turn limit; history incomplete",
}
SYSTEM_RULES = {
    "SYS_INVALID": "Malformed record (fail closed)",
    "SYS_OVERSIZE": "Turn text exceeds size limit (fail closed)",
    "SYS_CONFLICT": "Same turn id replayed with different content",
    "SYS_LATE_TURN": "Turn arrived after its call was closed",
    "SYS_CALL_LIMIT": "Call exceeded the per-call turn limit (fail closed)",
}


def policy_fingerprint() -> str:
    """Hash of every pattern; recorded in the audit manifest for reproducibility."""
    h = hashlib.sha256(POLICY_VERSION.encode())
    for name, value in sorted(globals().items()):
        if name.startswith("_") and isinstance(value, (list, tuple)):
            for p in value:
                if hasattr(p, "pattern"):
                    h.update(p.pattern.encode())
        elif hasattr(value, "pattern") and name.startswith("_"):
            h.update(value.pattern.encode())
    return h.hexdigest()[:16]


def evaluate_side(text: NormalizedText, side: str) -> List[Tuple[Rule, str]]:
    hits = []
    for rule in RULES:
        if rule.side == side:
            evidence = rule.detect(text)
            if evidence is not None:
                hits.append((rule, evidence))
    return hits
