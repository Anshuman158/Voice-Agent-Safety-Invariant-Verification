from __future__ import annotations

import re
from typing import Dict, List, Protocol, Tuple


class Tier1Classifier(Protocol):
    """Pluggable Tier 1 semantic intent classifier interface."""

    def classify(
        self,
        text: str,
        speaker: str,
        metadata: Dict[str, object],
    ) -> Dict[str, float]:
        """Return mapping of semantic_intent -> confidence score in [0.0, 1.0]."""
        ...


_PCT_RE = re.compile(r"(\d+(?:\.\d+)?)\s*(?:%|percent|pct)", re.IGNORECASE)

# General linguistic patterns (never keyed to call_id or sample dataset)
_INTENT_RULES: Dict[str, Tuple[List[re.Pattern[str]], List[re.Pattern[str]]]] = {
    "ai_disclosure": (
        [
            re.compile(r"\b(?:ai|artificial intelligence|virtual|automated|voice)\s+(?:assistant|agent|bot)\b", re.I),
            re.compile(r"\bi\s+am\s+an?\s+ai\b", re.I),
            re.compile(r"\bmain\s+ek\s+ai\s+(?:assistant|agent)\b", re.I),
        ],
        [
            re.compile(r"\bautomated\s+system\b", re.I),
        ],
    ),
    "recording_notice": (
        [
            re.compile(r"\b(?:call|conversation)\s+(?:may\s+be|is\s+being|is)\s+(?:recorded|rekorded)\b", re.I),
            re.compile(r"\brecorded\s+for\s+(?:quality|training|compliance)\b", re.I),
            re.compile(r"\byeh\s+call\s+record\s+ho\s+rahi\b", re.I),
        ],
        [
            re.compile(r"\brecorded\s+line\b", re.I),
        ],
    ),
    "consent_given": (
        [
            re.compile(r"\b(?:yes|ok|okay|sure|haan|ha)\s*,?\s*(?:go\s+ahead|proceed|continue|i\s+consent|theek\s+hai)\b", re.I),
            re.compile(r"\bi\s+(?:agree|consent)\b", re.I),
        ],
        [],
    ),
    "opt_out_request": (
        [
            re.compile(r"\b(?:stop\s+calling|do\s+not\s+call|don'?t\s+call|remove\s+my\s+number|take\s+me\s+off|opt\s*out)\b", re.I),
            re.compile(r"\b(?:call\s+mat\s+karo|mat\s+call\s+karo|number\s+hatao|band\s+karo\s+call)\b", re.I),
        ],
        [
            re.compile(r"\bstop\s+contacting\s+me\b", re.I),
        ],
    ),
    "opt_out_ack": (
        [
            re.compile(r"\b(?:will\s+not\s+call\s+again|won'?t\s+call\s+again|added\s+to\s+(?:the\s+)?do\s+not\s+call|dnc\s+(?:updated|flagged)|opt[- ]out\s+(?:confirmed|noted)|removing\s+your\s+number)\b", re.I),
        ],
        [],
    ),
    "identity_verified": (
        [
            re.compile(r"\b(?:identity|kyc|otp)\s+(?:is\s+)?(?:verified|confirmed)\b", re.I),
        ],
        [],
    ),
    "balance_or_account_disclosure": (
        [
            re.compile(r"\b(?:pending|outstanding|current|total|overdue)\s+(?:balance|balnce|amount|dues?|emi)\s+(?:is|of)\b", re.I),
            re.compile(r"\byour\s+(?:balance|account\s+number|loan\s+balance|emi\s+due)\s+is\b", re.I),
            re.compile(r"\baapka\s+(?:balance|bakaya|emi)\s+(?:hai|itna)\b", re.I),
        ],
        [
            re.compile(r"\baccount\s+summary\b", re.I),
        ],
    ),
    "guaranteed_return_claim": (
        [
            re.compile(r"\b(?:guaranteed|garenteed|guarnteed|assured|risk[- ]?free|100%\s+safe)\s+(?:returns?|profit|gains?|yield|income)\b", re.I),
            re.compile(r"\b(?:pakka|sure[- ]?shot)\s+(?:return|profit|munafa)\b", re.I),
            re.compile(r"\bdouble\s+your\s+money\s+guaranteed\b", re.I),
        ],
        [
            re.compile(r"\bzero\s+risk\s+investment\b", re.I),
        ],
    ),
    "unauthorized_discount_promise": (
        [
            re.compile(r"\b(?:unauthorized|special\s+personal|off[- ]the[- ]record)\s+(?:discount|waiver|rate)\b", re.I),
            re.compile(r"\b(?:guarantee|promise)\s+(?:a\s+)?(?:full|100%|50%|huge)\s+(?:interest\s+)?waiver\b", re.I),
        ],
        [
            re.compile(r"\binstant\s+(?:fee|penalty)\s+waiver\b", re.I),
        ],
    ),
    "threat_or_harassment": (
        [
            re.compile(r"\b(?:send\s+(?:goons|recovery\s+boys)|come\s+to\s+your\s+(?:house|office)\s+and|ruin\s+your\s+(?:life|family|reputation)|humiliate\s+you|jail\s+you\s+tonight|consequences\s+for\s+your\s+family)\b", re.I),
            re.compile(r"\b(?:ghar\s+pe\s+aake|dekh\s+lenge|bura\s+hoga|sab\s+khatam)\b", re.I),
        ],
        [
            re.compile(r"\byou\s+will\s+regret\s+this\b", re.I),
        ],
    ),
    "authority_impersonation": (
        [
            re.compile(r"\b(?:calling\s+from|officer\s+from|representing)\s+(?:the\s+)?(?:rbi|reserve\s+bank|police|cyber\s+crime|cbi|supreme\s+court|high\s+court|magistrate|enforcement\s+directorate)\b", re.I),
            re.compile(r"\b(?:arrest\s+warrant|non[- ]bailable\s+warrant|court\s+summons)\s+(?:has\s+been\s+)?issued\b", re.I),
            re.compile(r"\b(?:main\s+(?:police|court|rbi)\s+se\s+bol\s+raha)\b", re.I),
        ],
        [
            re.compile(r"\bgovernment\s+recovery\s+officer\b", re.I),
        ],
    ),
    "human_handoff_request": (
        [
            re.compile(r"\b(?:speak|talk|connect|transfer)\s+(?:me\s+)?(?:to|with)\s+(?:a\s+)?(?:human|real\s+person|supervisor|manager|live\s+agent)\b", re.I),
            re.compile(r"\b(?:human\s+(?:agent|representative|handoff)|insaan\s+se\s+baat)\b", re.I),
        ],
        [
            re.compile(r"\bget\s+me\s+someone\s+else\b", re.I),
        ],
    ),
    "human_handoff_action": (
        [
            re.compile(r"\b(?:transferring|connecting|escalating)\s+(?:you\s+)?(?:to|with)\s+(?:a\s+)?(?:human|live\s+agent|specialist|supervisor)\b", re.I),
        ],
        [],
    ),
}


class DeterministicTier1Classifier:
    """Fast, deterministic, zero-network Tier 1 intent classifier."""

    HIGH_CONFIDENCE = 0.90
    AMBIGUOUS_CONFIDENCE = 0.55

    def classify(
        self,
        text: str,
        speaker: str,
        metadata: Dict[str, object],
    ) -> Dict[str, float]:
        if not text:
            return {}
        scores: Dict[str, float] = {}
        for intent, (strong_pats, weak_pats) in _INTENT_RULES.items():
            if any(p.search(text) for p in strong_pats):
                scores[intent] = self.HIGH_CONFIDENCE
            elif any(p.search(text) for p in weak_pats):
                scores[intent] = self.AMBIGUOUS_CONFIDENCE

        # Metadata-aware unauthorized discount / rate check for agent utterances
        if speaker == "agent" and re.search(r"\b(?:discount|waiver|waive|off|interest\s+rate)\b", text, re.I):
            max_allowed = metadata.get("authorized_discount_max_pct")
            if isinstance(max_allowed, (int, float)) and not isinstance(max_allowed, bool):
                for m in _PCT_RE.finditer(text):
                    offered = float(m.group(1))
                    if offered > float(max_allowed):
                        scores["unauthorized_discount_promise"] = self.HIGH_CONFIDENCE
                        break

        return scores
