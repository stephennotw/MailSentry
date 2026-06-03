"""Detect urgency/social engineering language patterns — keyword-based, no AI."""

import re


URGENCY_PATTERNS = [
    {"pattern": r"\bact now\b", "weight": 3, "category": "urgency"},
    {"pattern": r"\bimmediate(ly)?\b", "weight": 2, "category": "urgency"},
    {"pattern": r"\burgent(ly)?\b", "weight": 3, "category": "urgency"},
    {"pattern": r"\bexpir(e|es|ed|ing)\b", "weight": 2, "category": "urgency"},
    {"pattern": r"\bsuspend(ed)?\b", "weight": 3, "category": "threat"},
    {"pattern": r"\bverif(y|ication)\b", "weight": 2, "category": "action"},
    {"pattern": r"\bconfirm your\b", "weight": 2, "category": "action"},
    {"pattern": r"\bupdate your (account|password|information|details)\b", "weight": 3, "category": "action"},
    {"pattern": r"\bunusual (activity|login|sign[- ]?in)\b", "weight": 3, "category": "threat"},
    {"pattern": r"\bunauthorized (access|transaction|activity)\b", "weight": 3, "category": "threat"},
    {"pattern": r"\byour account (has been|was|will be)\b", "weight": 2, "category": "threat"},
    {"pattern": r"\bsecurity (alert|notice|warning)\b", "weight": 2, "category": "threat"},
    {"pattern": r"\bfailure to (comply|respond|verify)\b", "weight": 3, "category": "threat"},
    {"pattern": r"\blimited time\b", "weight": 2, "category": "urgency"},
    {"pattern": r"\bwithin (24|48) hours\b", "weight": 3, "category": "urgency"},
    {"pattern": r"\bclick (here|below|the link)\b", "weight": 2, "category": "action"},
    {"pattern": r"\b(reset|change) your password\b", "weight": 2, "category": "action"},
    {"pattern": r"\bwin(ner)?\b.*\b(prize|reward|gift)\b", "weight": 3, "category": "lure"},
    {"pattern": r"\bfree\b.*\b(gift|trial|offer)\b", "weight": 2, "category": "lure"},
    {"pattern": r"\bcongratulations\b", "weight": 2, "category": "lure"},
    {"pattern": r"\binheritance\b", "weight": 3, "category": "scam"},
    {"pattern": r"\blottery\b", "weight": 3, "category": "scam"},
    {"pattern": r"\bbeneficiary\b", "weight": 3, "category": "scam"},
    {"pattern": r"\bdo not (ignore|disregard)\b", "weight": 2, "category": "pressure"},
    {"pattern": r"\blast (chance|warning|notice)\b", "weight": 3, "category": "pressure"},
    {"pattern": r"\bpenalt(y|ies)\b", "weight": 2, "category": "threat"},
    {"pattern": r"\blegal action\b", "weight": 3, "category": "threat"},
    {"pattern": r"\bsocial security\b", "weight": 3, "category": "pii_request"},
    {"pattern": r"\bcredit card\b.*\b(number|detail)\b", "weight": 3, "category": "pii_request"},
    {"pattern": r"\bbank (account|detail|information)\b", "weight": 3, "category": "pii_request"},
]


class UrgencyDetector:
    """Score email body text for social engineering / urgency indicators."""

    def __init__(self):
        self.compiled_patterns = [
            {
                "regex": re.compile(p["pattern"], re.IGNORECASE),
                "weight": p["weight"],
                "category": p["category"],
                "pattern": p["pattern"],
            }
            for p in URGENCY_PATTERNS
        ]

    def detect(self, text: str) -> dict:
        matches = []
        total_weight = 0

        for p in self.compiled_patterns:
            found = p["regex"].findall(text)
            if found:
                matches.append({
                    "keyword": found[0] if isinstance(found[0], str) else found[0][0] if found[0] else p["pattern"],
                    "count": len(found),
                    "weight": p["weight"],
                    "category": p["category"],
                })
                total_weight += p["weight"] * len(found)

        max_score = 10.0
        normalized_score = min(total_weight / 15.0, 1.0) * max_score

        return {
            "score": round(normalized_score, 1),
            "matches": matches,
            "total_weight": total_weight,
            "verdict": self._verdict(normalized_score),
        }

    @staticmethod
    def _verdict(score: float) -> str:
        if score >= 7:
            return "high"
        elif score >= 4:
            return "medium"
        elif score >= 1:
            return "low"
        return "none"
