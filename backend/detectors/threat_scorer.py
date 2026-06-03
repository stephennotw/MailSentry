"""Aggregate all detection signals into a single threat score."""

from ..models import ThreatScore, AuthResult, SpoofIndicator, ExtractedURL, AttachmentInfo, DomainIntel


class ThreatScorer:
    """Calculate overall phishing threat score from all signals."""

    def score(
        self,
        auth: AuthResult,
        spoof_indicators: list[SpoofIndicator],
        urls: list[ExtractedURL],
        attachments: list[AttachmentInfo],
        domain_intel: DomainIntel = None,
        urgency_result: dict = None,
    ) -> ThreatScore:
        ts = ThreatScore()

        # Auth scoring (0-25)
        ts.auth_score = self._score_auth(auth, ts.reasons)

        # Spoof scoring (0-25)
        ts.spoof_score = self._score_spoofs(spoof_indicators, ts.reasons)

        # URL scoring (0-20)
        ts.url_score = self._score_urls(urls, ts.reasons)

        # Domain scoring (0-15)
        ts.domain_score = self._score_domain(domain_intel, ts.reasons)

        # Urgency scoring (0-10)
        ts.urgency_score = self._score_urgency(urgency_result, ts.reasons)

        # Attachment scoring (0-5)
        ts.attachment_score = self._score_attachments(attachments, ts.reasons)

        ts.total = min(
            ts.auth_score + ts.spoof_score + ts.url_score +
            ts.domain_score + ts.urgency_score + ts.attachment_score,
            100.0,
        )

        ts.verdict = self._verdict(ts.total)
        return ts

    def _score_auth(self, auth: AuthResult, reasons: list) -> float:
        score = 0.0
        if auth.spf == "fail":
            score += 10
            reasons.append("SPF failed — sender not authorized")
        elif auth.spf == "softfail":
            score += 5
            reasons.append("SPF soft fail")
        elif auth.spf == "none":
            score += 3
            reasons.append("No SPF record")

        if auth.dkim == "fail":
            score += 8
            reasons.append("DKIM failed — content may be tampered")
        elif auth.dkim == "none":
            score += 2
            reasons.append("No DKIM signature")

        if auth.dmarc == "fail":
            score += 7
            reasons.append("DMARC failed — alignment broken")
        elif auth.dmarc == "none":
            score += 2
            reasons.append("No DMARC record")

        return min(score, 25.0)

    def _score_spoofs(self, indicators: list[SpoofIndicator], reasons: list) -> float:
        score = 0.0
        for ind in indicators:
            if ind.severity == "high":
                score += 12
            elif ind.severity == "medium":
                score += 6
            else:
                score += 3
            reasons.append(f"Spoof: {ind.description[:80]}")
        return min(score, 25.0)

    def _score_urls(self, urls: list[ExtractedURL], reasons: list) -> float:
        suspicious_count = sum(1 for u in urls if u.suspicious)
        if suspicious_count == 0:
            return 0.0
        score = min(suspicious_count * 5, 20.0)
        reasons.append(f"{suspicious_count} suspicious URL(s) detected")
        return score

    def _score_domain(self, domain_intel: DomainIntel, reasons: list) -> float:
        if not domain_intel:
            return 0.0
        score = 0.0
        if domain_intel.is_new:
            score += 10
            reasons.append(f"Sender domain is newly registered ({domain_intel.age_days} days old)")
        if not domain_intel.spf_record:
            score += 3
            reasons.append("Sender domain has no SPF record in DNS")
        if not domain_intel.dmarc_record:
            score += 2
            reasons.append("Sender domain has no DMARC record in DNS")
        return min(score, 15.0)

    def _score_urgency(self, urgency_result: dict, reasons: list) -> float:
        if not urgency_result:
            return 0.0
        score = urgency_result.get("score", 0.0)
        if score > 0:
            reasons.append(f"Urgency/social engineering language detected (score: {score})")
        return min(score, 10.0)

    def _score_attachments(self, attachments: list[AttachmentInfo], reasons: list) -> float:
        score = 0.0
        for att in attachments:
            if att.yara_matches:
                score += 3
                reasons.append(f"Attachment '{att.filename}' flagged: {', '.join(att.yara_matches[:3])}")
            if att.is_duplicate:
                score += 1
                reasons.append(f"Duplicate attachment detected: {att.filename}")
        return min(score, 5.0)

    @staticmethod
    def _verdict(total: float) -> str:
        if total >= 60:
            return "critical"
        elif total >= 40:
            return "high"
        elif total >= 20:
            return "medium"
        elif total >= 5:
            return "low"
        return "clean"
