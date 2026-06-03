"""Detect email spoofing via From / Reply-To / Return-Path mismatches."""

import re
from ..models import SpoofIndicator


class SpoofDetector:
    """Compare From, Reply-To, Return-Path, and envelope sender for spoofing indicators."""

    EMAIL_RE = re.compile(r"[\w.+-]+@[\w-]+\.[\w.-]+")

    KNOWN_BRANDS = [
        "paypal", "microsoft", "apple", "google", "amazon", "netflix",
        "facebook", "instagram", "twitter", "linkedin", "dropbox", "chase",
        "wellsfargo", "bankofamerica", "citibank", "usps", "fedex", "dhl",
        "irs", "coinbase", "binance", "steam", "spotify", "adobe",
    ]

    def detect(self, parsed_email: dict) -> list[SpoofIndicator]:
        indicators = []

        from_addr = self._extract_email(parsed_email.get("from", ""))
        reply_to = self._extract_email(parsed_email.get("reply_to", ""))
        return_path = self._extract_email(parsed_email.get("return_path", ""))

        from_domain = self._get_domain(from_addr)
        reply_domain = self._get_domain(reply_to)
        return_domain = self._get_domain(return_path)

        # Reply-To vs From mismatch
        if reply_to and from_addr and reply_to.lower() != from_addr.lower():
            severity = "high" if reply_domain != from_domain else "medium"
            indicators.append(SpoofIndicator(
                field_name="Reply-To",
                value=reply_to,
                mismatch_with=f"From: {from_addr}",
                severity=severity,
                description=f"Reply-To ({reply_to}) differs from From ({from_addr}). "
                            "Replies will go to a different address than the apparent sender.",
            ))

        # Return-Path vs From mismatch
        if return_path and from_addr and return_domain and from_domain:
            if return_domain.lower() != from_domain.lower():
                indicators.append(SpoofIndicator(
                    field_name="Return-Path",
                    value=return_path,
                    mismatch_with=f"From: {from_addr}",
                    severity="medium",
                    description=f"Return-Path domain ({return_domain}) differs from From domain ({from_domain}).",
                ))

        # Brand impersonation check
        display_name = parsed_email.get("from", "").split("<")[0].strip().strip('"')
        for brand in self.KNOWN_BRANDS:
            if brand in display_name.lower() and brand not in from_domain.lower():
                indicators.append(SpoofIndicator(
                    field_name="From (Display Name)",
                    value=display_name,
                    mismatch_with=f"From domain: {from_domain}",
                    severity="high",
                    description=f"Display name mentions '{brand}' but the sending domain is '{from_domain}'. "
                                "Possible brand impersonation.",
                ))
                break

        # Message-ID domain check
        message_id = parsed_email.get("message_id", "")
        mid_domain = self._get_domain(self._extract_email(message_id))
        if mid_domain and from_domain and mid_domain.lower() != from_domain.lower():
            indicators.append(SpoofIndicator(
                field_name="Message-ID",
                value=message_id,
                mismatch_with=f"From domain: {from_domain}",
                severity="low",
                description=f"Message-ID domain ({mid_domain}) differs from From domain ({from_domain}). "
                            "Can indicate the email was sent from a different system.",
            ))

        return indicators

    def _extract_email(self, text: str) -> str:
        text = text.strip().strip("<>")
        match = self.EMAIL_RE.search(text)
        return match.group(0) if match else text

    @staticmethod
    def _get_domain(email_addr: str) -> str:
        if "@" in email_addr:
            return email_addr.split("@")[-1].lower().strip(">").strip()
        return ""
