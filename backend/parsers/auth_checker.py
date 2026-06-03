"""Parse SPF, DKIM, DMARC authentication results from email headers."""

import re
from ..models import AuthResult, EmailHeader


class AuthChecker:
    """Extract and interpret email authentication results."""

    SPF_RE = re.compile(r"spf=(pass|fail|softfail|neutral|none|temperror|permerror)", re.IGNORECASE)
    DKIM_RE = re.compile(r"dkim=(pass|fail|none|temperror|permerror)", re.IGNORECASE)
    DMARC_RE = re.compile(r"dmarc=(pass|fail|bestguesspass|none|temperror|permerror)", re.IGNORECASE)

    def check(self, headers: list[EmailHeader]) -> AuthResult:
        result = AuthResult()

        auth_headers = []
        for h in headers:
            name_lower = h.name.lower()
            if name_lower in ("authentication-results", "arc-authentication-results"):
                auth_headers.append(h.value)

        combined = " ".join(auth_headers)

        spf_match = self.SPF_RE.search(combined)
        if spf_match:
            result.spf = spf_match.group(1).lower()
            result.spf_detail = self._extract_detail(combined, "spf")

        dkim_match = self.DKIM_RE.search(combined)
        if dkim_match:
            result.dkim = dkim_match.group(1).lower()
            result.dkim_detail = self._extract_detail(combined, "dkim")

        dmarc_match = self.DMARC_RE.search(combined)
        if dmarc_match:
            result.dmarc = dmarc_match.group(1).lower()
            result.dmarc_detail = self._extract_detail(combined, "dmarc")

        if not auth_headers:
            for h in headers:
                if h.name.lower() == "received-spf":
                    spf_val = h.value.strip().split()[0].lower() if h.value.strip() else "none"
                    if spf_val in ("pass", "fail", "softfail", "neutral", "none"):
                        result.spf = spf_val
                        result.spf_detail = h.value

        return result

    def _extract_detail(self, text: str, protocol: str) -> str:
        pattern = re.compile(
            rf"{protocol}=\S+\s*(.*?)(?:;|dkim=|spf=|dmarc=|$)",
            re.IGNORECASE | re.DOTALL,
        )
        match = pattern.search(text)
        if match:
            detail = match.group(1).strip()
            return detail[:200]
        return ""

    def get_explanation(self, result: AuthResult) -> dict:
        explanations = {}

        spf_map = {
            "pass": "SPF passed — the sending server is authorized by the domain's SPF record.",
            "fail": "SPF failed — the sending server is NOT authorized. Likely spoofed.",
            "softfail": "SPF soft fail — the server is not explicitly authorized but not rejected.",
            "neutral": "SPF neutral — the domain has no assertion about this server.",
            "none": "No SPF record found for the sending domain.",
            "temperror": "SPF temporary error — DNS lookup issue.",
            "permerror": "SPF permanent error — malformed SPF record.",
        }
        explanations["spf"] = spf_map.get(result.spf, f"SPF result: {result.spf}")

        dkim_map = {
            "pass": "DKIM passed — the email signature is valid and the content is unaltered.",
            "fail": "DKIM failed — the signature is invalid. Content may have been tampered.",
            "none": "No DKIM signature found.",
            "temperror": "DKIM temporary error.",
            "permerror": "DKIM permanent error — malformed signature.",
        }
        explanations["dkim"] = dkim_map.get(result.dkim, f"DKIM result: {result.dkim}")

        dmarc_map = {
            "pass": "DMARC passed — SPF and/or DKIM aligned with the From domain.",
            "fail": "DMARC failed — neither SPF nor DKIM aligned. High spoofing risk.",
            "bestguesspass": "DMARC best-guess pass — no DMARC record but alignment detected.",
            "none": "No DMARC record found for the sending domain.",
            "temperror": "DMARC temporary error.",
            "permerror": "DMARC permanent error.",
        }
        explanations["dmarc"] = dmarc_map.get(result.dmarc, f"DMARC result: {result.dmarc}")

        return explanations
