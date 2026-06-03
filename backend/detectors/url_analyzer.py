"""URL analysis — reputation checks and pattern matching."""

import re
from urllib.parse import urlparse

from ..models import ExtractedURL


class UrlAnalyzer:
    """Analyze extracted URLs for phishing indicators."""

    SUSPICIOUS_TLDS = {
        ".xyz", ".top", ".buzz", ".club", ".info", ".work", ".click",
        ".link", ".tk", ".ml", ".ga", ".cf", ".gq", ".icu", ".monster",
    }

    SHORTENERS = {
        "bit.ly", "tinyurl.com", "goo.gl", "t.co", "rb.gy", "is.gd",
        "buff.ly", "ow.ly", "short.link", "cutt.ly", "tiny.cc",
    }

    PHISHING_PATH_KEYWORDS = {
        "login", "signin", "verify", "secure", "account", "update",
        "confirm", "banking", "password", "credential", "authenticate",
        "validation", "suspended", "locked", "unusual", "recover",
    }

    BRAND_DOMAINS = {
        "paypal.com", "microsoft.com", "apple.com", "google.com", "amazon.com",
        "netflix.com", "facebook.com", "linkedin.com", "dropbox.com",
    }

    def analyze(self, urls: list[ExtractedURL]) -> list[ExtractedURL]:
        for url_obj in urls:
            reasons = []
            url = url_obj.url
            domain = url_obj.domain

            if re.search(r"\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}", url):
                reasons.append("Direct IP address in URL")

            if domain in self.SHORTENERS:
                reasons.append("URL shortener service")

            for tld in self.SUSPICIOUS_TLDS:
                if domain.endswith(tld):
                    reasons.append(f"Suspicious TLD: {tld}")
                    break

            if "@" in url.split("//", 1)[-1].split("/")[0]:
                reasons.append("@ symbol in URL authority (credential phishing indicator)")

            if len(url) > 200:
                reasons.append("Excessively long URL")

            path = urlparse(url).path.lower()
            for kw in self.PHISHING_PATH_KEYWORDS:
                if kw in path:
                    reasons.append(f"Phishing keyword in path: {kw}")
                    break

            for brand_domain in self.BRAND_DOMAINS:
                brand = brand_domain.split(".")[0]
                if brand in domain and domain != brand_domain and not domain.endswith(f".{brand_domain}"):
                    reasons.append(f"Possible brand impersonation: '{brand}' in domain but not official")
                    break

            if re.search(r"[^\x00-\x7F]", url):
                reasons.append("Non-ASCII characters (possible homograph/IDN attack)")

            if reasons:
                url_obj.suspicious = True
                url_obj.reason = "; ".join(reasons)

        return urls

    def generate_vt_links(self, urls: list[ExtractedURL]) -> dict:
        links = {}
        for url_obj in urls:
            domain = url_obj.domain
            if domain:
                links[domain] = f"https://www.virustotal.com/gui/domain/{domain}"
        return links
