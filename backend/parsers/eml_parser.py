"""Parse .eml files into structured data."""

import email
import email.policy
import hashlib
import re
from email import message_from_bytes, message_from_string
from typing import Optional

from ..models import EmailHeader, AttachmentInfo, ExtractedURL


class EmlParser:
    """Parse .eml file content into headers, body, attachments, and URLs."""

    URL_PATTERN = re.compile(
        r'https?://[^\s<>"\')\]},;]+', re.IGNORECASE
    )

    def parse(self, raw_bytes: bytes) -> dict:
        msg = message_from_bytes(raw_bytes, policy=email.policy.default)
        return self._extract(msg)

    def parse_string(self, raw_text: str) -> dict:
        msg = message_from_string(raw_text, policy=email.policy.default)
        return self._extract(msg)

    def _extract(self, msg: email.message.Message) -> dict:
        headers = self._extract_headers(msg)
        subject = str(msg.get("Subject", ""))
        from_addr = str(msg.get("From", ""))
        to_addr = str(msg.get("To", ""))
        date_str = str(msg.get("Date", ""))
        message_id = str(msg.get("Message-ID", ""))
        reply_to = str(msg.get("Reply-To", ""))
        return_path = str(msg.get("Return-Path", ""))

        body_text, body_html = self._extract_body(msg)
        attachments = self._extract_attachments(msg)
        urls = self._extract_urls(body_text, body_html)

        return {
            "headers": headers,
            "subject": subject,
            "from": from_addr,
            "to": to_addr,
            "date": date_str,
            "message_id": message_id,
            "reply_to": reply_to,
            "return_path": return_path,
            "body_text": body_text,
            "body_html": body_html,
            "attachments": attachments,
            "urls": urls,
        }

    def _extract_headers(self, msg: email.message.Message) -> list[EmailHeader]:
        headers = []
        for name, value in msg.items():
            headers.append(EmailHeader(name=name, value=str(value)))
        return headers

    def _extract_body(self, msg: email.message.Message) -> tuple[str, str]:
        body_text = ""
        body_html = ""

        if msg.is_multipart():
            for part in msg.walk():
                ct = part.get_content_type()
                disp = str(part.get("Content-Disposition", ""))
                if "attachment" in disp:
                    continue
                try:
                    payload = part.get_content()
                    if isinstance(payload, bytes):
                        payload = payload.decode("utf-8", errors="replace")
                    if ct == "text/plain" and not body_text:
                        body_text = payload
                    elif ct == "text/html" and not body_html:
                        body_html = payload
                except Exception:
                    continue
        else:
            ct = msg.get_content_type()
            try:
                payload = msg.get_content()
                if isinstance(payload, bytes):
                    payload = payload.decode("utf-8", errors="replace")
                if ct == "text/plain":
                    body_text = payload
                elif ct == "text/html":
                    body_html = payload
            except Exception:
                pass

        return body_text, body_html

    def _extract_attachments(self, msg: email.message.Message) -> list[AttachmentInfo]:
        attachments = []
        seen_hashes = set()

        for part in msg.walk():
            disp = str(part.get("Content-Disposition", ""))
            if "attachment" not in disp and part.get_content_maintype() == "multipart":
                continue
            if "attachment" not in disp:
                continue

            filename = part.get_filename() or "unknown"
            try:
                payload = part.get_payload(decode=True)
                if payload is None:
                    continue
            except Exception:
                continue

            md5 = hashlib.md5(payload).hexdigest()
            sha1 = hashlib.sha1(payload).hexdigest()
            sha256 = hashlib.sha256(payload).hexdigest()

            is_dup = sha256 in seen_hashes
            seen_hashes.add(sha256)

            attachments.append(AttachmentInfo(
                filename=filename,
                content_type=part.get_content_type(),
                size=len(payload),
                md5=md5,
                sha1=sha1,
                sha256=sha256,
                is_duplicate=is_dup,
            ))

        return attachments

    def _extract_urls(self, body_text: str, body_html: str) -> list[ExtractedURL]:
        combined = (body_text or "") + " " + (body_html or "")
        raw_urls = self.URL_PATTERN.findall(combined)
        seen = set()
        urls = []

        for url in raw_urls:
            url = url.rstrip(".,;:!?)")
            if url in seen:
                continue
            seen.add(url)

            domain = self._extract_domain(url)
            suspicious, reason = self._check_url_suspicious(url, domain)

            urls.append(ExtractedURL(
                url=url,
                defanged=self._defang(url),
                domain=domain,
                suspicious=suspicious,
                reason=reason,
            ))

        return urls

    @staticmethod
    def _extract_domain(url: str) -> str:
        try:
            from urllib.parse import urlparse
            parsed = urlparse(url)
            return parsed.hostname or ""
        except Exception:
            return ""

    @staticmethod
    def _defang(url: str) -> str:
        return url.replace("http://", "hxxp://").replace("https://", "hxxps://").replace(".", "[.]")

    @staticmethod
    def _check_url_suspicious(url: str, domain: str) -> tuple[bool, str]:
        reasons = []
        url_lower = url.lower()

        if re.search(r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}', url):
            reasons.append("Direct IP address in URL")

        shorteners = ["bit.ly", "tinyurl.com", "goo.gl", "t.co", "rb.gy", "is.gd",
                       "buff.ly", "ow.ly", "short.link", "cutt.ly"]
        if domain in shorteners:
            reasons.append("URL shortener service")

        suspicious_tlds = [".xyz", ".top", ".buzz", ".club", ".info", ".work",
                           ".click", ".link", ".tk", ".ml", ".ga", ".cf"]
        for tld in suspicious_tlds:
            if domain.endswith(tld):
                reasons.append(f"Suspicious TLD: {tld}")
                break

        if "@" in url:
            reasons.append("@ symbol in URL (credential phishing indicator)")

        if len(url) > 200:
            reasons.append("Excessively long URL")

        phishing_kw = ["login", "verify", "secure", "account", "update", "confirm",
                        "signin", "banking", "password", "credential"]
        for kw in phishing_kw:
            if kw in url_lower:
                reasons.append(f"Phishing keyword in URL: {kw}")
                break

        return (len(reasons) > 0, "; ".join(reasons))
