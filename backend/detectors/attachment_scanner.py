"""Scan email attachments with YARA rules and heuristic checks."""

import os
from ..models import AttachmentInfo


DANGEROUS_EXTENSIONS = {
    ".exe", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".vbe", ".js", ".jse",
    ".wsf", ".wsh", ".msi", ".dll", ".com", ".pif", ".hta", ".cpl",
    ".reg", ".lnk", ".inf", ".jar",
}

MACRO_EXTENSIONS = {
    ".doc", ".docm", ".xls", ".xlsm", ".ppt", ".pptm", ".dotm", ".xlam",
}

ARCHIVE_EXTENSIONS = {
    ".zip", ".rar", ".7z", ".tar", ".gz", ".iso", ".img",
}

HTML_EXTENSIONS = {
    ".html", ".htm", ".mht", ".mhtml", ".hta",
}


class AttachmentScanner:
    """Scan attachments using YARA rules and heuristic analysis."""

    def __init__(self, yara_rules_dir: str = None):
        self.yara_rules = None
        if yara_rules_dir:
            self._load_yara_rules(yara_rules_dir)

    def _load_yara_rules(self, rules_dir: str):
        try:
            import yara
            rule_files = {}
            for fname in os.listdir(rules_dir):
                if fname.endswith((".yar", ".yara")):
                    fpath = os.path.join(rules_dir, fname)
                    rule_files[fname] = fpath
            if rule_files:
                self.yara_rules = yara.compile(filepaths=rule_files)
        except (ImportError, Exception):
            self.yara_rules = None

    def scan(self, attachments: list[AttachmentInfo], raw_payloads: dict = None) -> list[AttachmentInfo]:
        for att in attachments:
            ext = os.path.splitext(att.filename)[1].lower()

            if ext in DANGEROUS_EXTENSIONS:
                att.yara_matches.append(f"HEURISTIC:dangerous_extension:{ext}")

            if ext in MACRO_EXTENSIONS:
                att.yara_matches.append(f"HEURISTIC:macro_capable:{ext}")

            if ext in ARCHIVE_EXTENSIONS:
                att.yara_matches.append(f"HEURISTIC:archive_format:{ext}")

            if ext in HTML_EXTENSIONS or att.content_type in ("text/html", "application/xhtml+xml"):
                att.yara_matches.append("HEURISTIC:html_attachment_possible_phishing_page")

            if att.filename.count(".") > 1:
                att.yara_matches.append("HEURISTIC:double_extension")

            if self.yara_rules and raw_payloads and att.sha256 in raw_payloads:
                try:
                    matches = self.yara_rules.match(data=raw_payloads[att.sha256])
                    for m in matches:
                        att.yara_matches.append(f"YARA:{m.rule}")
                except Exception:
                    pass

        return attachments

    def generate_hash_links(self, attachments: list[AttachmentInfo]) -> dict:
        links = {}
        for att in attachments:
            if att.sha256:
                links[att.sha256] = {
                    "virustotal": f"https://www.virustotal.com/gui/file/{att.sha256}",
                    "filename": att.filename,
                }
        return links
