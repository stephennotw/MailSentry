"""Export extracted IOCs in CSV, JSON, and STIX 2.1 formats."""

import json
import csv
import io
from datetime import datetime, timezone


FORMULA_TRIGGER_CHARS = ("=", "+", "-", "@", "\t", "\r")


class IocExporter:
    """Export IOCs from analysis results."""

    def to_json(self, result: dict) -> str:
        iocs = self._collect_iocs(result)
        return json.dumps({"iocs": iocs, "exported_at": datetime.now(timezone.utc).isoformat()}, indent=2)

    def to_csv(self, result: dict) -> str:
        iocs = self._collect_iocs(result)
        output = io.StringIO()
        writer = csv.DictWriter(output, fieldnames=["type", "value", "context", "suspicious"])
        writer.writeheader()
        for ioc in iocs:
            writer.writerow({
                "type": self._csv_safe(ioc.get("type", "")),
                "value": self._csv_safe(ioc.get("value", "")),
                "context": self._csv_safe(ioc.get("context", "")),
                "suspicious": ioc.get("suspicious", ""),
            })
        return output.getvalue()

    @staticmethod
    def _csv_safe(value) -> str:
        """Neutralize CSV/formula injection for values that may come from attacker-controlled email content."""
        s = str(value)
        if s and s[0] in FORMULA_TRIGGER_CHARS:
            return "'" + s
        return s

    def to_stix(self, result: dict) -> str:
        iocs = self._collect_iocs(result)
        stix_objects = []
        now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")

        for idx, ioc in enumerate(iocs):
            if ioc["type"] == "ipv4":
                stix_objects.append({
                    "type": "indicator",
                    "spec_version": "2.1",
                    "id": f"indicator--mailsentry-{idx:04d}",
                    "created": now,
                    "modified": now,
                    "name": f"Suspicious IP: {ioc['value']}",
                    "pattern": f"[ipv4-addr:value = '{ioc['value']}']",
                    "pattern_type": "stix",
                    "valid_from": now,
                    "labels": ["malicious-activity"],
                })
            elif ioc["type"] == "domain":
                stix_objects.append({
                    "type": "indicator",
                    "spec_version": "2.1",
                    "id": f"indicator--mailsentry-{idx:04d}",
                    "created": now,
                    "modified": now,
                    "name": f"Suspicious domain: {ioc['value']}",
                    "pattern": f"[domain-name:value = '{ioc['value']}']",
                    "pattern_type": "stix",
                    "valid_from": now,
                    "labels": ["malicious-activity"],
                })
            elif ioc["type"] == "url":
                stix_objects.append({
                    "type": "indicator",
                    "spec_version": "2.1",
                    "id": f"indicator--mailsentry-{idx:04d}",
                    "created": now,
                    "modified": now,
                    "name": f"Suspicious URL",
                    "description": ioc["value"][:200],
                    "pattern": f"[url:value = '{ioc['value']}']",
                    "pattern_type": "stix",
                    "valid_from": now,
                    "labels": ["malicious-activity"],
                })
            elif ioc["type"] == "sha256":
                stix_objects.append({
                    "type": "indicator",
                    "spec_version": "2.1",
                    "id": f"indicator--mailsentry-{idx:04d}",
                    "created": now,
                    "modified": now,
                    "name": f"Suspicious file: {ioc.get('context', '')}",
                    "pattern": f"[file:hashes.'SHA-256' = '{ioc['value']}']",
                    "pattern_type": "stix",
                    "valid_from": now,
                    "labels": ["malicious-activity"],
                })

        bundle = {
            "type": "bundle",
            "id": "bundle--mailsentry-export",
            "objects": stix_objects,
        }
        return json.dumps(bundle, indent=2)

    def _collect_iocs(self, result: dict) -> list[dict]:
        iocs = []

        # IPs from header hops
        for hop in result.get("received_hops", []):
            ip = hop.get("from_ip", "")
            if ip:
                iocs.append({"type": "ipv4", "value": ip, "context": "email_header", "suspicious": ""})

        # URLs
        for url_obj in result.get("urls", []):
            iocs.append({
                "type": "url",
                "value": url_obj.get("url", ""),
                "context": "email_body",
                "suspicious": str(url_obj.get("suspicious", False)),
            })
            domain = url_obj.get("domain", "")
            if domain:
                iocs.append({
                    "type": "domain",
                    "value": domain,
                    "context": "email_body",
                    "suspicious": str(url_obj.get("suspicious", False)),
                })

        # Attachment hashes
        for att in result.get("attachments", []):
            if att.get("sha256"):
                iocs.append({
                    "type": "sha256",
                    "value": att["sha256"],
                    "context": att.get("filename", ""),
                    "suspicious": str(bool(att.get("yara_matches"))),
                })

        return iocs
