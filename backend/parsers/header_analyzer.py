"""Analyze email Received headers — trace the full hop chain."""

import re
from ..models import ReceivedHop, EmailHeader


class HeaderAnalyzer:
    """Parse Received headers to build the relay hop chain."""

    IP_RE = re.compile(r"\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b")
    FROM_RE = re.compile(r"from\s+(\S+)", re.IGNORECASE)
    BY_RE = re.compile(r"by\s+(\S+)", re.IGNORECASE)
    DATE_RE = re.compile(r";\s*(.+)$")
    PROTO_RE = re.compile(r"with\s+(ESMTP[SA]*|SMTP[SA]*|HTTP[S]?|LMTP)", re.IGNORECASE)

    PRIVATE_RANGES = [
        (re.compile(r"^10\."), "Private (10.x)"),
        (re.compile(r"^172\.(1[6-9]|2[0-9]|3[01])\."), "Private (172.16-31.x)"),
        (re.compile(r"^192\.168\."), "Private (192.168.x)"),
        (re.compile(r"^127\."), "Loopback"),
    ]

    def analyze(self, headers: list[EmailHeader]) -> list[ReceivedHop]:
        received_headers = [h for h in headers if h.name.lower() == "received"]
        hops = []

        for idx, header in enumerate(reversed(received_headers)):
            hop = ReceivedHop(hop_number=idx + 1)
            value = header.value

            from_match = self.FROM_RE.search(value)
            if from_match:
                hop.server = from_match.group(1)

            by_match = self.BY_RE.search(value)
            if by_match:
                hop.by_server = by_match.group(1)

            ips = self.IP_RE.findall(value)
            public_ips = [ip for ip in ips if not self._is_private(ip)]
            if public_ips:
                hop.from_ip = public_ips[0]
            elif ips:
                hop.from_ip = ips[0]

            date_match = self.DATE_RE.search(value)
            if date_match:
                hop.timestamp = date_match.group(1).strip()

            proto_match = self.PROTO_RE.search(value)
            if proto_match:
                hop.protocol = proto_match.group(1)

            hops.append(hop)

        return hops

    def get_public_ips(self, headers: list[EmailHeader]) -> list[str]:
        all_ips = set()
        for h in headers:
            if h.name.lower() in ("received", "x-originating-ip", "x-sender-ip"):
                ips = self.IP_RE.findall(h.value)
                for ip in ips:
                    if not self._is_private(ip):
                        all_ips.add(ip)
        return sorted(all_ips)

    def get_x_originating_ip(self, headers: list[EmailHeader]) -> str:
        for h in headers:
            if h.name.lower() == "x-originating-ip":
                ips = self.IP_RE.findall(h.value)
                if ips:
                    return ips[0]
        return ""

    def get_x_mailer(self, headers: list[EmailHeader]) -> str:
        for h in headers:
            if h.name.lower() == "x-mailer":
                return h.value
        return ""

    def _is_private(self, ip: str) -> bool:
        for pattern, _ in self.PRIVATE_RANGES:
            if pattern.match(ip):
                return True
        return False
