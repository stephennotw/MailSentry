"""Data models for MailSentry."""

from dataclasses import dataclass, field
from typing import Optional
from datetime import datetime


@dataclass
class EmailHeader:
    name: str
    value: str


@dataclass
class ReceivedHop:
    server: str = ""
    from_ip: str = ""
    by_server: str = ""
    timestamp: str = ""
    protocol: str = ""
    country: str = ""
    hop_number: int = 0


@dataclass
class AuthResult:
    spf: str = "none"
    dkim: str = "none"
    dmarc: str = "none"
    spf_detail: str = ""
    dkim_detail: str = ""
    dmarc_detail: str = ""


@dataclass
class ExtractedURL:
    url: str = ""
    defanged: str = ""
    domain: str = ""
    suspicious: bool = False
    reason: str = ""


@dataclass
class AttachmentInfo:
    filename: str = ""
    content_type: str = ""
    size: int = 0
    md5: str = ""
    sha1: str = ""
    sha256: str = ""
    yara_matches: list = field(default_factory=list)
    is_duplicate: bool = False


@dataclass
class SpoofIndicator:
    field_name: str = ""
    value: str = ""
    mismatch_with: str = ""
    severity: str = "medium"
    description: str = ""


@dataclass
class DomainIntel:
    domain: str = ""
    registrar: str = ""
    creation_date: Optional[str] = None
    age_days: int = -1
    is_new: bool = False
    mx_records: list = field(default_factory=list)
    spf_record: str = ""
    dmarc_record: str = ""
    nameservers: list = field(default_factory=list)


@dataclass
class ThreatScore:
    total: float = 0.0
    auth_score: float = 0.0
    spoof_score: float = 0.0
    url_score: float = 0.0
    domain_score: float = 0.0
    urgency_score: float = 0.0
    attachment_score: float = 0.0
    verdict: str = "clean"
    reasons: list = field(default_factory=list)


@dataclass
class AnalysisResult:
    id: str = ""
    filename: str = ""
    timestamp: str = ""
    subject: str = ""
    from_address: str = ""
    to_address: str = ""
    date: str = ""
    message_id: str = ""
    headers: list = field(default_factory=list)
    received_hops: list = field(default_factory=list)
    auth_result: Optional[AuthResult] = None
    spoof_indicators: list = field(default_factory=list)
    urls: list = field(default_factory=list)
    attachments: list = field(default_factory=list)
    domain_intel: Optional[DomainIntel] = None
    urgency_keywords: list = field(default_factory=list)
    threat_score: Optional[ThreatScore] = None
    vt_links: dict = field(default_factory=dict)
    abuseipdb_links: dict = field(default_factory=dict)

    def to_dict(self):
        import dataclasses
        return dataclasses.asdict(self)
