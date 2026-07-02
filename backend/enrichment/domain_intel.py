"""Domain intelligence — WHOIS, DNS records, age check."""

import socket
from datetime import datetime, timezone
from ..models import DomainIntel

WHOIS_SOCKET_TIMEOUT_SECONDS = 8
DNS_LIFETIME_SECONDS = 5


class DomainIntelligence:
    """Gather intelligence about the sender's domain."""

    def lookup(self, domain: str) -> DomainIntel:
        intel = DomainIntel(domain=domain)

        # WHOIS lookup
        try:
            import whois
            previous_timeout = socket.getdefaulttimeout()
            socket.setdefaulttimeout(WHOIS_SOCKET_TIMEOUT_SECONDS)
            try:
                w = whois.whois(domain)
            finally:
                socket.setdefaulttimeout(previous_timeout)
            intel.registrar = str(w.registrar or "")
            creation = w.creation_date
            if isinstance(creation, list):
                creation = creation[0]
            if creation:
                intel.creation_date = str(creation)
                if isinstance(creation, datetime):
                    age = (datetime.now(timezone.utc) - creation.replace(tzinfo=timezone.utc)).days
                    intel.age_days = age
                    intel.is_new = age < 30
            if w.name_servers:
                ns = w.name_servers
                if isinstance(ns, list):
                    intel.nameservers = [str(n).lower() for n in ns]
                else:
                    intel.nameservers = [str(ns).lower()]
        except Exception:
            pass

        # DNS lookups
        try:
            import dns.resolver

            # MX records
            try:
                mx_answers = dns.resolver.resolve(domain, "MX", lifetime=DNS_LIFETIME_SECONDS)
                intel.mx_records = [str(r.exchange).rstrip(".") for r in mx_answers]
            except Exception:
                pass

            # SPF record
            try:
                txt_answers = dns.resolver.resolve(domain, "TXT", lifetime=DNS_LIFETIME_SECONDS)
                for rdata in txt_answers:
                    txt = rdata.to_text().strip('"')
                    if txt.startswith("v=spf1"):
                        intel.spf_record = txt
                        break
            except Exception:
                pass

            # DMARC record
            try:
                dmarc_answers = dns.resolver.resolve(f"_dmarc.{domain}", "TXT", lifetime=DNS_LIFETIME_SECONDS)
                for rdata in dmarc_answers:
                    txt = rdata.to_text().strip('"')
                    if "v=DMARC1" in txt:
                        intel.dmarc_record = txt
                        break
            except Exception:
                pass

        except ImportError:
            pass

        return intel
