"""IP reputation link generation and GeoIP lookup."""


class IpLookup:
    """Generate reputation lookup links and optional GeoIP data for IPs."""

    def generate_links(self, ips: list[str]) -> dict:
        result = {}
        for ip in ips:
            result[ip] = {
                "virustotal": f"https://www.virustotal.com/gui/ip-address/{ip}",
                "abuseipdb": f"https://www.abuseipdb.com/check/{ip}",
                "shodan": f"https://www.shodan.io/host/{ip}",
                "greynoise": f"https://viz.greynoise.io/ip/{ip}",
                "ipinfo": f"https://ipinfo.io/{ip}",
            }
        return result

    def geoip_lookup(self, ip: str) -> dict:
        try:
            import geoip2.database
            import os

            db_path = os.path.join(
                os.path.dirname(__file__), "..", "..", "data", "GeoLite2-City.mmdb"
            )
            if not os.path.exists(db_path):
                return {"ip": ip, "error": "GeoIP database not found"}

            with geoip2.database.Reader(db_path) as reader:
                response = reader.city(ip)
                return {
                    "ip": ip,
                    "country": response.country.name,
                    "country_code": response.country.iso_code,
                    "city": response.city.name,
                    "latitude": response.location.latitude,
                    "longitude": response.location.longitude,
                }
        except Exception as e:
            return {"ip": ip, "error": str(e)}
