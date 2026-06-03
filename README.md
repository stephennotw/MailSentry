# MailSentry

**Email Forensics & Phishing Investigation Platform**

MailSentry analyzes `.eml` email files for phishing indicators, spoofing detection, and threat intelligence extraction. Drag-drop upload, visual header chain tracing, authentication analysis, URL inspection, attachment scanning, and automated threat scoring — all without AI.

## Features

- **Drag-Drop EML Upload** — Browser-based upload for single or bulk `.eml` files
- **Header Hop Chain** — Visual diagram tracing the full Received header relay path with IPs, servers, and timestamps
- **SPF/DKIM/DMARC Analysis** — Parse authentication results with pass/fail badges and plain-English explanations
- **Spoof Detection** — Compare From, Reply-To, Return-Path for mismatches; brand impersonation detection (30+ brands)
- **URL Analysis** — Extract all URLs, defang for safe display, detect suspicious TLDs, shorteners, phishing keywords, IP-based URLs, and homograph attacks
- **Attachment Scanning** — Hash calculation (MD5/SHA1/SHA256), YARA rule scanning, dangerous extension detection, duplicate detection
- **Urgency/Social Engineering Scoring** — Keyword-based analysis of pressure phrases and scam language (30+ patterns)
- **Domain Intelligence** — WHOIS lookup, domain age check, DNS record analysis (MX, SPF, DMARC), newly registered domain flagging
- **Threat Score Dashboard** — Aggregate score from auth + spoof + URL + domain + urgency + attachment signals
- **IP Reputation Links** — Auto-generated VirusTotal, AbuseIPDB, Shodan, GreyNoise links for every public IP
- **HTML Report Export** — One-click investigation report with all findings
- **IOC Export** — Extract all IOCs in CSV, JSON, or STIX 2.1 format
- **Analysis History** — In-memory history of all analyzed emails

## Quick Start

```bash
# Clone
git clone https://github.com/stephennotw/mailsentry.git
cd mailsentry

# Install dependencies
python -m venv venv
venv\Scripts\activate  # Windows
# source venv/bin/activate  # Linux/macOS
pip install -r requirements.txt

# Run
python run.py
# Open http://127.0.0.1:8000
```

### Optional Dependencies

- **yara-python** — For YARA rule scanning of attachments (included in requirements.txt, may need build tools)
- **python-whois** — For WHOIS domain intelligence
- **dnspython** — For DNS record lookups (MX, SPF, DMARC)
- **geoip2** — For GeoIP lookups (requires MaxMind GeoLite2-City.mmdb in `data/` directory)

## API Endpoints

| Method | Endpoint | Description |
|--------|----------|-------------|
| POST | `/api/analyze` | Analyze a single `.eml` file |
| POST | `/api/analyze/bulk` | Analyze multiple `.eml` files |
| GET | `/api/history` | List analysis history |
| GET | `/api/history/{id}` | Get full analysis result |
| GET | `/api/report/{id}` | Get HTML investigation report |
| GET | `/api/export/{id}/{fmt}` | Export IOCs (json, csv, stix) |

### Analyze API Example

```bash
curl -X POST http://127.0.0.1:8000/api/analyze \
  -F "file=@suspicious_email.eml"
```

## Threat Score Breakdown

| Component | Max Score | What It Checks |
|-----------|-----------|----------------|
| Authentication | 25 | SPF/DKIM/DMARC failures |
| Spoofing | 25 | From/Reply-To/Return-Path mismatches, brand impersonation |
| URLs | 20 | Suspicious TLDs, shorteners, phishing keywords, IP URLs |
| Domain | 15 | Domain age (<30 days), missing SPF/DMARC |
| Urgency | 10 | Social engineering language patterns |
| Attachments | 5 | Dangerous extensions, YARA matches, duplicates |
| **Total** | **100** | Verdict: clean / low / medium / high / critical |

## Project Structure

```
mailsentry/
├── backend/
│   ├── app.py              # FastAPI server
│   ├── models.py           # Data models
│   ├── parsers/            # EML parser, header analyzer, auth checker
│   ├── detectors/          # Spoof, URL, attachment, urgency, threat scorer
│   ├── enrichment/         # Domain intel, IP lookup
│   └── export/             # Report generator, IOC exporter
├── frontend/
│   ├── templates/          # HTML pages
│   └── static/             # CSS + JS
├── yara_rules/             # Built-in YARA rules for attachment scanning
├── requirements.txt
└── run.py                  # Entry point
```

## Tech Stack

- **Backend:** Python 3.10+, FastAPI, Uvicorn
- **Frontend:** Vanilla JS, custom dark-theme CSS
- **Analysis:** Python email stdlib, dnspython, python-whois, yara-python
- **No AI/ML dependencies**

## License

MIT License — see [LICENSE](LICENSE) for details.
