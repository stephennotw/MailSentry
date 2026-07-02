"""MailSentry — FastAPI application."""

import asyncio
import os
import uuid
import dataclasses
from datetime import datetime, timezone

from fastapi import FastAPI, UploadFile, File, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from .parsers import EmlParser, HeaderAnalyzer, AuthChecker
from .detectors import SpoofDetector, UrlAnalyzer, AttachmentScanner, UrgencyDetector, ThreatScorer
from .enrichment import DomainIntelligence, IpLookup
from .export import ReportGenerator, IocExporter

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

MAX_FILE_SIZE_BYTES = 25 * 1024 * 1024  # 25 MB per .eml file
MAX_BULK_FILES = 50
DOMAIN_INTEL_TIMEOUT_SECONDS = 8

app = FastAPI(title="MailSentry", version="1.0.0")
app.mount("/static", StaticFiles(directory=os.path.join(BASE_DIR, "frontend", "static")), name="static")
templates = Jinja2Templates(directory=os.path.join(BASE_DIR, "frontend", "templates"))

# Services
eml_parser = EmlParser()
header_analyzer = HeaderAnalyzer()
auth_checker = AuthChecker()
spoof_detector = SpoofDetector()
url_analyzer = UrlAnalyzer()
urgency_detector = UrgencyDetector()
threat_scorer = ThreatScorer()
domain_intel = DomainIntelligence()
ip_lookup = IpLookup()
report_gen = ReportGenerator()
ioc_exporter = IocExporter()

yara_dir = os.path.join(BASE_DIR, "yara_rules")
attachment_scanner = AttachmentScanner(
    yara_rules_dir=yara_dir if os.path.isdir(yara_dir) else None
)

# In-memory analysis history
analysis_history: list[dict] = []


def _to_dict(obj):
    """Recursively convert dataclass instances to dicts."""
    if dataclasses.is_dataclass(obj) and not isinstance(obj, type):
        return {k: _to_dict(v) for k, v in dataclasses.asdict(obj).items()}
    elif isinstance(obj, list):
        return [_to_dict(i) for i in obj]
    elif isinstance(obj, dict):
        return {k: _to_dict(v) for k, v in obj.items()}
    return obj


async def _read_limited(file: UploadFile, max_bytes: int) -> bytes:
    """Read an upload in chunks, aborting once it exceeds max_bytes."""
    chunks = []
    total = 0
    while True:
        chunk = await file.read(1024 * 1024)
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            raise HTTPException(413, f"File exceeds maximum size of {max_bytes // (1024 * 1024)} MB")
        chunks.append(chunk)
    return b"".join(chunks)


async def _lookup_domain_intel(domain: str):
    """Run the blocking WHOIS/DNS lookup off the event loop, bounded by a timeout."""
    if not domain:
        return None
    try:
        return await asyncio.wait_for(
            asyncio.to_thread(domain_intel.lookup, domain),
            timeout=DOMAIN_INTEL_TIMEOUT_SECONDS,
        )
    except Exception:
        return None


# ── Page routes ────────────────────────────────────────────────

@app.get("/", response_class=HTMLResponse)
async def index(request: Request):
    return templates.TemplateResponse("index.html", {"request": request})


@app.get("/history", response_class=HTMLResponse)
async def history_page(request: Request):
    return templates.TemplateResponse("history.html", {"request": request})


# ── API routes ─────────────────────────────────────────────────

@app.post("/api/analyze")
async def analyze_email(file: UploadFile = File(...)):
    if not file.filename.lower().endswith(".eml"):
        raise HTTPException(400, "Only .eml files are supported")

    raw_bytes = await _read_limited(file, MAX_FILE_SIZE_BYTES)
    if len(raw_bytes) == 0:
        raise HTTPException(400, "Empty file")

    try:
        parsed = eml_parser.parse(raw_bytes)
    except Exception as e:
        raise HTTPException(400, f"Failed to parse .eml: {e}")

    # Header analysis
    headers = parsed["headers"]
    received_hops = header_analyzer.analyze(headers)
    public_ips = header_analyzer.get_public_ips(headers)

    # Auth check
    auth_result = auth_checker.check(headers)
    auth_explanations = auth_checker.get_explanation(auth_result)

    # Spoof detection
    spoof_indicators = spoof_detector.detect(parsed)

    # URL analysis
    urls = parsed["urls"]
    urls = url_analyzer.analyze(urls)

    # Attachment scanning
    attachments = parsed["attachments"]
    attachments = attachment_scanner.scan(attachments, parsed.get("raw_payloads"))

    # Urgency detection
    body_text = (parsed.get("body_text", "") or "") + " " + (parsed.get("subject", "") or "")
    urgency_result = urgency_detector.detect(body_text)

    # Domain intelligence (sender domain)
    from_addr = parsed.get("from", "")
    sender_domain = ""
    if "@" in from_addr:
        sender_domain = from_addr.split("@")[-1].strip(">").strip()
    domain_intel_result = await _lookup_domain_intel(sender_domain)

    # IP lookup links
    vt_links = ip_lookup.generate_links(public_ips)

    # Threat score
    threat_score = threat_scorer.score(
        auth=auth_result,
        spoof_indicators=spoof_indicators,
        urls=urls,
        attachments=attachments,
        domain_intel=domain_intel_result,
        urgency_result=urgency_result,
    )

    # Build result
    result = {
        "id": str(uuid.uuid4())[:8],
        "filename": file.filename,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "subject": parsed.get("subject", ""),
        "from_address": parsed.get("from", ""),
        "to_address": parsed.get("to", ""),
        "date": parsed.get("date", ""),
        "message_id": parsed.get("message_id", ""),
        "headers": _to_dict(headers),
        "received_hops": _to_dict(received_hops),
        "auth_result": _to_dict(auth_result),
        "auth_explanations": auth_explanations,
        "spoof_indicators": _to_dict(spoof_indicators),
        "urls": _to_dict(urls),
        "attachments": _to_dict(attachments),
        "domain_intel": _to_dict(domain_intel_result) if domain_intel_result else None,
        "urgency": urgency_result,
        "threat_score": _to_dict(threat_score),
        "ip_links": vt_links,
    }

    analysis_history.insert(0, result)
    if len(analysis_history) > 100:
        analysis_history.pop()

    return JSONResponse(result)


@app.post("/api/analyze/bulk")
async def analyze_bulk(files: list[UploadFile] = File(...)):
    if len(files) > MAX_BULK_FILES:
        raise HTTPException(400, f"Too many files: max {MAX_BULK_FILES} per bulk request")

    results = []
    for file in files:
        if not file.filename.lower().endswith(".eml"):
            results.append({"filename": file.filename, "success": False, "error": "Not an .eml file"})
            continue
        try:
            raw_bytes = await _read_limited(file, MAX_FILE_SIZE_BYTES)
            parsed = eml_parser.parse(raw_bytes)
            headers = parsed["headers"]
            auth_result = auth_checker.check(headers)
            spoof_indicators = spoof_detector.detect(parsed)
            urls = url_analyzer.analyze(parsed["urls"])
            attachments = attachment_scanner.scan(parsed["attachments"], parsed.get("raw_payloads"))
            body_text = (parsed.get("body_text", "") or "") + " " + (parsed.get("subject", "") or "")
            urgency_result = urgency_detector.detect(body_text)

            from_addr = parsed.get("from", "")
            sender_domain = ""
            if "@" in from_addr:
                sender_domain = from_addr.split("@")[-1].strip(">").strip()
            domain_intel_result = await _lookup_domain_intel(sender_domain)

            threat_score = threat_scorer.score(
                auth=auth_result, spoof_indicators=spoof_indicators,
                urls=urls, attachments=attachments, domain_intel=domain_intel_result,
                urgency_result=urgency_result,
            )
            results.append({
                "filename": file.filename,
                "success": True,
                "subject": parsed.get("subject", ""),
                "from_address": parsed.get("from", ""),
                "threat_score": _to_dict(threat_score),
                "url_count": len(urls),
                "suspicious_urls": sum(1 for u in urls if u.suspicious),
                "attachment_count": len(attachments),
            })
        except HTTPException as e:
            results.append({"filename": file.filename, "success": False, "error": e.detail})
        except Exception as e:
            results.append({"filename": file.filename, "success": False, "error": str(e)})

    return JSONResponse({"results": results, "total": len(results)})


@app.get("/api/history")
async def get_history():
    summaries = []
    for r in analysis_history:
        summaries.append({
            "id": r.get("id", ""),
            "filename": r.get("filename", ""),
            "timestamp": r.get("timestamp", ""),
            "subject": r.get("subject", ""),
            "from_address": r.get("from_address", ""),
            "verdict": r.get("threat_score", {}).get("verdict", ""),
            "score": r.get("threat_score", {}).get("total", 0),
        })
    return JSONResponse(summaries)


@app.get("/api/history/{analysis_id}")
async def get_analysis(analysis_id: str):
    for r in analysis_history:
        if r.get("id") == analysis_id:
            return JSONResponse(r)
    raise HTTPException(404, "Analysis not found")


@app.get("/api/report/{analysis_id}")
async def get_report(analysis_id: str):
    for r in analysis_history:
        if r.get("id") == analysis_id:
            html = report_gen.generate(r)
            return HTMLResponse(html)
    raise HTTPException(404, "Analysis not found")


@app.get("/api/export/{analysis_id}/{fmt}")
async def export_iocs(analysis_id: str, fmt: str):
    for r in analysis_history:
        if r.get("id") == analysis_id:
            if fmt == "json":
                return JSONResponse(content={"data": ioc_exporter.to_json(r)}, media_type="application/json")
            elif fmt == "csv":
                return HTMLResponse(content=ioc_exporter.to_csv(r), media_type="text/csv")
            elif fmt == "stix":
                return JSONResponse(content={"data": ioc_exporter.to_stix(r)}, media_type="application/json")
            else:
                raise HTTPException(400, f"Unknown format: {fmt}. Use json, csv, or stix.")
    raise HTTPException(404, "Analysis not found")
