"""HTML report generation for email analysis results."""

import html
from datetime import datetime


class ReportGenerator:
    """Generate a standalone HTML investigation report."""

    def generate(self, result: dict) -> str:
        ts = result.get("threat_score", {})
        verdict = ts.get("verdict", "clean")
        total = ts.get("total", 0)

        verdict_colors = {
            "critical": "#ef4444",
            "high": "#f97316",
            "medium": "#eab308",
            "low": "#22c55e",
            "clean": "#6b7280",
        }
        color = verdict_colors.get(verdict, "#6b7280")

        hops_html = ""
        for hop in result.get("received_hops", []):
            hops_html += f"""
            <tr>
                <td>{hop.get('hop_number', '')}</td>
                <td>{esc(hop.get('server', ''))}</td>
                <td>{esc(hop.get('from_ip', ''))}</td>
                <td>{esc(hop.get('by_server', ''))}</td>
                <td>{esc(hop.get('protocol', ''))}</td>
                <td>{esc(hop.get('timestamp', ''))}</td>
            </tr>"""

        auth = result.get("auth_result", {})
        auth_html = f"""
        <table class="data-table">
            <tr><th>Protocol</th><th>Result</th><th>Detail</th></tr>
            <tr><td>SPF</td><td class="{self._auth_class(auth.get('spf',''))}">{esc(auth.get('spf','none'))}</td><td>{esc(auth.get('spf_detail',''))}</td></tr>
            <tr><td>DKIM</td><td class="{self._auth_class(auth.get('dkim',''))}">{esc(auth.get('dkim','none'))}</td><td>{esc(auth.get('dkim_detail',''))}</td></tr>
            <tr><td>DMARC</td><td class="{self._auth_class(auth.get('dmarc',''))}">{esc(auth.get('dmarc','none'))}</td><td>{esc(auth.get('dmarc_detail',''))}</td></tr>
        </table>"""

        spoofs_html = ""
        for s in result.get("spoof_indicators", []):
            spoofs_html += f"""
            <div class="alert alert-{s.get('severity','medium')}">
                <strong>{esc(s.get('field_name',''))}</strong>: {esc(s.get('description',''))}
            </div>"""

        urls_html = ""
        for u in result.get("urls", []):
            cls = "suspicious" if u.get("suspicious") else ""
            urls_html += f"""
            <tr class="{cls}">
                <td><code>{esc(u.get('defanged', ''))}</code></td>
                <td>{esc(u.get('domain', ''))}</td>
                <td>{'Yes' if u.get('suspicious') else 'No'}</td>
                <td>{esc(u.get('reason', ''))}</td>
            </tr>"""

        attachments_html = ""
        for a in result.get("attachments", []):
            attachments_html += f"""
            <tr>
                <td>{esc(a.get('filename', ''))}</td>
                <td>{a.get('size', 0)} bytes</td>
                <td><code>{esc(a.get('sha256', '')[:16])}...</code></td>
                <td>{', '.join(a.get('yara_matches', [])) or 'None'}</td>
                <td>{'Yes' if a.get('is_duplicate') else 'No'}</td>
            </tr>"""

        reasons_html = ""
        for r in ts.get("reasons", []):
            reasons_html += f"<li>{esc(r)}</li>"

        return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>MailSentry Report — {esc(result.get('subject', 'Unknown'))}</title>
<style>
body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif; background: #0f1117; color: #e4e6f0; margin: 0; padding: 20px; }}
.container {{ max-width: 900px; margin: 0 auto; }}
h1 {{ font-size: 1.5rem; margin-bottom: 4px; }}
h2 {{ font-size: 1.1rem; color: #9498b3; margin-top: 24px; border-bottom: 1px solid #2a2d3e; padding-bottom: 6px; }}
.meta {{ color: #6b6f8a; font-size: 0.85rem; }}
.verdict-badge {{ display: inline-block; padding: 6px 16px; border-radius: 20px; font-weight: 700; font-size: 1.1rem; color: white; background: {color}; }}
.score-bar {{ margin-top: 8px; height: 8px; border-radius: 4px; background: #1e2030; overflow: hidden; }}
.score-fill {{ height: 100%; border-radius: 4px; background: {color}; width: {min(total, 100)}%; }}
.data-table {{ width: 100%; border-collapse: collapse; margin-top: 8px; font-size: 0.85rem; }}
.data-table th {{ background: #1e2030; padding: 8px 10px; text-align: left; font-weight: 600; color: #9498b3; }}
.data-table td {{ padding: 6px 10px; border-bottom: 1px solid #2a2d3e; }}
.data-table tr.suspicious td {{ background: rgba(248,113,113,0.1); }}
.pass {{ color: #34d399; font-weight: 600; }}
.fail {{ color: #f87171; font-weight: 600; }}
.none {{ color: #6b6f8a; }}
.alert {{ padding: 10px 14px; border-radius: 6px; margin: 6px 0; font-size: 0.85rem; }}
.alert-high {{ background: rgba(248,113,113,0.15); border-left: 3px solid #f87171; }}
.alert-medium {{ background: rgba(251,191,36,0.15); border-left: 3px solid #fbbf24; }}
.alert-low {{ background: rgba(52,211,153,0.15); border-left: 3px solid #34d399; }}
code {{ font-family: 'JetBrains Mono', monospace; font-size: 0.8rem; background: #1e2030; padding: 2px 4px; border-radius: 3px; }}
ul {{ margin: 6px 0; padding-left: 20px; }}
li {{ font-size: 0.85rem; margin: 2px 0; }}
.footer {{ margin-top: 30px; text-align: center; color: #6b6f8a; font-size: 0.75rem; }}
</style>
</head>
<body>
<div class="container">
<h1>MailSentry Investigation Report</h1>
<p class="meta">Generated: {datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S UTC')}</p>

<h2>Summary</h2>
<table class="data-table">
<tr><th>Field</th><th>Value</th></tr>
<tr><td>Subject</td><td>{esc(result.get('subject', ''))}</td></tr>
<tr><td>From</td><td>{esc(result.get('from_address', ''))}</td></tr>
<tr><td>To</td><td>{esc(result.get('to_address', ''))}</td></tr>
<tr><td>Date</td><td>{esc(result.get('date', ''))}</td></tr>
<tr><td>Message-ID</td><td><code>{esc(result.get('message_id', ''))}</code></td></tr>
</table>

<h2>Threat Score</h2>
<span class="verdict-badge">{verdict.upper()} — {total:.0f}/100</span>
<div class="score-bar"><div class="score-fill"></div></div>
<ul>{reasons_html}</ul>

<h2>Authentication</h2>
{auth_html}

<h2>Spoof Indicators</h2>
{spoofs_html if spoofs_html else '<p style="color:#6b6f8a">No spoofing indicators detected.</p>'}

<h2>Received Header Chain</h2>
<table class="data-table">
<tr><th>#</th><th>Server</th><th>IP</th><th>By</th><th>Protocol</th><th>Timestamp</th></tr>
{hops_html}
</table>

<h2>URLs ({len(result.get('urls', []))})</h2>
<table class="data-table">
<tr><th>URL (defanged)</th><th>Domain</th><th>Suspicious</th><th>Reason</th></tr>
{urls_html if urls_html else '<tr><td colspan="4">No URLs found</td></tr>'}
</table>

<h2>Attachments ({len(result.get('attachments', []))})</h2>
<table class="data-table">
<tr><th>Filename</th><th>Size</th><th>SHA256</th><th>Flags</th><th>Duplicate</th></tr>
{attachments_html if attachments_html else '<tr><td colspan="5">No attachments</td></tr>'}
</table>

<div class="footer">
<p>MailSentry — Email Forensics &amp; Phishing Investigation Platform</p>
</div>
</div>
</body>
</html>"""

    @staticmethod
    def _auth_class(result: str) -> str:
        if result == "pass":
            return "pass"
        elif result in ("fail", "softfail"):
            return "fail"
        return "none"


def esc(text: str) -> str:
    return html.escape(str(text)) if text else ""
