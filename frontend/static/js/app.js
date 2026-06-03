/* MailSentry — Main analysis UI */

let currentResult = null;

document.addEventListener("DOMContentLoaded", () => {
    const dropzone = document.getElementById("dropzone");
    const fileInput = document.getElementById("fileInput");

    dropzone.addEventListener("click", () => fileInput.click());
    dropzone.addEventListener("dragover", (e) => { e.preventDefault(); dropzone.classList.add("drag-over"); });
    dropzone.addEventListener("dragleave", () => dropzone.classList.remove("drag-over"));
    dropzone.addEventListener("drop", (e) => {
        e.preventDefault();
        dropzone.classList.remove("drag-over");
        if (e.dataTransfer.files.length) handleFile(e.dataTransfer.files[0]);
    });
    fileInput.addEventListener("change", () => { if (fileInput.files.length) handleFile(fileInput.files[0]); });

    document.getElementById("reportBtn").addEventListener("click", () => {
        if (currentResult) window.open(`/api/report/${currentResult.id}`, "_blank");
    });
    document.getElementById("exportJsonBtn").addEventListener("click", () => {
        if (currentResult) downloadExport("json");
    });
    document.getElementById("exportCsvBtn").addEventListener("click", () => {
        if (currentResult) downloadExport("csv");
    });
    document.getElementById("exportStixBtn").addEventListener("click", () => {
        if (currentResult) downloadExport("stix");
    });
});

async function handleFile(file) {
    if (!file.name.toLowerCase().endsWith(".eml")) {
        alert("Only .eml files are supported.");
        return;
    }

    document.getElementById("dropzone").style.display = "none";
    document.getElementById("results").style.display = "none";
    document.getElementById("loading").style.display = "block";

    const formData = new FormData();
    formData.append("file", file);

    try {
        const resp = await fetch("/api/analyze", { method: "POST", body: formData });
        if (!resp.ok) {
            const err = await resp.json();
            throw new Error(err.detail || "Analysis failed");
        }
        currentResult = await resp.json();
        renderResults(currentResult);
    } catch (err) {
        alert(`Error: ${err.message}`);
        document.getElementById("dropzone").style.display = "block";
    } finally {
        document.getElementById("loading").style.display = "none";
    }
}

function renderResults(r) {
    document.getElementById("results").style.display = "block";

    // Score banner
    const ts = r.threat_score || {};
    const verdict = ts.verdict || "clean";
    const total = ts.total || 0;
    const badge = document.getElementById("verdictBadge");
    badge.textContent = verdict.toUpperCase();
    badge.className = `verdict-badge verdict-${verdict}`;
    document.getElementById("scoreNumber").textContent = `${Math.round(total)}/100`;

    // Summary table
    document.getElementById("summaryTable").innerHTML = `
        <tr><th>Subject</th><td>${esc(r.subject)}</td></tr>
        <tr><th>From</th><td>${esc(r.from_address)}</td></tr>
        <tr><th>To</th><td>${esc(r.to_address)}</td></tr>
        <tr><th>Date</th><td>${esc(r.date)}</td></tr>
        <tr><th>Message-ID</th><td><code>${esc(r.message_id)}</code></td></tr>
    `;

    // Score breakdown
    const bars = [
        { label: "Auth", score: ts.auth_score || 0, max: 25, color: "#f87171" },
        { label: "Spoof", score: ts.spoof_score || 0, max: 25, color: "#fb923c" },
        { label: "URLs", score: ts.url_score || 0, max: 20, color: "#fbbf24" },
        { label: "Domain", score: ts.domain_score || 0, max: 15, color: "#60a5fa" },
        { label: "Urgency", score: ts.urgency_score || 0, max: 10, color: "#a78bfa" },
        { label: "Attach.", score: ts.attachment_score || 0, max: 5, color: "#34d399" },
    ];
    document.getElementById("scoreBars").innerHTML = bars.map(b => `
        <div class="score-bar-row">
            <span class="score-bar-label">${b.label}</span>
            <div class="score-bar-track">
                <div class="score-bar-fill" style="width:${(b.score/b.max)*100}%;background:${b.color}"></div>
            </div>
            <span class="score-bar-value">${b.score.toFixed(0)}</span>
        </div>`).join("");

    document.getElementById("scoreReasons").innerHTML = (ts.reasons || []).length
        ? "<ul>" + ts.reasons.map(r => `<li>${esc(r)}</li>`).join("") + "</ul>"
        : "<p style='color:var(--text-muted)'>No risk factors detected.</p>";

    // Auth results
    const auth = r.auth_result || {};
    const authExp = r.auth_explanations || {};
    document.getElementById("authResults").innerHTML = ["spf", "dkim", "dmarc"].map(proto => {
        const val = auth[proto] || "none";
        const cls = val === "pass" ? "auth-pass" : (val === "fail" || val === "softfail") ? "auth-fail" : "auth-none";
        return `<div class="auth-badge ${cls}">
            <span class="label">${proto.toUpperCase()}</span>
            <span>${val.toUpperCase()}</span>
            <span class="explain">${esc(authExp[proto] || "")}</span>
        </div>`;
    }).join("");

    // Spoof indicators
    const spoofs = r.spoof_indicators || [];
    document.getElementById("spoofResults").innerHTML = spoofs.length
        ? spoofs.map(s => `<div class="spoof-alert spoof-${s.severity}">
            <strong>${esc(s.field_name)}</strong>: ${esc(s.description)}
          </div>`).join("")
        : "<p style='color:var(--text-muted)'>No spoofing indicators detected.</p>";

    // Hop chain
    const hops = r.received_hops || [];
    document.getElementById("hopChain").innerHTML = hops.map((h, i) => `
        ${i > 0 ? '<div class="hop-arrow">↓</div>' : ''}
        <div class="hop-item">
            <span class="hop-number">${h.hop_number}</span>
            <span class="hop-server">${esc(h.server || "unknown")}</span>
            ${h.from_ip ? `<span class="hop-ip">${esc(h.from_ip)}</span>` : ''}
            ${h.by_server ? `→ <span class="hop-server">${esc(h.by_server)}</span>` : ''}
            ${h.protocol ? `<span class="hop-proto">${esc(h.protocol)}</span>` : ''}
            <span class="hop-time">${esc(h.timestamp || "")}</span>
        </div>
    `).join("") || "<p style='color:var(--text-muted)'>No Received headers found.</p>";

    // URLs
    const urls = r.urls || [];
    document.getElementById("urlsTable").innerHTML = urls.length
        ? `<tr><th>URL (defanged)</th><th>Domain</th><th>Suspicious</th><th>Reason</th></tr>` +
          urls.map(u => `<tr class="${u.suspicious ? 'suspicious' : ''}">
            <td><code>${esc(u.defanged)}</code></td>
            <td>${esc(u.domain)}</td>
            <td>${u.suspicious ? '⚠ Yes' : 'No'}</td>
            <td>${esc(u.reason)}</td>
          </tr>`).join("")
        : "<tr><td>No URLs found in email body.</td></tr>";

    // Attachments
    const atts = r.attachments || [];
    document.getElementById("attachTable").innerHTML = atts.length
        ? `<tr><th>Filename</th><th>Type</th><th>Size</th><th>SHA256</th><th>Flags</th></tr>` +
          atts.map(a => `<tr>
            <td>${esc(a.filename)}</td>
            <td>${esc(a.content_type)}</td>
            <td>${formatBytes(a.size)}</td>
            <td><code>${esc((a.sha256 || "").substring(0, 16))}...</code>
                <a href="https://www.virustotal.com/gui/file/${a.sha256}" target="_blank" style="font-size:0.7rem;color:var(--blue);margin-left:4px">VT</a>
            </td>
            <td>${(a.yara_matches || []).join(", ") || "None"}${a.is_duplicate ? " | DUPLICATE" : ""}</td>
          </tr>`).join("")
        : "<tr><td>No attachments found.</td></tr>";

    // Domain intel
    const di = r.domain_intel;
    if (di) {
        document.getElementById("domainCard").style.display = "block";
        document.getElementById("domainTable").innerHTML = `
            <tr><th>Domain</th><td>${esc(di.domain)}</td></tr>
            <tr><th>Registrar</th><td>${esc(di.registrar || "Unknown")}</td></tr>
            <tr><th>Created</th><td>${esc(di.creation_date || "Unknown")}${di.is_new ? ' <strong style="color:var(--red)">NEW DOMAIN (&lt;30 days)</strong>' : ''}</td></tr>
            <tr><th>Age</th><td>${di.age_days >= 0 ? di.age_days + " days" : "Unknown"}</td></tr>
            <tr><th>MX Records</th><td>${(di.mx_records || []).join(", ") || "None"}</td></tr>
            <tr><th>SPF Record</th><td><code>${esc(di.spf_record || "Not found")}</code></td></tr>
            <tr><th>DMARC Record</th><td><code>${esc(di.dmarc_record || "Not found")}</code></td></tr>
            <tr><th>Nameservers</th><td>${(di.nameservers || []).join(", ") || "Unknown"}</td></tr>
        `;
    }

    // Urgency
    const urg = r.urgency;
    if (urg && urg.matches && urg.matches.length > 0) {
        document.getElementById("urgencyCard").style.display = "block";
        document.getElementById("urgencyResults").innerHTML =
            `<p style="margin-bottom:8px">Urgency Score: <strong>${urg.score}/10</strong> (${urg.verdict})</p>` +
            urg.matches.map(m => `<span class="urgency-match">
                <span class="kw">${esc(m.keyword)}</span>
                <span class="cat">${m.category} ×${m.count}</span>
            </span>`).join("");
    }

    // IP links
    const ipLinks = r.ip_links;
    if (ipLinks && Object.keys(ipLinks).length > 0) {
        document.getElementById("ipCard").style.display = "block";
        document.getElementById("ipLinks").innerHTML = Object.entries(ipLinks).map(([ip, links]) => `
            <div class="ip-link-group">
                <div class="ip">${esc(ip)}</div>
                ${Object.entries(links).map(([name, url]) =>
                    `<a href="${url}" target="_blank">${name}</a>`
                ).join("")}
            </div>
        `).join("");
    }
}

async function downloadExport(fmt) {
    if (!currentResult) return;
    try {
        const resp = await fetch(`/api/export/${currentResult.id}/${fmt}`);
        if (!resp.ok) throw new Error("Export failed");
        const data = await resp.json();
        const content = data.data || JSON.stringify(data);
        const blob = new Blob([content], { type: "text/plain" });
        const a = document.createElement("a");
        a.href = URL.createObjectURL(blob);
        a.download = `mailsentry_iocs.${fmt === "stix" ? "json" : fmt}`;
        a.click();
        URL.revokeObjectURL(a.href);
    } catch (err) {
        alert(`Export failed: ${err.message}`);
    }
}

function formatBytes(bytes) {
    if (bytes === 0) return "0 B";
    const k = 1024;
    const sizes = ["B", "KB", "MB"];
    const i = Math.floor(Math.log(bytes) / Math.log(k));
    return parseFloat((bytes / Math.pow(k, i)).toFixed(1)) + " " + sizes[i];
}

function esc(text) {
    const div = document.createElement("div");
    div.textContent = text || "";
    return div.innerHTML;
}
