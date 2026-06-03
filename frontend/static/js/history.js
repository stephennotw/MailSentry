/* MailSentry — History page */

const VERDICT_COLORS = {
    critical: "#ef4444",
    high: "#f97316",
    medium: "#eab308",
    low: "#22c55e",
    clean: "#6b7280",
};

document.addEventListener("DOMContentLoaded", loadHistory);

async function loadHistory() {
    const container = document.getElementById("historyList");
    try {
        const resp = await fetch("/api/history");
        const data = await resp.json();

        if (!data.length) {
            container.innerHTML = '<p class="empty-msg">No analyses yet. Go to <a href="/" style="color:var(--accent)">Analyze</a> to upload an .eml file.</p>';
            return;
        }

        container.innerHTML = data.map(item => `
            <div class="history-row" onclick="window.location.href='/'">
                <span class="history-verdict" style="background:${VERDICT_COLORS[item.verdict] || '#6b7280'}">
                    ${(item.verdict || "clean").toUpperCase()} ${Math.round(item.score || 0)}
                </span>
                <span class="history-subject">${esc(item.subject || "(no subject)")}</span>
                <span class="history-from">${esc(item.from_address || "")}</span>
                <span class="history-time">${formatTime(item.timestamp)}</span>
            </div>
        `).join("");
    } catch (err) {
        container.innerHTML = `<p class="empty-msg">Failed to load history: ${err.message}</p>`;
    }
}

function formatTime(iso) {
    if (!iso) return "";
    try {
        const d = new Date(iso);
        return d.toLocaleString();
    } catch {
        return iso;
    }
}

function esc(text) {
    const div = document.createElement("div");
    div.textContent = text || "";
    return div.innerHTML;
}
