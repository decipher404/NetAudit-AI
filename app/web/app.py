import os
from flask import Flask, render_template_string, request, send_file
from itsdangerous import BadSignature, URLSafeSerializer

from app.ai.analyzer import analyze_findings
from app.scanner.engine import run_assessment
from app.storage.db import export_html_report, get_scan_report, init_db, list_scan_reports, save_scan_report

app = Flask(__name__)
app.config["SECRET_KEY"] = os.getenv("FLASK_SECRET_KEY", "netaudit-ai-change-in-production")
init_db()

_token_serializer = URLSafeSerializer(app.config["SECRET_KEY"], salt="netaudit-report-dl")

FOOTER_HTML = """
<footer class="footer">
  Designed and developed by <a href="https://decipher404.com" target="_blank" rel="noopener noreferrer">decipher404</a>
</footer>
"""

PAGE_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <meta name="description" content="NetAudit AI - Automated non-destructive web application security assessment, HTTP security header checks, cookie analysis, and remediation reports." />
  <title>NetAudit AI - Web Application Security Assessment</title>
  <style>
    :root {
      --bg: #050811;
      --bg-grad: radial-gradient(1100px 520px at 50% -10%, rgba(37, 99, 235, 0.22), rgba(5, 8, 17, 0) 70%);
      --panel: rgba(12, 20, 38, 0.88);
      --panel-elev: rgba(17, 29, 54, 0.92);
      --border: rgba(148, 163, 184, 0.15);
      --border-strong: rgba(148, 163, 184, 0.26);
      --text: #e2e8f0;
      --text-bright: #f8fafc;
      --muted: #94a3b8;
      --accent: #38bdf8;
      --accent-2: #2563eb;
      --ok: #22c55e;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      font-family: "Inter", "Segoe UI", system-ui, -apple-system, sans-serif;
      background-color: var(--bg);
      background-image: var(--bg-grad);
      color: var(--text);
      min-height: 100vh;
      -webkit-font-smoothing: antialiased;
    }
    .wrap {
      max-width: 1040px;
      margin: 0 auto;
      padding: 30px 20px 28px;
    }
    .topbar {
      display: flex;
      flex-wrap: wrap;
      justify-content: space-between;
      align-items: center;
      gap: 14px;
      margin-bottom: 24px;
      padding-bottom: 16px;
      border-bottom: 1px solid var(--border);
    }
    .brand-title {
      margin: 0;
      font-size: 26px;
      font-weight: 800;
      letter-spacing: -0.025em;
      color: var(--text-bright);
    }
    .brand-sub {
      margin: 4px 0 0;
      font-size: 13px;
      color: var(--muted);
    }
    .status-group {
      display: flex;
      align-items: center;
      gap: 10px;
    }
    .pill-live {
      font-size: 12px;
      font-weight: 600;
      color: #86efac;
      background: rgba(34, 197, 94, 0.11);
      border: 1px solid rgba(34, 197, 94, 0.28);
      padding: 6px 12px;
      border-radius: 999px;
    }
    .pill-mode {
      font-size: 12px;
      font-weight: 600;
      color: #7dd3fc;
      background: rgba(56, 189, 248, 0.1);
      border: 1px solid rgba(56, 189, 248, 0.24);
      padding: 6px 12px;
      border-radius: 999px;
    }
    .kpi-grid {
      display: grid;
      grid-template-columns: repeat(3, 1fr);
      gap: 14px;
      margin-bottom: 24px;
    }
    .kpi {
      position: relative;
      background: var(--panel);
      border: 1px solid var(--border);
      border-radius: 14px;
      padding: 18px 20px;
      overflow: hidden;
      transition: border-color 0.2s ease, transform 0.2s ease;
    }
    .kpi:hover {
      border-color: var(--border-strong);
      transform: translateY(-1px);
    }
    .kpi::before {
      content: "";
      position: absolute;
      top: 0; left: 0; right: 0;
      height: 2px;
      background: var(--kpi-bar, rgba(56, 189, 248, 0.45));
    }
    .kpi-top {
      display: flex;
      justify-content: space-between;
      align-items: center;
      margin-bottom: 10px;
    }
    .kpi-lbl {
      font-size: 12px;
      font-weight: 600;
      letter-spacing: 0.03em;
      text-transform: uppercase;
      color: var(--muted);
    }
    .kpi-icon { font-size: 15px; opacity: 0.9; }
    .kpi-num {
      font-size: 28px;
      font-weight: 800;
      color: var(--text-bright);
      letter-spacing: -0.02em;
      line-height: 1.05;
    }
    .section-hdr {
      margin: 24px 0 12px;
      display: flex;
      flex-wrap: wrap;
      justify-content: space-between;
      align-items: center;
      gap: 12px;
    }
    .section-title {
      margin: 0;
      font-size: 17px;
      font-weight: 700;
      color: var(--text-bright);
      letter-spacing: -0.01em;
    }
    .card {
      background: var(--panel);
      border: 1px solid var(--border);
      border-radius: 14px;
      padding: 20px;
      margin-bottom: 16px;
      box-shadow: 0 10px 28px rgba(0, 0, 0, 0.22);
    }
    .field-lbl {
      display: block;
      font-size: 11px;
      font-weight: 700;
      letter-spacing: 0.07em;
      text-transform: uppercase;
      color: var(--muted);
      margin-bottom: 8px;
    }
    .scan-row {
      display: flex;
      gap: 12px;
      align-items: stretch;
      flex-wrap: wrap;
    }
    .scan-input {
      flex: 1 1 380px;
      padding: 12px 15px;
      border-radius: 10px;
      border: 1px solid var(--border-strong);
      background: rgba(5, 8, 17, 0.85);
      color: var(--text-bright);
      font-size: 14px;
      outline: none;
      transition: border-color 0.18s ease, box-shadow 0.18s ease;
    }
    .scan-input:focus {
      border-color: var(--accent);
      box-shadow: 0 0 0 3px rgba(56, 189, 248, 0.16);
    }
    .btn {
      padding: 12px 20px;
      border-radius: 10px;
      border: none;
      background: linear-gradient(135deg, var(--accent-2), var(--accent));
      color: #ffffff;
      font-weight: 700;
      font-size: 13px;
      letter-spacing: 0.01em;
      cursor: pointer;
      box-shadow: 0 6px 18px rgba(37, 99, 235, 0.32);
      transition: transform 0.15s ease, filter 0.15s ease;
    }
    .btn:hover { filter: brightness(1.07); transform: translateY(-1px); }
    .btn:active { transform: translateY(0); }
    .btn-download {
      display: inline-flex;
      align-items: center;
      gap: 7px;
      padding: 8px 14px;
      border-radius: 9px;
      border: 1px solid rgba(56, 189, 248, 0.38);
      background: rgba(56, 189, 248, 0.12);
      color: #7dd3fc;
      font-size: 12px;
      font-weight: 700;
      text-decoration: none;
      transition: background 0.15s ease, border-color 0.15s ease;
    }
    .btn-download:hover {
      background: rgba(56, 189, 248, 0.2);
      border-color: rgba(56, 189, 248, 0.6);
      text-decoration: none;
    }
    .err {
      margin-top: 12px;
      padding: 11px 14px;
      border-radius: 10px;
      background: rgba(239, 68, 68, 0.12);
      border: 1px solid rgba(239, 68, 68, 0.35);
      color: #fca5a5;
      font-size: 13px;
    }
    .meta-bar {
      display: flex;
      flex-wrap: wrap;
      gap: 10px 20px;
      align-items: center;
      font-size: 12px;
      color: var(--muted);
      margin-bottom: 14px;
      padding-bottom: 12px;
      border-bottom: 1px solid var(--border);
    }
    .meta-bar strong { color: var(--text-bright); font-weight: 600; }
    .wp-badge {
      font-size: 11px;
      font-weight: 700;
      padding: 3px 9px;
      border-radius: 999px;
      margin-left: 4px;
    }
    .wp-yes {
      background: rgba(245, 158, 11, 0.16);
      color: #fcd34d;
      border: 1px solid rgba(245, 158, 11, 0.35);
    }
    .wp-no {
      background: rgba(148, 163, 184, 0.14);
      color: #cbd5e1;
      border: 1px solid rgba(148, 163, 184, 0.25);
    }
    table { width: 100%; border-collapse: collapse; }
    th, td {
      padding: 12px 10px;
      text-align: left;
      border-bottom: 1px solid var(--border);
      font-size: 13px;
    }
    tbody tr:last-child td { border-bottom: none; }
    tbody tr:hover { background: rgba(148, 163, 184, 0.04); }
    th {
      color: var(--muted);
      font-size: 11px;
      text-transform: uppercase;
      letter-spacing: 0.06em;
      font-weight: 700;
    }
    .sev {
      font-size: 11px;
      font-weight: 700;
      padding: 3px 10px;
      border-radius: 999px;
      display: inline-block;
    }
    .sev.High { background: rgba(239, 68, 68, 0.16); color: #fca5a5; border: 1px solid rgba(239, 68, 68, 0.3); }
    .sev.Medium { background: rgba(245, 158, 11, 0.16); color: #fcd34d; border: 1px solid rgba(245, 158, 11, 0.3); }
    .sev.Low { background: rgba(56, 189, 248, 0.15); color: #7dd3fc; border: 1px solid rgba(56, 189, 248, 0.28); }
    .sev.Info { background: rgba(167, 139, 250, 0.15); color: #ddd6fe; border: 1px solid rgba(167, 139, 250, 0.28); }
    .ai-banner {
      background: linear-gradient(135deg, rgba(37, 99, 235, 0.16), rgba(15, 23, 42, 0.85));
      border: 1px solid rgba(96, 165, 250, 0.24);
      border-radius: 11px;
      padding: 14px 16px;
      margin-bottom: 14px;
    }
    .ai-title {
      font-weight: 700;
      font-size: 14px;
      color: var(--text-bright);
      margin-bottom: 3px;
    }
    .ai-sub { font-size: 13px; color: var(--muted); }
    .finding-item {
      background: var(--panel-elev);
      border: 1px solid var(--border);
      border-left: 3px solid var(--accent);
      border-radius: 10px;
      padding: 14px 16px;
      margin-bottom: 10px;
    }
    .finding-item:last-child { margin-bottom: 0; }
    .finding-item.sev-high { border-left-color: #ef4444; }
    .finding-item.sev-medium { border-left-color: #f59e0b; }
    .finding-item.sev-low { border-left-color: #38bdf8; }
    .finding-item.sev-info { border-left-color: #a78bfa; }
    .finding-head {
      display: flex;
      align-items: center;
      gap: 8px;
      flex-wrap: wrap;
      font-size: 14px;
      font-weight: 700;
      color: var(--text-bright);
    }
    .f-row { font-size: 13px; color: #cbd5e1; margin-top: 6px; line-height: 1.48; }
    .f-row strong { color: #e2e8f0; }
    .empty-state { font-size: 13px; color: var(--muted); padding: 4px 0; }
    a { color: var(--accent); text-decoration: none; }
    a:hover { text-decoration: underline; }
    .footer {
      margin-top: 28px;
      padding-top: 16px;
      border-top: 1px solid var(--border);
      text-align: center;
      font-size: 13px;
      color: var(--muted);
    }
    .footer a { color: #7dd3fc; font-weight: 600; }
    @media (max-width: 760px) {
      .kpi-grid { grid-template-columns: 1fr; }
      .btn { width: 100%; }
    }
  </style>
</head>
<body>
  <div class="wrap">
    <header class="topbar">
      <div>
        <h1 class="brand-title">NetAudit AI</h1>
        <p class="brand-sub">Automated Non-Destructive Web Application Security &amp; Posture Scanner</p>
      </div>
      <div class="status-group">
        <span class="pill-mode">Non-Destructive</span>
        <span class="pill-live">Dashboard</span>
      </div>
    </header>

    <section class="kpi-grid" aria-label="Assessment Metrics">
      <div class="kpi" style="--kpi-bar: linear-gradient(90deg, #2563eb, #38bdf8);">
        <div class="kpi-top">
          <span class="kpi-lbl">Active Scan</span>
          <span class="kpi-icon" style="color:#60a5fa;">&#127760;</span>
        </div>
        <div class="kpi-num">{{ kpi_scans }}</div>
      </div>
      <div class="kpi" style="--kpi-bar: linear-gradient(90deg, #d97706, #fbbf24);">
        <div class="kpi-top">
          <span class="kpi-lbl">Findings</span>
          <span class="kpi-icon" style="color:#f59e0b;">&#9888;</span>
        </div>
        <div class="kpi-num">{{ kpi_findings }}</div>
      </div>
      <div class="kpi" style="--kpi-bar: linear-gradient(90deg, #16a34a, #4ade80);">
        <div class="kpi-top">
          <span class="kpi-lbl">Clean Baseline</span>
          <span class="kpi-icon" style="color:#22c55e;">&#10004;</span>
        </div>
        <div class="kpi-num">{{ kpi_passed }}</div>
      </div>
    </section>

    <div class="section-hdr">
      <h2 class="section-title">Website Assessment</h2>
    </div>
    <div class="card">
      <form method="POST" action="/">
        <label class="field-lbl" for="target_url">Enter Authorized Website URL</label>
        <div class="scan-row">
          <input
            id="target_url"
            class="scan-input"
            type="text"
            name="target_url"
            placeholder="https://example.com"
            value="{{ target_url or '' }}"
            required
          />
          <button class="btn" type="submit">Start Security Assessment</button>
        </div>
      </form>
      {% if error %}
        <div class="err"><strong>Notice:</strong> {{ error }}</div>
      {% endif %}
    </div>

    <div class="section-hdr">
      <h2 class="section-title">Assessment Results</h2>
      {% if result and result.ok and download_token %}
        <a class="btn-download" href="/report/{{ download_token }}">&#8595; Download Report</a>
      {% endif %}
    </div>
    <div class="card">
      {% if result and result.ok %}
        <div class="meta-bar">
          <span>Target: <strong>{{ result.final_url }}</strong></span>
          <span>HTTP Status: <strong>{{ result.status_code or 'N/A' }}</strong></span>
          <span>
            Built using WordPress:
            {% if result.wp_detected %}
              <span class="wp-badge wp-yes">Yes</span>
            {% else %}
              <span class="wp-badge wp-no">No</span>
            {% endif %}
          </span>
        </div>
      {% endif %}
      <table>
        <thead>
          <tr>
            <th>Finding</th>
            <th style="width:140px;">Severity</th>
          </tr>
        </thead>
        <tbody>
          {% for f in findings %}
          <tr>
            <td><strong>{{ f.title }}</strong></td>
            <td><span class="sev {{ f.severity }}">{{ f.severity }}</span></td>
          </tr>
          {% else %}
          <tr><td colspan="2" class="empty-state">Run an assessment above to inspect current scan findings.</td></tr>
          {% endfor %}
        </tbody>
      </table>
    </div>

    <div class="section-hdr">
      <h2 class="section-title">AI Security Analysis</h2>
    </div>
    <div class="card">
      <div class="ai-banner">
        <div class="ai-title">&#10024; AI-generated recommendations</div>
        <div class="ai-sub">Explanation, potential impact, evidence and remediation guidance for each finding.</div>
      </div>
      {% for f in findings %}
        <div class="finding-item sev-{{ f.severity | lower }}">
          <div class="finding-head">
            <span class="sev {{ f.severity }}">{{ f.severity }}</span>
            <span>{{ f.title }}</span>
          </div>
          <div class="f-row"><strong>Evidence:</strong> {{ f.evidence }}</div>
          <div class="f-row"><strong>Potential Impact:</strong> {{ f.impact }}</div>
          <div class="f-row"><strong>Remediation Guidance:</strong> {{ f.remediation }}</div>
        </div>
      {% else %}
        <div class="empty-state">Start a scan to view structured guidance for the current target.</div>
      {% endfor %}
    </div>

    {{ footer_html | safe }}
  </div>
</body>
</html>
"""

ADMIN_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>NetAudit AI - Admin Audit Console</title>
  <style>
    body {
      margin: 0;
      font-family: "Inter", "Segoe UI", system-ui, sans-serif;
      background: #050811;
      color: #e2e8f0;
      padding: 28px 20px;
    }
    .wrap { max-width: 1120px; margin: 0 auto; }
    h1 { margin: 0 0 8px; font-size: 24px; color: #f8fafc; }
    .sub { color: #94a3b8; font-size: 13px; margin-bottom: 20px; }
    .card {
      background: #0c1426;
      border: 1px solid rgba(148, 163, 184, 0.16);
      border-radius: 14px;
      padding: 18px;
      overflow-x: auto;
    }
    table { width: 100%; border-collapse: collapse; }
    th, td {
      padding: 10px 10px;
      text-align: left;
      border-bottom: 1px solid rgba(148, 163, 184, 0.14);
      font-size: 13px;
    }
    th { color: #94a3b8; font-size: 11px; text-transform: uppercase; letter-spacing: 0.06em; }
    a { color: #38bdf8; text-decoration: none; }
    a:hover { text-decoration: underline; }
    .footer {
      margin-top: 24px;
      text-align: center;
      font-size: 13px;
      color: #94a3b8;
    }
  </style>
</head>
<body>
  <div class="wrap">
    <h1>NetAudit AI — Admin Audit Console</h1>
    <div class="sub">Restricted administrative view of persisted assessments and generated reports.</div>
    <div class="card">
      <table>
        <thead>
          <tr>
            <th>ID</th>
            <th>Timestamp (UTC)</th>
            <th>Target URL</th>
            <th>Final URL</th>
            <th>Status</th>
            <th>WordPress</th>
            <th>Findings</th>
            <th>Report</th>
          </tr>
        </thead>
        <tbody>
          {% for r in reports %}
          <tr>
            <td>#{{ r.id }}</td>
            <td>{{ r.created_at }}</td>
            <td>{{ r.target_url }}</td>
            <td>{{ r.final_url }}</td>
            <td>{{ r.status_code or 'N/A' }}</td>
            <td>{{ 'Yes' if r.wp_detected else 'No' }}</td>
            <td>{{ r.summary.total }}</td>
            <td><a href="/download/{{ r.id }}?key={{ admin_key }}">Download</a></td>
          </tr>
          {% else %}
          <tr><td colspan="8" style="color:#94a3b8;">No persisted scans yet.</td></tr>
          {% endfor %}
        </tbody>
      </table>
    </div>
    {{ footer_html | safe }}
  </div>
</body>
</html>
"""


def _parse_allowed_hosts() -> set[str] | None:
    raw = os.getenv("ALLOWED_HOSTS", "").strip()
    if not raw:
        return None
    return {h.strip().lower() for h in raw.split(",") if h.strip()}


def _is_authorized_admin() -> bool:
    expected = os.getenv("ADMIN_TOKEN", "").strip()
    if not expected:
        return False
    provided = (request.headers.get("X-Admin-Token") or request.args.get("key") or "").strip()
    return bool(provided) and provided == expected


@app.route("/", methods=["GET", "POST"])
def index():
    target_url = ""
    error = None
    result = None
    findings = []
    download_token = None

    if request.method == "POST":
        target_url = (request.form.get("target_url") or "").strip()
        allowed_hosts = _parse_allowed_hosts()
        scan_out = run_assessment(target_url, allowed_hosts=allowed_hosts)

        if not scan_out.get("ok"):
            error = scan_out.get("error", "Invalid target URL.")
        else:
            ai_out = analyze_findings(scan_out.get("findings", []))
            findings = ai_out.get("findings", [])
            result = scan_out
            report_id = save_scan_report(
                target_url=scan_out["target"],
                final_url=scan_out["final_url"],
                status_code=scan_out.get("status_code"),
                wp_detected=scan_out.get("wp_detected", False),
                summary=scan_out.get("summary", {}),
                findings=findings,
            )
            if report_id:
                download_token = _token_serializer.dumps({"id": report_id})

    kpi_scans = 1 if (result and result.get("ok")) else 0
    kpi_findings = int(((result or {}).get("summary") or {}).get("total", 0) or 0) if (result and result.get("ok")) else 0
    kpi_passed = 1 if (result and result.get("ok") and kpi_findings == 0) else 0

    return render_template_string(
        PAGE_TEMPLATE,
        target_url=target_url,
        error=error,
        result=result,
        findings=findings,
        download_token=download_token,
        kpi_scans=kpi_scans,
        kpi_findings=kpi_findings,
        kpi_passed=kpi_passed,
        footer_html=FOOTER_HTML,
    )


@app.route("/report/<token>", methods=["GET"])
def download_signed_report(token: str):
    try:
        payload = _token_serializer.loads(token)
        report_id = int(payload.get("id", 0))
    except (BadSignature, TypeError, ValueError):
        return "Invalid or expired report link", 403

    report = get_scan_report(report_id)
    if not report:
        return "Report not found", 404
    file_path = export_html_report(report)
    return send_file(file_path, as_attachment=True, download_name=file_path.name)


@app.route("/admin", methods=["GET"])
def admin_console():
    if not _is_authorized_admin():
        return "Unauthorized", 403
    reports = list_scan_reports(limit=50)
    admin_key = (request.args.get("key") or "").strip()
    return render_template_string(
        ADMIN_TEMPLATE,
        reports=reports,
        admin_key=admin_key,
        footer_html=FOOTER_HTML,
    )


@app.route("/download/<int:report_id>", methods=["GET"])
def download_report_admin(report_id: int):
    if not _is_authorized_admin():
        return "Unauthorized", 403
    report = get_scan_report(report_id)
    if not report:
        return "Report not found", 404
    file_path = export_html_report(report)
    return send_file(file_path, as_attachment=True, download_name=file_path.name)


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=True)