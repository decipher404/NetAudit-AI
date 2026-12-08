import json
import os
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_SQLITE_PATH = PROJECT_ROOT / "scans.db"
REPORTS_DIR = PROJECT_ROOT / "reports"


def _esc(value: object) -> str:
    text = "" if value is None else str(value)
    return (
        text.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
        .replace("'", "&#39;")
    )


def _get_database_url() -> str:
    return os.getenv("DATABASE_URL", "").strip()


def _is_postgres() -> bool:
    db_url = _get_database_url().lower()
    return db_url.startswith("postgres://") or db_url.startswith("postgresql://")


def _get_sqlite_path() -> str:
    env_db = os.getenv("SQLITE_PATH", "").strip()
    if env_db:
        return env_db
    return str(DEFAULT_SQLITE_PATH)


def _get_pg_conn():
    import psycopg

    db_url = _get_database_url()
    if db_url.startswith("postgres://"):
        db_url = "postgresql://" + db_url[len("postgres://") :]
    return psycopg.connect(db_url)


def init_db() -> None:
    if _is_postgres():
        with _get_pg_conn() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    CREATE TABLE IF NOT EXISTS scan_reports (
                        id SERIAL PRIMARY KEY,
                        created_at TEXT NOT NULL,
                        target_url TEXT NOT NULL,
                        final_url TEXT NOT NULL,
                        status_code INTEGER,
                        wp_detected BOOLEAN NOT NULL DEFAULT FALSE,
                        summary_json TEXT NOT NULL,
                        findings_json TEXT NOT NULL
                    )
                    """
                )
            conn.commit()
        return

    db_path = _get_sqlite_path()
    Path(db_path).parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(db_path) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS scan_reports (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                created_at TEXT NOT NULL,
                target_url TEXT NOT NULL,
                final_url TEXT NOT NULL,
                status_code INTEGER,
                wp_detected INTEGER NOT NULL DEFAULT 0,
                summary_json TEXT NOT NULL,
                findings_json TEXT NOT NULL
            )
            """
        )
        conn.commit()


def save_scan_report(
    target_url: str,
    final_url: str,
    status_code: int | None,
    wp_detected: bool,
    summary: dict[str, Any],
    findings: list[dict[str, Any]],
) -> int:
    init_db()
    created_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    if _is_postgres():
        with _get_pg_conn() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO scan_reports (
                        created_at, target_url, final_url, status_code, wp_detected, summary_json, findings_json
                    ) VALUES (%s, %s, %s, %s, %s, %s, %s)
                    RETURNING id
                    """,
                    (
                        created_at,
                        target_url,
                        final_url,
                        status_code,
                        bool(wp_detected),
                        json.dumps(summary),
                        json.dumps(findings),
                    ),
                )
                row = cur.fetchone()
            conn.commit()
            return int(row[0]) if row else 0

    with sqlite3.connect(_get_sqlite_path()) as conn:
        cur = conn.execute(
            """
            INSERT INTO scan_reports (
                created_at, target_url, final_url, status_code, wp_detected, summary_json, findings_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                created_at,
                target_url,
                final_url,
                status_code,
                1 if wp_detected else 0,
                json.dumps(summary),
                json.dumps(findings),
            ),
        )
        conn.commit()
        return int(cur.lastrowid or 0)


def list_scan_reports(limit: int = 25) -> list[dict[str, Any]]:
    init_db()

    if _is_postgres():
        with _get_pg_conn() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT id, created_at, target_url, final_url, status_code, wp_detected, summary_json, findings_json
                    FROM scan_reports
                    ORDER BY id DESC
                    LIMIT %s
                    """,
                    (limit,),
                )
                rows = cur.fetchall()

        results: list[dict[str, Any]] = []
        for row in rows:
            results.append(
                {
                    "id": row[0],
                    "created_at": row[1],
                    "target_url": row[2],
                    "final_url": row[3],
                    "status_code": row[4],
                    "wp_detected": bool(row[5]),
                    "summary": json.loads(row[6]),
                    "findings": json.loads(row[7]),
                }
            )
        return results

    with sqlite3.connect(_get_sqlite_path()) as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute(
            "SELECT * FROM scan_reports ORDER BY id DESC LIMIT ?",
            (limit,),
        ).fetchall()

    results = []
    for row in rows:
        results.append(
            {
                "id": row["id"],
                "created_at": row["created_at"],
                "target_url": row["target_url"],
                "final_url": row["final_url"],
                "status_code": row["status_code"],
                "wp_detected": bool(row["wp_detected"]),
                "summary": json.loads(row["summary_json"]),
                "findings": json.loads(row["findings_json"]),
            }
        )
    return results


def get_scan_report(report_id: int) -> dict[str, Any] | None:
    init_db()

    if _is_postgres():
        with _get_pg_conn() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT id, created_at, target_url, final_url, status_code, wp_detected, summary_json, findings_json
                    FROM scan_reports
                    WHERE id = %s
                    """,
                    (report_id,),
                )
                row = cur.fetchone()

        if not row:
            return None

        return {
            "id": row[0],
            "created_at": row[1],
            "target_url": row[2],
            "final_url": row[3],
            "status_code": row[4],
            "wp_detected": bool(row[5]),
            "summary": json.loads(row[6]),
            "findings": json.loads(row[7]),
        }

    with sqlite3.connect(_get_sqlite_path()) as conn:
        conn.row_factory = sqlite3.Row
        row = conn.execute(
            "SELECT * FROM scan_reports WHERE id = ?",
            (report_id,),
        ).fetchone()

    if not row:
        return None

    return {
        "id": row["id"],
        "created_at": row["created_at"],
        "target_url": row["target_url"],
        "final_url": row["final_url"],
        "status_code": row["status_code"],
        "wp_detected": bool(row["wp_detected"]),
        "summary": json.loads(row["summary_json"]),
        "findings": json.loads(row["findings_json"]),
    }


def _derive_posture(summary: dict[str, Any]) -> tuple[str, str, str, str]:
    high = int(summary.get("High", 0) or 0)
    med = int(summary.get("Medium", 0) or 0)
    low = int(summary.get("Low", 0) or 0)
    total = int(summary.get("total", high + med + low) or 0)

    if high > 0:
        return (
            "Elevated Attention Needed",
            "#991b1b",
            "#fef2f2",
            f"{total} item(s) observed including {high} High-severity finding(s). Prioritize high-risk controls first.",
        )
    if med > 0:
        return (
            "Moderate Posture",
            "#92400e",
            "#fffbeb",
            f"{total} posture finding(s) observed ({med} Medium, {low} Low). Addressing medium-severity headers and exposure items will strengthen baseline security.",
        )
    if total > 0:
        return (
            "Baseline Hardening Suggested",
            "#075985",
            "#f0f9ff",
            f"No High or Medium issues were spotted; {total} minor/informational item(s) can be refined as part of routine maintenance.",
        )
    return (
        "Clean Baseline",
        "#065f46",
        "#ecfdf5",
        "No non-destructive configuration or exposure findings were flagged in this assessment.",
    )


def export_html_report(report: dict[str, Any]) -> Path:
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    report_id = report["id"]
    out_path = REPORTS_DIR / f"scan_report_{report_id}.html"

    summary = report.get("summary", {})
    findings = report.get("findings", [])

    posture_label, posture_fg, posture_bg, exec_text = _derive_posture(summary)

    sev_styles = {
        "High": ("#991b1b", "#fee2e2", "#dc2626"),
        "Medium": ("#92400e", "#fef3c7", "#d97706"),
        "Low": ("#075985", "#e0f2fe", "#0284c7"),
        "Info": ("#4338ca", "#e0e7ff", "#4f46e5"),
    }

    cards_list: list[str] = []
    for idx, item in enumerate(findings, start=1):
        sev_raw = str(item.get("severity", "Info"))
        sev_key = sev_raw if sev_raw in sev_styles else "Info"
        fg, bg, accent_c = sev_styles[sev_key]

        sev_esc = _esc(sev_key)
        title_esc = _esc(item.get("title", "Finding"))
        fid_esc = _esc(item.get("id", ""))
        ev_esc = _esc(item.get("evidence", ""))
        imp_esc = _esc(item.get("impact", ""))
        rem_esc = _esc(item.get("remediation", ""))

        cards_list.append(
            f"""
            <article class="finding-card" style="border-left-color:{accent_c};">
              <div class="finding-header">
                <span class="sev-chip" style="color:{fg};background:{bg};">{sev_esc}</span>
                <span class="finding-title">{idx}. {title_esc}</span>
                <span class="finding-code">{fid_esc}</span>
              </div>
              <dl class="finding-grid">
                <dt>Evidence</dt><dd>{ev_esc}</dd>
                <dt>Risk &amp; Impact</dt><dd>{imp_esc}</dd>
                <dt>Recommended Fix</dt><dd>{rem_esc}</dd>
              </dl>
            </article>
            """
        )

    cards_html = "".join(cards_list) if cards_list else '<p style="color:#475569;">No findings detected in this non-destructive scan.</p>'
    target_esc = _esc(report.get("target_url", ""))
    final_esc = _esc(report.get("final_url", ""))
    created_esc = _esc(report.get("created_at", ""))
    wp_esc = "Yes" if report.get("wp_detected") else "No"
    posture_lbl_esc = _esc(posture_label)
    exec_esc = _esc(exec_text)
    tot_esc = _esc(summary.get("total", 0))
    high_esc = _esc(summary.get("High", 0))
    med_esc = _esc(summary.get("Medium", 0))
    low_esc = _esc(summary.get("Low", 0))
    info_esc = _esc(summary.get("Info", 0))

    doc = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>NetAudit AI - Security Assessment Report</title>
  <style>
    :root {{
      --ink: #0f172a;
      --muted: #475569;
      --line: #cbd5e1;
      --surface: #ffffff;
      --tint: #f8fafc;
      --brand: #0f172a;
    }}
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0;
      font-family: "Segoe UI", Inter, Arial, sans-serif;
      background: #e2e8f0;
      color: var(--ink);
      padding: 28px 16px;
      line-height: 1.5;
    }}
    .sheet {{
      max-width: 900px;
      margin: 0 auto;
      background: var(--surface);
      border: 1px solid var(--line);
      border-radius: 12px;
      overflow: hidden;
      box-shadow: 0 12px 30px rgba(15, 23, 42, 0.08);
    }}
    .report-banner {{
      background: var(--brand);
      color: #f8fafc;
      padding: 24px 28px;
      display: flex;
      flex-wrap: wrap;
      justify-content: space-between;
      align-items: flex-start;
      gap: 16px;
    }}
    .kicker {{
      font-size: 11px;
      font-weight: 700;
      letter-spacing: 0.08em;
      text-transform: uppercase;
      color: #7dd3fc;
      margin-bottom: 6px;
    }}
    h1 {{
      margin: 0;
      font-size: 24px;
      letter-spacing: -0.01em;
    }}
    .body-pad {{ padding: 24px 28px; }}
    .meta-table {{
      width: 100%;
      border-collapse: collapse;
      margin-bottom: 20px;
      font-size: 13px;
    }}
    .meta-table td {{
      padding: 8px 10px;
      border-bottom: 1px solid #e2e8f0;
      vertical-align: top;
    }}
    .meta-table td.lbl {{
      width: 165px;
      font-weight: 700;
      color: var(--muted);
    }}
    .exec-box {{
      background: {posture_bg};
      border: 1px solid #cbd5e1;
      border-radius: 10px;
      padding: 16px 18px;
      margin-bottom: 20px;
    }}
    .exec-top {{
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 8px;
      margin-bottom: 8px;
    }}
    .exec-heading {{ font-weight: 700; font-size: 15px; color: var(--ink); }}
    .posture-tag {{
      font-size: 12px;
      font-weight: 700;
      color: {posture_fg};
      background: #ffffff;
      border: 1px solid currentColor;
      padding: 3px 10px;
      border-radius: 999px;
    }}
    .exec-box p {{ margin: 0; font-size: 14px; color: #1e293b; }}
    .metrics {{
      display: grid;
      grid-template-columns: repeat(5, 1fr);
      gap: 10px;
      margin-bottom: 24px;
    }}
    .metric {{
      background: var(--tint);
      border: 1px solid #e2e8f0;
      border-radius: 8px;
      padding: 10px 12px;
      text-align: center;
    }}
    .metric .m-lbl {{ font-size: 11px; text-transform: uppercase; color: var(--muted); font-weight: 700; }}
    .metric .m-val {{ font-size: 20px; font-weight: 700; margin-top: 2px; color: var(--ink); }}
    h2 {{
      margin: 0 0 14px;
      font-size: 17px;
      padding-bottom: 8px;
      border-bottom: 1px solid #e2e8f0;
      color: var(--ink);
    }}
    .finding-card {{
      background: var(--tint);
      border: 1px solid #e2e8f0;
      border-left-width: 4px;
      border-radius: 8px;
      padding: 14px 16px;
      margin-bottom: 12px;
      break-inside: avoid;
    }}
    .finding-header {{
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 8px;
      margin-bottom: 8px;
    }}
    .sev-chip {{
      font-size: 11px;
      font-weight: 700;
      text-transform: uppercase;
      padding: 2px 8px;
      border-radius: 999px;
    }}
    .finding-title {{ font-weight: 700; font-size: 15px; color: var(--ink); }}
    .finding-code {{ font-size: 12px; color: var(--muted); font-family: monospace; }}
    .finding-grid {{
      margin: 0;
      display: grid;
      grid-template-columns: 140px 1fr;
      gap: 6px 12px;
      font-size: 13px;
    }}
    .finding-grid dt {{ font-weight: 700; color: var(--muted); }}
    .finding-grid dd {{ margin: 0; color: #1e293b; }}
    .scope-note {{
      margin-top: 20px;
      padding: 12px 14px;
      background: #f1f5f9;
      border-radius: 8px;
      font-size: 12px;
      color: var(--muted);
    }}
    .report-footer {{
      padding: 14px 28px;
      background: #f8fafc;
      border-top: 1px solid #e2e8f0;
      text-align: center;
      font-size: 12px;
      color: var(--muted);
    }}
    .report-footer a {{ color: #0284c7; font-weight: 700; text-decoration: none; }}
    @media (max-width: 680px) {{
      .metrics {{ grid-template-columns: repeat(2, 1fr); }}
      .finding-grid {{ grid-template-columns: 1fr; }}
    }}
    @media print {{
      body {{ background: #ffffff; padding: 0; }}
      .sheet {{ border: none; box-shadow: none; }}
    }}
  </style>
</head>
<body>
  <div class="sheet">
    <header class="report-banner">
      <div>
        <div class="kicker">NetAudit AI - Security Posture Deliverable</div>
        <h1>Web Application Security Assessment Report</h1>
      </div>
    </header>

    <div class="body-pad">
      <table class="meta-table">
        <tr><td class="lbl">Target URL</td><td>{target_esc}</td></tr>
        <tr><td class="lbl">Final Endpoint</td><td>{final_esc}</td></tr>
        <tr><td class="lbl">Generated (UTC)</td><td>{created_esc}</td></tr>
        <tr><td class="lbl">Built using WordPress</td><td>{wp_esc}</td></tr>
        <tr><td class="lbl">Assessment Mode</td><td>Non-Destructive Posture &amp; Header Inspection</td></tr>
      </table>

      <section class="exec-box">
        <div class="exec-top">
          <span class="exec-heading">Executive Summary</span>
          <span class="posture-tag">{posture_lbl_esc}</span>
        </div>
        <p>{exec_esc}</p>
      </section>

      <div class="metrics">
        <div class="metric"><div class="m-lbl">Total</div><div class="m-val">{tot_esc}</div></div>
        <div class="metric"><div class="m-lbl">High</div><div class="m-val" style="color:#dc2626;">{high_esc}</div></div>
        <div class="metric"><div class="m-lbl">Medium</div><div class="m-val" style="color:#d97706;">{med_esc}</div></div>
        <div class="metric"><div class="m-lbl">Low</div><div class="m-val" style="color:#0284c7;">{low_esc}</div></div>
        <div class="metric"><div class="m-lbl">Info</div><div class="m-val" style="color:#4f46e5;">{info_esc}</div></div>
      </div>

      <h2>Technical Findings &amp; Remediation</h2>
      {cards_html}

      <div class="scope-note">
        <strong>Scope Notice:</strong> Generated from read-only, non-destructive HTTP response and endpoint checks. This report supports baseline security hardening and does not replace a full penetration test.
      </div>
    </div>

    <footer class="report-footer">
      Designed and developed by <a href="https://decipher404.com" target="_blank" rel="noopener noreferrer">decipher404</a>
    </footer>
  </div>
</body>
</html>
"""
    out_path.write_text(doc, encoding="utf-8")
    return out_path