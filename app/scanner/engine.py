from typing import Any

from app.scanner.http_checks import run_http_checks
from app.scanner.validator import validate_target_url
from app.scanner.wp_checks import run_wp_checks


def run_assessment(raw_url: str, allowed_hosts: set[str] | None = None) -> dict[str, Any]:
    is_valid, normalized_or_error = validate_target_url(raw_url, allowed_hosts=allowed_hosts)
    if not is_valid:
        return {
            "ok": False,
            "error": normalized_or_error,
            "target": raw_url,
            "findings": [],
            "summary": {"total": 0, "High": 0, "Medium": 0, "Low": 0, "Info": 0},
        }

    target_url = normalized_or_error
    http_result = run_http_checks(target_url)
    wp_result = run_wp_checks(http_result["final_url"])

    findings: list[dict[str, Any]] = []
    findings.extend(http_result.get("findings", []))
    findings.extend(wp_result.get("findings", []))

    summary = {"total": len(findings), "High": 0, "Medium": 0, "Low": 0, "Info": 0}
    for item in findings:
        sev = item.get("severity", "Info")
        if sev in summary:
            summary[sev] += 1
        else:
            summary["Info"] += 1

    return {
        "ok": True,
        "target": target_url,
        "final_url": http_result["final_url"],
        "status_code": http_result["status_code"],
        "wp_detected": wp_result["wp_detected"],
        "wp_signals": wp_result["signals"],
        "summary": summary,
        "findings": findings,
    }