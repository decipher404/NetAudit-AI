from typing import Any
from urllib.parse import urlparse, urlunparse
import httpx


SECURITY_HEADERS = [
    (
        "strict-transport-security",
        "MISSING-HSTS",
        "Medium",
        "Missing Strict-Transport-Security (HSTS) Header",
        "Add 'Strict-Transport-Security: max-age=31536000; includeSubDomains' over HTTPS.",
    ),
    (
        "content-security-policy",
        "MISSING-CSP",
        "Medium",
        "Missing Content-Security-Policy (CSP) Header",
        "Define a Content-Security-Policy header to restrict trusted scripts, styles, and frames.",
    ),
    (
        "x-frame-options",
        "MISSING-XFO",
        "Low",
        "Missing X-Frame-Options Header",
        "Add 'X-Frame-Options: DENY' or 'SAMEORIGIN' (or CSP frame-ancestors) to prevent clickjacking.",
    ),
    (
        "x-content-type-options",
        "MISSING-XCTO",
        "Low",
        "Missing X-Content-Type-Options Header",
        "Add 'X-Content-Type-Options: nosniff' to prevent MIME-type sniffing.",
    ),
    (
        "referrer-policy",
        "MISSING-REFERRER-POLICY",
        "Low",
        "Missing Referrer-Policy Header",
        "Add 'Referrer-Policy: strict-origin-when-cross-origin' to limit referrer leakage.",
    ),
]


def _check_https_redirect(target_url: str, timeout: float = 8.0) -> dict[str, Any] | None:
    parsed = urlparse(target_url)
    host = (parsed.hostname or "").lower()
    if not host or host in {"localhost", "127.0.0.1", "::1"}:
        return None

    http_url = urlunparse(("http", parsed.netloc, parsed.path or "/", "", "", ""))
    try:
        with httpx.Client(follow_redirects=False, timeout=timeout) as client:
            resp = client.get(http_url)
        location = resp.headers.get("location", "")
        if resp.status_code in {301, 302, 307, 308} and location.lower().startswith("https://"):
            return None
        return {
            "id": "NO-HTTPS-REDIRECT",
            "severity": "Medium",
            "title": "HTTP Does Not Redirect to HTTPS",
            "evidence": f"{http_url} returned status {resp.status_code} (Location: '{location or 'none'}').",
            "remediation": "Configure a permanent 301 redirect from HTTP (port 80) to HTTPS (port 443).",
        }
    except Exception:
        return None


def _check_cookies(set_cookie_headers: list[str], is_https: bool) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    for raw_cookie in set_cookie_headers:
        parts = [p.strip() for p in raw_cookie.split(";") if p.strip()]
        if not parts:
            continue
        cookie_name = parts[0].split("=", 1)[0].strip() or "unnamed_cookie"
        flags_lower = {p.lower().split("=", 1)[0].strip() for p in parts[1:]}

        missing_flags: list[str] = []
        if is_https and "secure" not in flags_lower:
            missing_flags.append("Secure")
        if "httponly" not in flags_lower:
            missing_flags.append("HttpOnly")
        if "samesite" not in flags_lower:
            missing_flags.append("SameSite")

        if missing_flags:
            findings.append(
                {
                    "id": "INSECURE-COOKIE-FLAGS",
                    "severity": "Medium" if ("Secure" in missing_flags or "HttpOnly" in missing_flags) else "Low",
                    "title": f"Cookie '{cookie_name}' Missing Security Flags ({', '.join(missing_flags)})",
                    "evidence": f"Set-Cookie for '{cookie_name}' lacks: {', '.join(missing_flags)}.",
                    "remediation": f"Set {', '.join(missing_flags)} attributes on '{cookie_name}' (e.g., Secure; HttpOnly; SameSite=Lax).",
                }
            )
    return findings


def run_http_checks(target_url: str, timeout: float = 10.0) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    with httpx.Client(follow_redirects=True, timeout=timeout) as client:
        response = client.get(target_url)

    final_url = str(response.url)
    is_https = final_url.lower().startswith("https://")
    headers = response.headers

    for header_name, fid, severity, title, remediation in SECURITY_HEADERS:
        if header_name == "strict-transport-security" and not is_https:
            continue
        if header_name not in headers:
            findings.append(
                {
                    "id": fid,
                    "severity": severity,
                    "title": title,
                    "evidence": f"Header '{header_name}' was not present on {final_url}.",
                    "remediation": remediation,
                }
            )

    csp_val = headers.get("content-security-policy", "").lower()
    if csp_val and ("unsafe-inline" in csp_val or "unsafe-eval" in csp_val):
        findings.append(
            {
                "id": "WEAK-CSP-DIRECTIVE",
                "severity": "Low",
                "title": "Content-Security-Policy Uses Weak Directives",
                "evidence": "CSP header contains 'unsafe-inline' or 'unsafe-eval'.",
                "remediation": "Replace 'unsafe-inline'/'unsafe-eval' with nonces or hashes where possible.",
            }
        )

    set_cookies = headers.get_list("set-cookie")
    findings.extend(_check_cookies(set_cookies, is_https=is_https))

    redirect_finding = _check_https_redirect(target_url, timeout=timeout)
    if redirect_finding:
        findings.append(redirect_finding)

    return {
        "status_code": response.status_code,
        "final_url": final_url,
        "findings": findings,
    }