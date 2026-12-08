from typing import Any
from urllib.parse import urljoin
import httpx


def run_wp_checks(base_url: str, timeout: float = 8.0) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    wp_detected = False
    signals: list[str] = []

    root = base_url if base_url.endswith("/") else f"{base_url}/"
    probes = [
        ("wp-login.php", "WP-LOGIN-EXPOSED", "Info", "WordPress Login Page Reachable"),
        ("readme.html", "WP-README-EXPOSED", "Low", "WordPress readme.html Accessible"),
        ("wp-json/wp/v2/users", "WP-REST-USERS-EXPOSED", "Medium", "WordPress REST API Users Endpoint Accessible"),
    ]

    with httpx.Client(follow_redirects=True, timeout=timeout) as client:
        for path, fid, severity, title in probes:
            probe_url = urljoin(root, path)
            try:
                resp = client.get(probe_url)
            except Exception:
                continue

            body_lower = (resp.text or "").lower()
            if resp.status_code == 200 and (
                "wordpress" in body_lower
                or "wp-content" in body_lower
                or "wp-includes" in body_lower
                or path == "wp-json/wp/v2/users"
            ):
                wp_detected = True
                signals.append(path)

                if path == "readme.html":
                    remediation = "Remove or restrict access to readme.html to avoid disclosing WordPress version details."
                elif path == "wp-json/wp/v2/users":
                    remediation = "Restrict unauthenticated access to /wp-json/wp/v2/users if user listing is not required."
                else:
                    remediation = "Ensure /wp-login.php is protected with strong authentication, rate limiting, and HTTPS."

                findings.append(
                    {
                        "id": fid,
                        "severity": severity,
                        "title": title,
                        "evidence": f"{probe_url} returned HTTP {resp.status_code}.",
                        "remediation": remediation,
                    }
                )

    return {
        "wp_detected": wp_detected,
        "signals": signals,
        "findings": findings,
    }