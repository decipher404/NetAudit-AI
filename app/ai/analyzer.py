import os
from typing import Any


_FALLBACK_IMPACTS = {
    "MISSING-HSTS": "Attackers on untrusted networks or downgrade scenarios can risk plain-HTTP connections.",
    "MISSING-CSP": "Lack of a Content Security Policy increases exposure to cross-site scripting (XSS) and unauthorized resource loading.",
    "MISSING-XFO": "The page may be framed on external sites, increasing clickjacking risk if sensitive actions exist.",
    "MISSING-XCTO": "Browsers might MIME-sniff responses away from the declared content type, risking script execution.",
    "MISSING-REFERRER-POLICY": "Full URLs or query parameters could leak in Referer headers to third-party origins.",
    "WEAK-CSP-DIRECTIVE": "Allowing unsafe-inline or unsafe-eval weakens script restriction defenses.",
    "INSECURE-COOKIE-FLAGS": "Cookies without proper flags risk interception, script access, or unintended cross-site sending.",
    "NO-HTTPS-REDIRECT": "Visitors hitting the HTTP URL are not automatically redirected to encrypted HTTPS.",
    "WP-LOGIN-EXPOSED": "The WordPress login endpoint is reachable; ensure rate limiting, strong passwords, and MFA are in place.",
    "WP-README-EXPOSED": "Publicly accessible readme.html can disclose WordPress version details useful during reconnaissance.",
    "WP-REST-USERS-EXPOSED": "Unauthenticated access to WP REST user endpoints can expose user account metadata.",
}


def analyze_findings(findings: list[dict[str, Any]]) -> dict[str, Any]:
    api_key_configured = bool(os.getenv("LLM_API_KEY", "").strip())
    enriched: list[dict[str, Any]] = []

    for item in findings:
        fid = item.get("id", "GENERAL-FINDING")
        impact = _FALLBACK_IMPACTS.get(
            fid,
            "Configuration or exposure observation that should be reviewed against your application security baseline.",
        )
        remediation = item.get(
            "remediation",
            "Review the affected configuration and apply standard hardening guidelines.",
        )

        enriched_item = {
            **item,
            "impact": impact,
            "remediation": remediation,
            "ai_status": "ai_ready_pending_live_call" if api_key_configured else "fallback_deterministic",
        }
        enriched.append(enriched_item)

    return {
        "ai_enabled": api_key_configured,
        "mode": "llm_configured" if api_key_configured else "deterministic_fallback",
        "findings": enriched,
    }