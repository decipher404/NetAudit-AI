import ipaddress
import os
import socket
from urllib.parse import urlparse


def _is_blocked_ip(ip_str: str) -> bool:
    ip_obj = ipaddress.ip_address(ip_str)
    return (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    )


def validate_target_url(
    raw_url: str, allowed_hosts: set[str] | None = None
) -> tuple[bool, str]:
    if not raw_url or not raw_url.strip():
        return False, "Target URL cannot be empty."

    cleaned = raw_url.strip()
    if "://" not in cleaned:
        cleaned = f"https://{cleaned}"

    parsed = urlparse(cleaned)
    scheme = (parsed.scheme or "").lower()
    host = (parsed.hostname or "").lower().strip()

    if scheme not in {"http", "https"}:
        return False, "Only http and https URLs are supported."

    if not host:
        return False, "Invalid target hostname."

    if allowed_hosts is not None:
        normalized_allowed = {h.lower().strip() for h in allowed_hosts if h.strip()}
        if host not in normalized_allowed:
            return False, f"Target host '{host}' is not in the allowed target list."

    allow_local = os.getenv("ALLOW_LOCAL_TARGETS", "false").lower() in {
        "1",
        "true",
        "yes",
    }

    if not allow_local and host in {"localhost", "127.0.0.1", "::1"}:
        return False, "Local/loopback targets are blocked unless ALLOW_LOCAL_TARGETS=true."

    try:
        addr_info = socket.getaddrinfo(host, None)
        resolved_ips = {item[4][0] for item in addr_info if item and item[4]}
    except socket.gaierror:
        return False, f"Could not resolve hostname '{host}'."

    if not resolved_ips:
        return False, f"No IP addresses found for '{host}'."

    if not allow_local:
        for ip_str in resolved_ips:
            # Strip IPv6 zone id if present
            clean_ip = ip_str.split("%", 1)[0]
            try:
                if _is_blocked_ip(clean_ip):
                    return (
                        False,
                        f"Blocked restricted IP address ({clean_ip}) for host '{host}'.",
                    )
            except ValueError:
                return False, f"Invalid resolved IP address '{clean_ip}'."

    normalized_url = parsed.geturl()
    return True, normalized_url