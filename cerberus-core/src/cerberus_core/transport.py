"""
Cerberus Core Transport Checks

Shared check that refuses to send the Cerberus API key and events over
plaintext transport. Only ``https`` and ``wss`` URLs are accepted for remote
hosts; plaintext is allowed to loopback addresses (local testing) or when the
caller passes an explicit opt-in.
"""

import ipaddress
from typing import Optional
from urllib.parse import urlsplit

_SECURE_SCHEMES = frozenset({"https", "wss"})
_TRUE_STRINGS = frozenset({"1", "true", "yes", "on"})


class InsecureTransportError(ValueError):
    """Raised when a URL would send credentials and events unencrypted."""


def is_loopback_host(host: Optional[str]) -> bool:
    """Return True for ``localhost`` and loopback IP addresses.

    Matches exactly ``localhost``, any address in ``127.0.0.0/8``, and
    ``::1``. Names that merely contain or start with a loopback value
    (for example ``localhost.example.com``) are not loopback.
    """
    if not host:
        return False
    host = host.lower()
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def parse_flag(value: object) -> bool:
    """Interpret a config or environment value as a boolean opt-in.

    ``True``, the integer ``1``, and the strings ``1``, ``true``, ``yes`` and
    ``on`` (case-insensitive, surrounding whitespace ignored) are True.
    Everything else is False.
    """
    if isinstance(value, bool):
        return value
    if isinstance(value, int):
        return value == 1
    if isinstance(value, str):
        return value.strip().lower() in _TRUE_STRINGS
    return False


def require_secure_url(
    url: str,
    *,
    setting: str,
    opt_in: str,
    allow_insecure: bool = False,
) -> None:
    """Raise InsecureTransportError if ``url`` would send data unencrypted.

    ``https`` and ``wss`` (case-insensitive) always pass. Any other scheme
    passes only for a loopback host or when ``allow_insecure`` is True.

    The error message names the setting and opt-in, plus the scheme and
    host. It never includes the full URL, so userinfo, paths and query
    strings are not echoed.
    """
    try:
        parts = urlsplit(url)
        scheme = parts.scheme.lower()
        host = parts.hostname
    except ValueError:
        raise InsecureTransportError(
            f"{setting} is not a valid URL. Use a well-formed https:// or "
            "wss:// URL."
        ) from None
    if scheme in _SECURE_SCHEMES:
        return
    if allow_insecure or is_loopback_host(host):
        return
    raise InsecureTransportError(
        f"{setting} uses {scheme}:// to {host}, which would send your "
        "Cerberus API key and events unencrypted. Use https:// or wss://. "
        f"To allow this for local testing, set {opt_in}."
    )
