"""
Cerberus Core Transport Checks

Shared check that refuses to send the Cerberus API key and events over
plaintext transport. Only ``https`` and ``wss`` URLs are accepted for remote
hosts; plaintext is allowed to loopback addresses (local testing) or when the
caller passes an explicit opt-in, which logs a warning.
"""

import ipaddress
import logging
from typing import Optional
from urllib.parse import urlsplit

logger = logging.getLogger(__name__)

_SECURE_SCHEMES = frozenset({"https", "wss"})
_TRUE_STRINGS = frozenset({"1", "true", "yes", "on"})


class InsecureTransportError(ValueError):
    """Raised when a URL would send credentials and events unencrypted."""


def _invalid_url(setting: str) -> InsecureTransportError:
    return InsecureTransportError(
        f"{setting} is not a valid URL. Use a well-formed https:// or "
        "wss:// URL."
    )


def _secure_hint(scheme: str) -> str:
    """Return the secure scheme to suggest in place of ``scheme``."""
    if scheme == "http":
        return "https://"
    if scheme == "ws":
        return "wss://"
    return "https:// or wss://"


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
    url: object,
    *,
    setting: str,
    opt_in: str,
    allow_insecure: bool = False,
) -> None:
    """Raise InsecureTransportError if ``url`` would send data unencrypted.

    ``https`` and ``wss`` (case-insensitive) pass for any host. Any other scheme
    passes only for a loopback host or when ``allow_insecure`` is True; a
    pass that relies on ``allow_insecure`` logs a warning.

    A value that is not a string, cannot be parsed, or has no host is
    refused as not a valid URL, whatever its scheme and even when
    ``allow_insecure`` is True.

    Messages name the setting and opt-in, plus the scheme and host. They
    never include the full URL, so userinfo, paths and query strings are
    not echoed.
    """
    if not isinstance(url, str):
        raise _invalid_url(setting)
    try:
        parts = urlsplit(url)
        scheme = parts.scheme.lower()
        host = parts.hostname
    except ValueError:
        raise _invalid_url(setting) from None
    if not host:
        raise _invalid_url(setting)
    if scheme in _SECURE_SCHEMES:
        return
    if is_loopback_host(host):
        return
    if allow_insecure:
        logger.warning(
            "%s uses %s:// to %s because %s is set: the Cerberus API key and "
            "events travel unencrypted. Use this only for local testing.",
            setting,
            scheme,
            host,
            opt_in,
        )
        return
    raise InsecureTransportError(
        f"{setting} uses {scheme}:// to {host}, which would send your "
        f"Cerberus API key and events unencrypted. Use {_secure_hint(scheme)}. "
        f"To allow this for local testing, set {opt_in}."
    )
