"""
Cerberus Core - Shared utilities for the Cerberus monitoring ecosystem

Provides common sanitization logic, sensitive key definitions, and
configuration helpers used by cerberus-django and cerberus-mcp.

Also provides ``require_secure_url``, which refuses plaintext ``http://`` and
``ws://`` URLs to non-loopback hosts unless explicitly opted in.
"""

from .sanitization import (
    REDACTED,
    SENSITIVE_HEADERS,
    SENSITIVE_KEYS,
    hash_pii,
    normalize_ip,
    sanitize_dict,
)
from .transport import (
    InsecureTransportError,
    is_loopback_host,
    parse_flag,
    require_secure_url,
)

__version__ = "0.1.3"
__all__ = [
    "REDACTED",
    "SENSITIVE_HEADERS",
    "SENSITIVE_KEYS",
    "InsecureTransportError",
    "hash_pii",
    "is_loopback_host",
    "normalize_ip",
    "parse_flag",
    "require_secure_url",
    "sanitize_dict",
    "__version__",
]
