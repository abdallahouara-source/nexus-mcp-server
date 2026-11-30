"""
NexusMCP — Security & Guardrail Subsystem
=========================================
Multi-layered defense guards for production MCP servers:
1. SSRF Guard: Blocks DNS-rebinding and requests to private, loopback, or metadata IPs.
2. Path Confinement: Prevents arbitrary file reads outside designated root directory.
3. SQL Injection Guard: Enforces strict read-only queries (blocks DROP, DELETE, etc.)
   and validates table identifiers against PRAGMA injection.
"""

import ipaddress
import os
import re
import socket
from pathlib import Path
from urllib.parse import urlparse

# Security: Allowed Root for File Operations
_ALLOWED_ROOT = Path(os.getenv("NEXUSMCP_ROOT", "/home/hanan/Desktop/abdellah")).resolve()


def is_ssrf_safe(url: str) -> bool:
    """
    Resolves hostname via DNS and verifies target IP is not private,
    loopback, link-local, or reserved (including AWS/GCP metadata endpoints).
    """
    parsed = urlparse(url)
    hostname = parsed.hostname
    if not hostname:
        raise ValueError("URL has no valid hostname.")

    try:
        addr_infos = socket.getaddrinfo(hostname, None)
    except socket.gaierror as e:
        raise ValueError(f"DNS resolution failed for '{hostname}': {e}")

    for addr_info in addr_infos:
        ip_str = addr_info[4][0]
        try:
            ip = ipaddress.ip_address(ip_str)
        except ValueError:
            continue

        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast:
            raise ValueError(
                f"SSRF protection: requests to private/internal addresses are blocked. "
                f"Resolved '{hostname}' → {ip_str}"
            )

    return True


def is_path_safe(path: str) -> Path:
    """
    Resolves file path and verifies it resides within _ALLOWED_ROOT.
    Protects against path traversal (../) and arbitrary system file access.
    """
    resolved = Path(os.path.expanduser(path.strip())).resolve()
    try:
        resolved.relative_to(_ALLOWED_ROOT)
    except ValueError:
        raise ValueError(
            f"Path confinement violation: '{resolved}' is outside the allowed root "
            f"'{_ALLOWED_ROOT}'. Access denied."
        )
    return resolved


def _safe_table_name(name: str) -> str:
    """
    Validates a SQLite identifier (table/view name) against strict alphanumeric allowlist
    to prevent SQL injection via PRAGMA string interpolation.
    """
    if not re.match(r"^[A-Za-z0-9_]+$", name):
        raise ValueError(
            f"Invalid table/view name '{name}': only alphanumeric characters and underscores are permitted."
        )
    return name


DISALLOWED_SQL_PATTERNS = [
    re.compile(r"\b(INSERT|UPDATE|DELETE|DROP|ALTER|TRUNCATE|CREATE|REPLACE)\b", re.IGNORECASE),
    re.compile(r"\b(ATTACH|DETACH|VACUUM|REINDEX)\b", re.IGNORECASE),
    re.compile(r"\bPRAGMA\s+(?!table_info|index_list|foreign_key_list|database_list|table_xinfo)", re.IGNORECASE),
    re.compile(r";\s*\S", re.IGNORECASE),
]


def enforce_sql_read_only(query: str) -> None:
    """
    Validates SQL query syntax against injection of destructive or modifying commands.
    Ensures query is strictly read-only (SELECT, WITH, EXPLAIN, safe PRAGMAs).
    """
    clean_sql = query.strip()
    if not clean_sql:
        raise ValueError("Query string cannot be empty.")

    uncommented = re.sub(r"--.*?$|/\*.*?\*/", "", clean_sql, flags=re.MULTILINE | re.DOTALL).strip()

    if not re.match(r"^(SELECT|WITH|EXPLAIN|PRAGMA)\b", uncommented, re.IGNORECASE):
        raise ValueError("Security violation: Only SELECT, WITH, EXPLAIN, and inspection PRAGMA statements are permitted.")

    for pattern in DISALLOWED_SQL_PATTERNS:
        if pattern.search(uncommented):
            raise ValueError(f"Security violation: Query contains disallowed SQL pattern or modification keyword: '{pattern.pattern}'.")
