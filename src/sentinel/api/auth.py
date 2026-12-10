"""Local API security: 0600 token management, Host header validation, and cookie exchange."""

from __future__ import annotations

import hmac
import os
import re
import secrets
from pathlib import Path

from fastapi import HTTPException, Request

SAFE_ID_RE = re.compile(r"^[a-zA-Z0-9._-]+$")
_ALLOWED_HOSTS = frozenset({"127.0.0.1", "localhost"})


def api_token_path(data_dir: Path) -> Path:
    """Return path to the local API token file."""
    return data_dir / "api.token"


def ensure_api_token(data_dir: Path) -> str:
    """Load or generate a 32-byte random API token with 0600 permissions."""
    data_dir.mkdir(parents=True, exist_ok=True)
    p = api_token_path(data_dir)
    if p.exists():
        tok = p.read_text(encoding="utf-8").strip()
        if len(tok) >= 16:
            os.chmod(p, 0o600)
            return tok
    tok = secrets.token_urlsafe(32)
    p.write_text(tok + "\n", encoding="utf-8")
    os.chmod(p, 0o600)
    return tok


def validate_host_header(request: Request) -> None:
    """Reject requests whose Host header is not 127.0.0.1 or localhost (DNS rebinding protection)."""
    raw_host = (request.headers.get("host") or "").strip().lower()
    if not raw_host:
        raise HTTPException(status_code=400, detail="Missing Host header")
    host_only = raw_host.split(":", 1)[0]
    if host_only not in _ALLOWED_HOSTS:
        raise HTTPException(status_code=403, detail="Forbidden Host header")


def validate_safe_id(value: str, label: str = "id") -> str:
    """Validate path parameter against safe identifier pattern."""
    if not value or not SAFE_ID_RE.match(value) or ".." in value:
        raise HTTPException(status_code=400, detail=f"Invalid {label}")
    return value


def verify_token_or_cookie(request: Request, expected_token: str) -> str:
    """Require valid X-Sentinel-Token header or HttpOnly session cookie; return auth kind ('header'|'cookie')."""
    hdr = request.headers.get("x-sentinel-token")
    if hdr and hmac.compare_digest(hdr.strip(), expected_token):
        return "header"
    cookie_tok = request.cookies.get("sentinel_session")
    if cookie_tok and hmac.compare_digest(cookie_tok.strip(), expected_token):
        return "cookie"
    raise HTTPException(status_code=401, detail="Unauthorized: missing or invalid API token")


def verify_origin_and_csrf(
    request: Request,
    auth_kind: str,
    expected_port: int,
) -> None:
    """Enforce Origin check and double-submit X-Sentinel-CSRF for cookie-authenticated mutations."""
    if request.method.upper() not in ("POST", "PUT", "PATCH", "DELETE"):
        return
    origin = (request.headers.get("origin") or "").strip().lower()
    if origin:
        allowed_origins = {
            f"http://127.0.0.1:{expected_port}",
            f"http://localhost:{expected_port}",
        }
        if origin not in allowed_origins:
            raise HTTPException(status_code=403, detail="Forbidden Origin header")
    if auth_kind == "cookie":
        csrf_hdr = (request.headers.get("x-sentinel-csrf") or "").strip()
        csrf_cookie = (request.cookies.get("sentinel_csrf") or "").strip()
        if not csrf_hdr or not csrf_cookie or not hmac.compare_digest(csrf_hdr, csrf_cookie):
            raise HTTPException(status_code=403, detail="Forbidden: invalid or missing CSRF token")
