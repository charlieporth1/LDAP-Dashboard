"""Group-based authentication and signed HttpOnly session cookies (read-only LDAP)."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import time
from pathlib import Path
from typing import Any

from fastapi import HTTPException, Request, Response
from ldap3 import SUBTREE, Connection, Server

from app.config import DEFAULT_DATA_DIR, DashboardSettings
from app.demo_data import build_demo_snapshot
from app.ldap_client import _as_list, _build_tls, _extract_uid_from_dn, _first

SESSION_COOKIE_NAME = "ldap_dash_session"
_SECRET_FILE = "session.secret"


def _get_signing_key() -> bytes:
    env_secret = os.getenv("SESSION_SECRET", "").strip()
    if env_secret:
        return hashlib.sha256(env_secret.encode("utf-8")).digest()

    data_dir = Path(os.getenv("DATA_DIR", str(DEFAULT_DATA_DIR)))
    data_dir.mkdir(parents=True, exist_ok=True)
    secret_path = data_dir / _SECRET_FILE
    if secret_path.exists():
        raw = secret_path.read_text(encoding="utf-8").strip()
        if raw:
            return bytes.fromhex(raw)

    new_key = secrets.token_bytes(32)
    secret_path.write_text(new_key.hex(), encoding="utf-8")
    try:
        os.chmod(secret_path, 0o600)
    except OSError:
        pass
    return new_key


def _b64e(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64d(text: str) -> bytes:
    pad = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(text + pad)


def create_session_token(payload: dict[str, Any], ttl_hours: int) -> str:
    exp = int(time.time()) + max(1, ttl_hours) * 3600
    body = {**payload, "exp": exp}
    raw = json.dumps(body, separators=(",", ":"), sort_keys=True).encode("utf-8")
    sig = hmac.new(_get_signing_key(), raw, hashlib.sha256).digest()
    return f"{_b64e(raw)}.{_b64e(sig)}"


def verify_session_token(token: str | None) -> dict[str, Any] | None:
    if not token or "." not in token:
        return None
    parts = token.split(".", 1)
    if len(parts) != 2:
        return None
    try:
        raw = _b64d(parts[0])
        sig = _b64d(parts[1])
    except Exception:
        return None
    expected = hmac.new(_get_signing_key(), raw, hashlib.sha256).digest()
    if not hmac.compare_digest(sig, expected):
        return None
    try:
        data = json.loads(raw.decode("utf-8"))
    except Exception:
        return None
    if not isinstance(data, dict) or data.get("exp", 0) < int(time.time()):
        return None
    return data


def set_session_cookie(response: Response, token: str, ttl_hours: int, secure: bool = False) -> None:
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=token,
        max_age=max(1, ttl_hours) * 3600,
        httponly=True,
        samesite="lax",
        secure=secure,
        path="/",
    )


def clear_session_cookie(response: Response) -> None:
    response.delete_cookie(key=SESSION_COOKIE_NAME, path="/")


def get_current_session(request: Request, settings: DashboardSettings) -> dict[str, Any] | None:
    if not settings.auth_enabled:
        return {
            "username": "anonymous",
            "display_name": "Auth Disabled",
            "groups": [],
            "matched_groups": [],
            "mode": settings.mode,
            "auth_enabled": False,
        }
    token = request.cookies.get(SESSION_COOKIE_NAME)
    session = verify_session_token(token)
    if not session:
        return None
    return {**session, "auth_enabled": True}


def require_auth(request: Request, settings: DashboardSettings) -> dict[str, Any]:
    session = get_current_session(request, settings)
    if session is None:
        raise HTTPException(status_code=401, detail="Authentication required")
    return session


def _normalize_allowed_groups(groups: list[str]) -> list[str]:
    return [g.strip() for g in groups if g and g.strip()]


def _match_groups(user_groups: list[str], allowed_groups: list[str]) -> list[str]:
    if not allowed_groups:
        return []
    allowed_lower = {g.lower(): g for g in allowed_groups}
    matched: list[str] = []
    for ug in user_groups:
        ug_clean = _extract_uid_from_dn(ug) if "=" in ug else ug.strip()
        key = ug_clean.lower()
        if key in allowed_lower and allowed_lower[key] not in matched:
            matched.append(allowed_lower[key])
    return matched


def _authenticate_demo(username: str, password: str, settings: DashboardSettings) -> dict[str, Any]:
    user_clean = username.strip().lower()
    if not user_clean or not password:
        raise HTTPException(status_code=401, detail="Invalid username or password")

    demo_pw = os.getenv("DEMO_AUTH_PASSWORD", "").strip()
    if demo_pw and not hmac.compare_digest(password, demo_pw):
        raise HTTPException(status_code=401, detail="Invalid username or password")

    snapshot = build_demo_snapshot(settings.server_label, settings.base_dn)
    matched_user = next(
        (u for u in snapshot["users"] if u["uid"].lower() == user_clean or u.get("mail", "").lower() == user_clean),
        None,
    )
    if not matched_user:
        raise HTTPException(status_code=401, detail="Invalid username or password")
    if matched_user.get("status") in ("locked", "disabled"):
        raise HTTPException(status_code=403, detail=f"Account '{matched_user['uid']}' is {matched_user['status']}")

    allowed = _normalize_allowed_groups(settings.auth_allowed_groups)
    user_groups = matched_user.get("groups", [])
    matched_groups = _match_groups(user_groups, allowed)
    if allowed and not matched_groups:
        raise HTTPException(
            status_code=403,
            detail=f"User '{matched_user['uid']}' is not a member of any allowed group ({', '.join(allowed)})",
        )

    return {
        "username": matched_user["uid"],
        "display_name": matched_user["cn"],
        "dn": matched_user["dn"],
        "groups": user_groups,
        "matched_groups": matched_groups,
        "mode": "demo",
    }


def _escape_ldap_filter(value: str) -> str:
    """RFC 4515 filter value escaping."""
    return (
        value.replace("\\", "\\5c")
        .replace("*", "\\2a")
        .replace("(", "\\28")
        .replace(")", "\\29")
        .replace("\x00", "\\00")
    )


def _authenticate_ldap(username: str, password: str, settings: DashboardSettings) -> dict[str, Any]:
    if not username.strip() or not password:
        raise HTTPException(status_code=401, detail="Username and password are required")

    tls = _build_tls(settings)
    server = Server(
        settings.host,
        port=settings.port,
        use_ssl=settings.use_ssl,
        tls=tls,
        connect_timeout=settings.timeout_seconds,
    )

    service_conn: Connection | None = None
    user_conn: Connection | None = None
    try:
        # Step 1: Read-only lookup bind to locate user DN and group memberships
        if settings.anonymous_bind:
            service_conn = Connection(server, auto_bind=False, read_only=True, receive_timeout=settings.timeout_seconds)
        else:
            service_conn = Connection(
                server,
                user=settings.bind_dn,
                password=settings.bind_password,
                auto_bind=False,
                read_only=True,
                receive_timeout=settings.timeout_seconds,
            )
        service_conn.open()
        if settings.use_starttls and not settings.use_ssl:
            service_conn.start_tls()
        if not service_conn.bind():
            raise HTTPException(status_code=502, detail="Directory service bind failed; check LDAP settings")

        user_base = settings.user_base_dn.strip() or settings.base_dn.strip()
        esc_user = _escape_ldap_filter(username.strip())
        login_filter = f"(&{settings.user_filter}(|(uid={esc_user})(sAMAccountName={esc_user})(mail={esc_user})))"
        ok = service_conn.search(
            user_base,
            login_filter,
            search_scope=SUBTREE,
            attributes=["uid", "sAMAccountName", "cn", "displayName", "memberOf"],
            size_limit=2,
        )
        if not ok or not service_conn.entries:
            raise HTTPException(status_code=401, detail="Invalid username or password")

        entry = service_conn.entries[0]
        user_dn = str(entry.entry_dn)
        attrs = entry.entry_attributes_as_dict
        uid = _first(attrs.get("uid")) or _first(attrs.get("sAMAccountName")) or username.strip()
        display_name = _first(attrs.get("displayName")) or _first(attrs.get("cn")) or uid
        user_groups = [_extract_uid_from_dn(g) for g in _as_list(attrs.get("memberOf"))]

        # Also check directory group entries directly (supports posixGroup / groupOfNames without memberOf)
        group_base = settings.group_base_dn.strip() or settings.base_dn.strip()
        esc_dn = _escape_ldap_filter(user_dn)
        esc_uid = _escape_ldap_filter(uid)
        grp_filter = f"(&{settings.group_filter}(|(member={esc_dn})(uniqueMember={esc_dn})(memberUid={esc_uid})))"
        if service_conn.search(
            group_base,
            grp_filter,
            search_scope=SUBTREE,
            attributes=["cn"],
            size_limit=100,
        ):
            for g_entry in service_conn.entries:
                cn = _first(g_entry.entry_attributes_as_dict.get("cn")) or _extract_uid_from_dn(str(g_entry.entry_dn))
                if cn and cn not in user_groups:
                    user_groups.append(cn)

        # Step 2: Verify user's password via read-only bind
        user_conn = Connection(
            server,
            user=user_dn,
            password=password,
            auto_bind=False,
            read_only=True,
            receive_timeout=settings.timeout_seconds,
        )
        user_conn.open()
        if settings.use_starttls and not settings.use_ssl:
            user_conn.start_tls()
        if not user_conn.bind():
            raise HTTPException(status_code=401, detail="Invalid username or password")

        # Step 3: Enforce allowed group membership
        allowed = _normalize_allowed_groups(settings.auth_allowed_groups)
        matched_groups = _match_groups(user_groups, allowed)
        if allowed and not matched_groups:
            raise HTTPException(
                status_code=403,
                detail=f"User '{uid}' is not a member of any allowed group ({', '.join(allowed)})",
            )

        return {
            "username": uid,
            "display_name": display_name,
            "dn": user_dn,
            "groups": sorted(set(user_groups)),
            "matched_groups": matched_groups,
            "mode": "ldap",
        }
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"LDAP authentication error: {exc}")
    finally:
        for c in (user_conn, service_conn):
            if c is not None:
                try:
                    c.unbind()
                except Exception:
                    pass


def authenticate_user(username: str, password: str, settings: DashboardSettings) -> dict[str, Any]:
    if settings.mode == "demo":
        return _authenticate_demo(username, password, settings)
    return _authenticate_ldap(username, password, settings)
