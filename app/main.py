"""FastAPI entrypoint for the Read-Only LDAP Dashboard."""

from __future__ import annotations

from pathlib import Path
from typing import Literal, Optional

from fastapi import FastAPI, Query, Request, Response
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from app.auth import (
    authenticate_user,
    clear_session_cookie,
    create_session_token,
    get_current_session,
    require_auth,
    set_session_cookie,
)
from app.config import DashboardSettings, load_settings, mask_settings, save_settings
from app.ldap_client import build_ldif_preview, fetch_snapshot, test_ldap_connection

STATIC_DIR = Path(__file__).parent / "static"

app = FastAPI(
    title="LDAP Dashboard (Read-Only)",
    description="Read-only LDAPv3 observability dashboard with group-based web login, full configuration heatmap, list/group views, users directory, and editable dashboard settings.",
    version="1.1.0",
)

app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


class LdifPreviewRequest(BaseModel):
    proposed: dict[str, str] = Field(default_factory=dict)


class LoginRequest(BaseModel):
    username: str = Field(min_length=1, max_length=256)
    password: str = Field(min_length=1, max_length=512)


@app.get("/", include_in_schema=False)
def serve_index() -> FileResponse:
    return FileResponse(str(STATIC_DIR / "index.html"))


@app.get("/favicon.ico", include_in_schema=False)
def serve_favicon() -> FileResponse:
    return FileResponse(str(STATIC_DIR / "favicon.ico"), media_type="image/x-icon")


@app.get("/api/health")
def api_health() -> dict:
    settings = load_settings()
    return {
        "status": "ok",
        "mode": settings.mode,
        "auth_enabled": settings.auth_enabled,
        "read_only": True,
        "version": "1.1.0",
    }


@app.get("/api/auth/status")
def api_auth_status(request: Request) -> dict:
    settings = load_settings()
    session = get_current_session(request, settings)
    return {
        "authenticated": session is not None,
        "auth_enabled": settings.auth_enabled,
        "mode": settings.mode,
        "server_label": settings.server_label,
        "allowed_groups": settings.auth_allowed_groups,
        "user": session,
    }


@app.post("/api/auth/login")
def api_auth_login(payload: LoginRequest, request: Request, response: Response) -> dict:
    settings = load_settings()
    user = authenticate_user(payload.username, payload.password, settings)
    token = create_session_token(user, settings.auth_session_hours)
    is_https = request.url.scheme == "https" or request.headers.get("x-forwarded-proto") == "https"
    set_session_cookie(response, token, settings.auth_session_hours, secure=is_https)
    return {
        "authenticated": True,
        "user": user,
    }


@app.post("/api/auth/logout")
def api_auth_logout(response: Response) -> dict:
    clear_session_cookie(response)
    return {"authenticated": False}


@app.get("/api/dashboard")
def api_dashboard(request: Request) -> dict:
    settings = load_settings()
    session = require_auth(request, settings)
    snapshot = fetch_snapshot(settings)
    snapshot["settings"] = mask_settings(settings)
    snapshot["session"] = session
    return snapshot


@app.get("/api/heatmap")
def api_heatmap(request: Request) -> dict:
    settings = load_settings()
    require_auth(request, settings)
    snapshot = fetch_snapshot(settings)
    return {
        "mode": snapshot["mode"],
        "read_only": True,
        "heatmap": snapshot["heatmap"],
    }


@app.get("/api/configs")
def api_configs(
    request: Request,
    view: Literal["group", "list"] = Query(default="group"),
    group: Optional[str] = Query(default=None),
    status: Optional[str] = Query(default=None),
    q: Optional[str] = Query(default=None),
) -> dict:
    settings = load_settings()
    require_auth(request, settings)
    snapshot = fetch_snapshot(settings)
    items = snapshot["configs"]

    if group:
        items = [c for c in items if c["group"].lower() == group.lower()]
    if status:
        items = [c for c in items if c["status"].lower() == status.lower()]
    if q:
        needle = q.lower()
        items = [
            c
            for c in items
            if needle in c["key"].lower()
            or needle in str(c["value"]).lower()
            or needle in c["dn"].lower()
            or needle in c["group"].lower()
            or needle in c.get("description", "").lower()
        ]

    if view == "group":
        grouped: dict[str, list[dict]] = {}
        for item in items:
            grouped.setdefault(item["group"], []).append(item)
        return {
            "view": "group",
            "read_only": True,
            "total": len(items),
            "groups": [{"name": k, "count": len(v), "items": v} for k, v in grouped.items()],
        }
    return {
        "view": "list",
        "read_only": True,
        "total": len(items),
        "items": items,
    }


@app.get("/api/users")
def api_users(
    request: Request,
    q: Optional[str] = Query(default=None),
    group: Optional[str] = Query(default=None),
    status: Optional[str] = Query(default=None),
) -> dict:
    settings = load_settings()
    require_auth(request, settings)
    snapshot = fetch_snapshot(settings)
    users = snapshot["users"]

    if group:
        users = [u for u in users if group.lower() in [g.lower() for g in u.get("groups", [])]]
    if status:
        users = [u for u in users if u["status"].lower() == status.lower()]
    if q:
        needle = q.lower()
        users = [
            u
            for u in users
            if needle in u["uid"].lower()
            or needle in u["cn"].lower()
            or needle in u.get("mail", "").lower()
            or needle in u.get("department", "").lower()
            or needle in u.get("dn", "").lower()
        ]

    return {
        "read_only": True,
        "total": len(users),
        "users": users,
        "groups": snapshot["groups"],
    }


@app.get("/api/groups")
def api_groups(request: Request, q: Optional[str] = Query(default=None)) -> dict:
    settings = load_settings()
    require_auth(request, settings)
    snapshot = fetch_snapshot(settings)
    groups = snapshot["groups"]
    if q:
        needle = q.lower()
        groups = [
            g
            for g in groups
            if needle in g["cn"].lower()
            or needle in g.get("description", "").lower()
            or any(needle in m.lower() for m in g.get("members", []))
        ]
    return {"read_only": True, "total": len(groups), "groups": groups}


@app.get("/api/settings")
def api_get_settings(request: Request) -> dict:
    settings = load_settings()
    require_auth(request, settings)
    return mask_settings(settings)


@app.put("/api/settings")
def api_update_settings(incoming: DashboardSettings, request: Request) -> dict:
    current = load_settings()
    require_auth(request, current)
    saved = save_settings(incoming, existing=current)
    return {
        "saved": True,
        "read_only": True,
        "message": "Dashboard settings updated. LDAP directory remains strictly read-only.",
        "settings": mask_settings(saved),
    }


@app.post("/api/settings/test")
def api_test_settings(candidate: DashboardSettings, request: Request) -> JSONResponse:
    current = load_settings()
    require_auth(request, current)
    if candidate.bind_password in ("", "********") and current.bind_password:
        candidate = candidate.model_copy(update={"bind_password": current.bind_password})
    result = test_ldap_connection(candidate)
    return JSONResponse(status_code=200 if result["ok"] else 502, content=result)


@app.post("/api/ldif-preview")
def api_ldif_preview(payload: LdifPreviewRequest, request: Request) -> dict:
    settings = load_settings()
    require_auth(request, settings)
    snapshot = fetch_snapshot(settings)
    return build_ldif_preview(snapshot, payload.proposed)
