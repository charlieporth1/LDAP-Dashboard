"""Dashboard configuration and read-only persistence."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Literal, Optional

from pydantic import BaseModel, Field

MASKED_SECRET = "********"
DEFAULT_DATA_DIR = Path(os.getenv("DATA_DIR", "/app/data"))
SETTINGS_FILENAME = "settings.json"


class DashboardSettings(BaseModel):
    """Editable dashboard connection and display settings.

    Note: LDAP directory data is ALWAYS strictly read-only. Changing these
    settings only reconfigures how the dashboard connects to and displays data.
    """

    mode: Literal["demo", "ldap"] = Field(
        default="demo",
        description="Data source mode: 'demo' for built-in mock data or 'ldap' for live LDAPv3.",
    )
    server_label: str = Field(default="Homelab Directory", max_length=120)
    server_type: Literal["auto", "openldap", "lldap", "ad", "freeipa", "generic"] = "auto"

    # Connection
    host: str = Field(default="ldap.example.local", max_length=255)
    port: int = Field(default=389, ge=1, le=65535)
    use_ssl: bool = False
    use_starttls: bool = False
    verify_tls: bool = True
    ca_cert_path: str = ""
    timeout_seconds: int = Field(default=8, ge=1, le=60)

    # Bind (read-only account recommended)
    anonymous_bind: bool = False
    bind_dn: str = "cn=readonly,dc=example,dc=local"
    bind_password: str = ""

    # Directory search settings
    base_dn: str = "dc=example,dc=local"
    config_dn: str = "cn=config"
    enable_config_search: bool = True
    user_base_dn: str = ""
    group_base_dn: str = ""
    user_filter: str = "(|(objectClass=inetOrgPerson)(objectClass=person)(objectClass=posixAccount))"
    group_filter: str = "(|(objectClass=groupOfNames)(objectClass=groupOfUniqueNames)(objectClass=posixGroup)(objectClass=group))"
    max_entries: int = Field(default=500, ge=10, le=5000)

    # Web UI Group-Based Authentication
    auth_enabled: bool = True
    auth_allowed_groups: list[str] = Field(
        default_factory=lambda: ["admins", "readonly-auditors"],
        description="LDAP groups permitted to sign into the web dashboard.",
    )
    auth_session_hours: int = Field(default=12, ge=1, le=168)

    # Display preferences
    default_view: Literal["overview", "heatmap", "configs", "users", "settings"] = "overview"
    default_config_layout: Literal["group", "list"] = "group"
    heatmap_palette: Literal["emerald", "cyan", "amber", "violet"] = "cyan"
    refresh_interval_seconds: int = Field(default=60, ge=0, le=3600)
    show_raw_dn: bool = True
    compact_tables: bool = False

    # Strictly enforced invariant — cannot be turned off via UI/API.
    ldap_read_only: Literal[True] = True


def _settings_path() -> Path:
    data_dir = Path(os.getenv("DATA_DIR", str(DEFAULT_DATA_DIR)))
    data_dir.mkdir(parents=True, exist_ok=True)
    return data_dir / SETTINGS_FILENAME


def _env_defaults() -> dict:
    """Bootstrap defaults from environment variables on first run."""
    env_mode = os.getenv("LDAP_DASHBOARD_MODE", "").strip().lower()
    host = os.getenv("LDAP_HOST", "").strip()
    if env_mode not in ("demo", "ldap"):
        env_mode = "ldap" if host else "demo"

    def _bool(name: str, default: bool) -> bool:
        val = os.getenv(name)
        if val is None:
            return default
        return val.strip().lower() in ("1", "true", "yes", "on")

    def _int(name: str, default: int) -> int:
        val = os.getenv(name)
        if val is None:
            return default
        try:
            return int(val)
        except ValueError:
            return default

    return {
        "mode": env_mode,
        "server_label": os.getenv("LDAP_SERVER_LABEL", "Homelab Directory"),
        "server_type": os.getenv("LDAP_SERVER_TYPE", "auto"),
        "host": host or "ldap.example.local",
        "port": _int("LDAP_PORT", 389),
        "use_ssl": _bool("LDAP_USE_SSL", False),
        "use_starttls": _bool("LDAP_USE_STARTTLS", False),
        "verify_tls": _bool("LDAP_VERIFY_TLS", True),
        "ca_cert_path": os.getenv("LDAP_CA_CERT_PATH", ""),
        "timeout_seconds": _int("LDAP_TIMEOUT_SECONDS", 8),
        "anonymous_bind": _bool("LDAP_ANONYMOUS_BIND", False),
        "bind_dn": os.getenv("LDAP_BIND_DN", "cn=readonly,dc=example,dc=local"),
        "bind_password": os.getenv("LDAP_BIND_PASSWORD", ""),
        "base_dn": os.getenv("LDAP_BASE_DN", "dc=example,dc=local"),
        "config_dn": os.getenv("LDAP_CONFIG_DN", "cn=config"),
        "enable_config_search": _bool("LDAP_ENABLE_CONFIG_SEARCH", True),
        "user_base_dn": os.getenv("LDAP_USER_BASE_DN", ""),
        "group_base_dn": os.getenv("LDAP_GROUP_BASE_DN", ""),
        "user_filter": os.getenv(
            "LDAP_USER_FILTER",
            "(|(objectClass=inetOrgPerson)(objectClass=person)(objectClass=posixAccount))",
        ),
        "group_filter": os.getenv(
            "LDAP_GROUP_FILTER",
            "(|(objectClass=groupOfNames)(objectClass=groupOfUniqueNames)(objectClass=posixGroup)(objectClass=group))",
        ),
        "max_entries": _int("LDAP_MAX_ENTRIES", 500),
        "refresh_interval_seconds": _int("LDAP_REFRESH_INTERVAL", 60),
        "auth_enabled": _bool("AUTH_ENABLED", True),
        "auth_allowed_groups": [
            g.strip()
            for g in os.getenv("AUTH_ALLOWED_GROUPS", "admins,readonly-auditors").split(",")
            if g.strip()
        ],
        "auth_session_hours": _int("AUTH_SESSION_HOURS", 12),
        "ldap_read_only": True,
    }


def load_settings() -> DashboardSettings:
    """Load persisted settings, falling back to environment defaults."""
    path = _settings_path()
    defaults = _env_defaults()
    if path.exists():
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                merged = {**defaults, **raw}
                merged["ldap_read_only"] = True
                return DashboardSettings.model_validate(merged)
        except Exception:
            pass
    return DashboardSettings.model_validate(defaults)


def save_settings(incoming: DashboardSettings, existing: Optional[DashboardSettings] = None) -> DashboardSettings:
    """Persist dashboard settings safely while preserving masked passwords."""
    current = existing or load_settings()
    data = incoming.model_dump()
    if data.get("bind_password") in ("", MASKED_SECRET) and current.bind_password:
        # Keep existing password unless explicitly replaced with a new one.
        # Callers can clear password by switching anonymous_bind=True.
        data["bind_password"] = current.bind_password
    data["ldap_read_only"] = True
    validated = DashboardSettings.model_validate(data)
    path = _settings_path()
    path.write_text(json.dumps(validated.model_dump(), indent=2), encoding="utf-8")
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    return validated


def mask_settings(settings: DashboardSettings) -> dict:
    """Return settings dict safe for API responses (no plaintext secret)."""
    data = settings.model_dump()
    data["has_bind_password"] = bool(settings.bind_password)
    data["bind_password"] = MASKED_SECRET if settings.bind_password else ""
    data["ldap_read_only"] = True
    return data
