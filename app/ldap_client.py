"""Strictly read-only LDAPv3 client and snapshot normalizer."""

from __future__ import annotations

import ssl
from collections import defaultdict
from datetime import datetime, timezone
from typing import Any

from ldap3 import ALL, BASE, NONE, SUBTREE, Connection, Server, Tls

from app.config import DashboardSettings
from app.demo_data import build_demo_snapshot

HEATMAP_METRICS = [
    ("score", "Health Score"),
    ("compliance", "Compliance"),
    ("activity", "Activity"),
    ("security", "Security"),
    ("stability", "Stability"),
    ("drift", "Drift Level"),
    ("risk", "Risk Exposure"),
]


def _first(val: Any, default: str = "") -> str:
    if val is None:
        return default
    if isinstance(val, (list, tuple)):
        return str(val[0]) if val else default
    return str(val)


def _as_list(val: Any) -> list[str]:
    if val is None:
        return []
    if isinstance(val, (list, tuple)):
        return [str(v) for v in val if v is not None]
    return [str(val)]


def _extract_uid_from_dn(dn: str) -> str:
    if not dn:
        return ""
    first_rdn = dn.split(",", 1)[0]
    if "=" in first_rdn:
        return first_rdn.split("=", 1)[1].strip()
    return first_rdn.strip()


def _build_tls(settings: DashboardSettings) -> Tls | None:
    if not (settings.use_ssl or settings.use_starttls):
        return None
    validate = ssl.CERT_REQUIRED if settings.verify_tls else ssl.CERT_NONE
    ca_certs_file = settings.ca_cert_path.strip() or None
    return Tls(validate=validate, ca_certs_file=ca_certs_file)


def _create_readonly_connection(settings: DashboardSettings) -> tuple[Server, Connection]:
    """Construct an ldap3 Connection with read_only=True strictly enforced."""
    tls = _build_tls(settings)
    server = Server(
        settings.host,
        port=settings.port,
        use_ssl=settings.use_ssl,
        tls=tls,
        get_info=ALL,
        connect_timeout=settings.timeout_seconds,
    )
    if settings.anonymous_bind:
        conn = Connection(
            server,
            auto_bind=False,
            read_only=True,
            receive_timeout=settings.timeout_seconds,
        )
    else:
        conn = Connection(
            server,
            user=settings.bind_dn,
            password=settings.bind_password,
            auto_bind=False,
            read_only=True,
            receive_timeout=settings.timeout_seconds,
        )
    return server, conn


def test_ldap_connection(settings: DashboardSettings) -> dict[str, Any]:
    """Test connectivity and bind in read-only mode without modifying anything."""
    if settings.mode == "demo":
        return {
            "ok": True,
            "mode": "demo",
            "read_only": True,
            "message": "Demo mode is active — built-in mock directory loaded cleanly.",
            "vendor": "OpenLDAP 2.6 (Demo Dataset)",
            "naming_contexts": [settings.base_dn],
        }

    conn: Connection | None = None
    try:
        server, conn = _create_readonly_connection(settings)
        conn.open()
        if settings.use_starttls and not settings.use_ssl:
            conn.start_tls()
        if not conn.bind():
            return {
                "ok": False,
                "mode": "ldap",
                "read_only": True,
                "message": f"LDAP bind failed: {conn.result.get('description', 'unknown error')}",
            }
        info = server.info
        vendor = _first(getattr(info, "vendor_name", None)) or "Generic LDAPv3"
        naming_contexts = _as_list(getattr(info, "naming_contexts", None))
        return {
            "ok": True,
            "mode": "ldap",
            "read_only": True,
            "message": f"Read-only bind succeeded to {settings.host}:{settings.port}",
            "vendor": vendor,
            "naming_contexts": naming_contexts or [settings.base_dn],
        }
    except Exception as exc:
        return {
            "ok": False,
            "mode": "ldap",
            "read_only": True,
            "message": f"Connection error: {exc}",
        }
    finally:
        if conn is not None:
            try:
                conn.unbind()
            except Exception:
                pass


def _classify_config_group(attr_name: str, dn: str) -> str:
    low = f"{attr_name} {dn}".lower()
    if any(k in low for k in ("tls", "ssl", "cipher", "ssf", "cert")):
        return "TLS & Encryption"
    if any(k in low for k in ("access", "acl", "disallow", "root", "auth", "sasl", "passwordhash")):
        return "Authentication & ACLs"
    if any(k in low for k in ("pwd", "policy", "lockout")):
        return "Password Policy"
    if any(k in low for k in ("sync", "repl", "mirror", "serverid", "csn")):
        return "Replication & Sync"
    if any(k in low for k in ("index", "schema", "overlay", "attribute", "objectclass")):
        return "Schema & Indexing"
    if any(k in low for k in ("log", "limit", "timeout", "idle", "size", "time")):
        return "Logging & Limits"
    return "Core Directory"


def _score_config_attr(attr_name: str, value: str) -> tuple[str, int, int, int]:
    """Heuristic status, health score, drift, and risk for live LDAP attributes."""
    low_k = attr_name.lower()
    low_v = value.lower()
    redacted = any(s in low_k for s in ("password", "rootpw", "secret", "key"))
    if redacted:
        return "ok", 90, 0, 10
    if "bind_anon" in low_v:
        return "ok", 96, 0, 6
    if "tls" in low_k and "never" in low_v:
        return "warn", 62, 35, 45
    if "loglevel" in low_k and low_v in ("0", "none"):
        return "warn", 65, 30, 40
    if "timelimit" in low_k and low_v.isdigit() and int(low_v) >= 3600:
        return "warn", 60, 40, 50
    if "readonly" in low_k and "true" in low_v:
        return "ok", 100, 0, 2
    if not value or value == "(unset)":
        return "warn", 60, 30, 35
    return "ok", 86, 12, 16


def _compute_heatmap(configs: list[dict[str, Any]]) -> dict[str, Any]:
    grouped: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for cfg in configs:
        grouped[cfg["group"]].append(cfg)

    rows: list[dict[str, Any]] = []
    for group_name, items in grouped.items():
        n = max(len(items), 1)
        avg_score = round(sum(i.get("score", 80) for i in items) / n)
        avg_drift = round(sum(i.get("drift", 10) for i in items) / n)
        avg_risk = round(sum(i.get("risk", 15) for i in items) / n)
        avg_activity = round(sum(i.get("activity", 60) for i in items) / n)
        ok_count = sum(1 for i in items if i.get("status") == "ok")
        compliance = round((ok_count / n) * 100)
        security = max(0, min(100, round(100 - avg_risk * 0.9)))
        stability = max(0, min(100, round(100 - avg_drift * 0.85)))
        rows.append(
            {
                "group": group_name,
                "count": len(items),
                "values": {
                    "score": avg_score,
                    "compliance": compliance,
                    "activity": avg_activity,
                    "security": security,
                    "stability": stability,
                    "drift": avg_drift,
                    "risk": avg_risk,
                },
                "status_counts": {
                    "ok": ok_count,
                    "warn": sum(1 for i in items if i.get("status") == "warn"),
                    "critical": sum(1 for i in items if i.get("status") == "critical"),
                },
            }
        )

    # Full per-config tile heatmap list
    tiles = [
        {
            "id": cfg["id"],
            "key": cfg["key"],
            "group": cfg["group"],
            "value": cfg["value"],
            "status": cfg["status"],
            "score": cfg["score"],
            "drift": cfg["drift"],
            "risk": cfg["risk"],
            "activity": cfg["activity"],
            "dn": cfg["dn"],
        }
        for cfg in configs
    ]

    return {
        "metrics": [{"key": k, "label": label} for k, label in HEATMAP_METRICS],
        "rows": rows,
        "tiles": tiles,
    }


def _enrich_snapshot(snapshot: dict[str, Any]) -> dict[str, Any]:
    configs = snapshot.get("configs", [])
    groups = snapshot.get("groups", [])
    users = snapshot.get("users", [])

    grouped: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for cfg in configs:
        grouped[cfg["group"]].append(cfg)

    config_groups = [
        {
            "name": name,
            "count": len(items),
            "ok": sum(1 for i in items if i["status"] == "ok"),
            "warn": sum(1 for i in items if i["status"] == "warn"),
            "critical": sum(1 for i in items if i["status"] == "critical"),
            "avg_score": round(sum(i["score"] for i in items) / max(len(items), 1)),
            "items": items,
        }
        for name, items in grouped.items()
    ]

    status_counts = {
        "ok": sum(1 for c in configs if c["status"] == "ok"),
        "warn": sum(1 for c in configs if c["status"] == "warn"),
        "critical": sum(1 for c in configs if c["status"] == "critical"),
    }
    avg_health = round(sum(c["score"] for c in configs) / max(len(configs), 1)) if configs else 0
    user_status_counts = {
        "active": sum(1 for u in users if u["status"] == "active"),
        "service": sum(1 for u in users if u["status"] == "service"),
        "locked": sum(1 for u in users if u["status"] == "locked"),
        "disabled": sum(1 for u in users if u["status"] == "disabled"),
    }

    snapshot["config_groups"] = config_groups
    snapshot["heatmap"] = _compute_heatmap(configs)
    snapshot["overview"] = {
        "total_configs": len(configs),
        "total_config_groups": len(config_groups),
        "total_groups": len(groups),
        "total_users": len(users),
        "avg_health_score": avg_health,
        "status_counts": status_counts,
        "user_status_counts": user_status_counts,
        "mfa_percent": round(
            (sum(1 for u in users if u.get("mfa_enabled")) / max(len(users), 1)) * 100
        )
        if users
        else 0,
    }
    return snapshot


def _fetch_live_ldap_snapshot(settings: DashboardSettings) -> dict[str, Any]:
    now = datetime.now(timezone.utc).isoformat()
    conn: Connection | None = None
    configs: list[dict[str, Any]] = []
    groups: list[dict[str, Any]] = []
    users: list[dict[str, Any]] = []
    warnings: list[str] = []

    try:
        server, conn = _create_readonly_connection(settings)
        conn.open()
        if settings.use_starttls and not settings.use_ssl:
            conn.start_tls()
        if not conn.bind():
            raise RuntimeError(f"Bind failed: {conn.result.get('description', 'unknown error')}")

        info = server.info
        vendor = _first(getattr(info, "vendor_name", None)) or "Generic LDAPv3"
        naming_contexts = _as_list(getattr(info, "naming_contexts", None))
        effective_base = settings.base_dn.strip() or (naming_contexts[0] if naming_contexts else "")

        # 1. RootDSE metadata as Core configs
        if conn.search("", "(objectClass=*)", search_scope=BASE, attributes=["*"], size_limit=1):
            for entry in conn.entries[:1]:
                attrs = entry.entry_attributes_as_dict
                for idx, (k, vals) in enumerate(sorted(attrs.items())):
                    if k.lower() in ("objectclass",):
                        continue
                    val = ", ".join(str(v) for v in vals[:4])
                    if len(vals) > 4:
                        val += f" (+{len(vals) - 4} more)"
                    configs.append(
                        {
                            "id": f"rootdse-{idx}",
                            "key": k,
                            "group": "Core Directory",
                            "dn": "RootDSE",
                            "value": val or "(empty)",
                            "default_value": "(server-provided)",
                            "recommended_value": "(review)",
                            "status": "ok",
                            "score": 88,
                            "drift": 0,
                            "risk": 10,
                            "activity": 60,
                            "description": "RootDSE attribute discovered via read-only LDAP search.",
                            "last_modified": now,
                            "readonly": True,
                        }
                    )

        # 2. Optional cn=config discovery (OpenLDAP / 389ds)
        if settings.enable_config_search and settings.config_dn.strip():
            try:
                ok = conn.search(
                    settings.config_dn.strip(),
                    "(objectClass=*)",
                    search_scope=SUBTREE,
                    attributes=["*"],
                    size_limit=min(settings.max_entries, 120),
                )
                if ok:
                    cfg_idx = 0
                    for entry in conn.entries:
                        dn = str(entry.entry_dn)
                        for k, vals in entry.entry_attributes_as_dict.items():
                            if k.lower() in ("objectclass", "cn", "structuralobjectclass", "entryuuid", "entrycsn"):
                                continue
                            raw_val = ", ".join(str(v) for v in vals) if vals else "(unset)"
                            is_secret = any(s in k.lower() for s in ("password", "rootpw", "secret", "privatekey"))
                            display_val = "******** (redacted)" if is_secret else raw_val[:180]
                            status, score, drift, risk = _score_config_attr(k, display_val)
                            configs.append(
                                {
                                    "id": f"cfg-{cfg_idx}",
                                    "key": k,
                                    "group": _classify_config_group(k, dn),
                                    "dn": dn,
                                    "value": display_val,
                                    "default_value": "(unset)",
                                    "recommended_value": "(review)",
                                    "status": status,
                                    "score": score,
                                    "drift": drift,
                                    "risk": risk,
                                    "activity": 55,
                                    "description": f"Live LDAP configuration attribute from {dn}.",
                                    "last_modified": _first(entry.entry_attributes_as_dict.get("modifyTimestamp"), now),
                                    "readonly": True,
                                }
                            )
                            cfg_idx += 1
                            if cfg_idx >= 120:
                                break
                        if cfg_idx >= 120:
                            break
            except Exception as exc:
                warnings.append(f"cn=config search skipped or denied: {exc}")

        # 3. Groups discovery
        group_base = settings.group_base_dn.strip() or effective_base
        user_to_groups: dict[str, list[str]] = defaultdict(list)
        if group_base:
            try:
                if conn.search(
                    group_base,
                    settings.group_filter,
                    search_scope=SUBTREE,
                    attributes=["cn", "description", "gidNumber", "member", "uniqueMember", "memberUid", "objectClass"],
                    size_limit=settings.max_entries,
                ):
                    for entry in conn.entries:
                        attrs = entry.entry_attributes_as_dict
                        cn = _first(attrs.get("cn")) or _extract_uid_from_dn(str(entry.entry_dn))
                        raw_members = (
                            _as_list(attrs.get("member"))
                            + _as_list(attrs.get("uniqueMember"))
                            + _as_list(attrs.get("memberUid"))
                        )
                        norm_members = sorted({_extract_uid_from_dn(m) for m in raw_members if m})
                        for m in norm_members:
                            user_to_groups[m.lower()].append(cn)
                        oc = _as_list(attrs.get("objectClass"))
                        groups.append(
                            {
                                "cn": cn,
                                "dn": str(entry.entry_dn),
                                "gid": _first(attrs.get("gidNumber"), "-"),
                                "description": _first(attrs.get("description"), "LDAP directory group"),
                                "members": norm_members,
                                "member_count": len(norm_members),
                                "object_class": oc[0] if oc else "group",
                            }
                        )
            except Exception as exc:
                warnings.append(f"Group search warning: {exc}")

        # 4. Users discovery
        user_base = settings.user_base_dn.strip() or effective_base
        if user_base:
            try:
                if conn.search(
                    user_base,
                    settings.user_filter,
                    search_scope=SUBTREE,
                    attributes=[
                        "uid",
                        "sAMAccountName",
                        "cn",
                        "displayName",
                        "mail",
                        "department",
                        "ou",
                        "title",
                        "memberOf",
                        "sshPublicKey",
                        "pwdAccountLockedTime",
                        "userAccountControl",
                        "modifyTimestamp",
                    ],
                    size_limit=settings.max_entries,
                ):
                    for entry in conn.entries:
                        attrs = entry.entry_attributes_as_dict
                        uid = (
                            _first(attrs.get("uid"))
                            or _first(attrs.get("sAMAccountName"))
                            or _extract_uid_from_dn(str(entry.entry_dn))
                        )
                        cn = _first(attrs.get("displayName")) or _first(attrs.get("cn")) or uid
                        member_of = [_extract_uid_from_dn(g) for g in _as_list(attrs.get("memberOf"))]
                        merged_groups = sorted(set(member_of + user_to_groups.get(uid.lower(), [])))

                        status = "active"
                        if _first(attrs.get("pwdAccountLockedTime")):
                            status = "locked"
                        uac = _first(attrs.get("userAccountControl"))
                        if uac.isdigit() and (int(uac) & 2):
                            status = "disabled"

                        users.append(
                            {
                                "uid": uid,
                                "cn": cn,
                                "mail": _first(attrs.get("mail"), "-"),
                                "department": _first(attrs.get("department")) or _first(attrs.get("ou"), "-"),
                                "title": _first(attrs.get("title"), "-"),
                                "status": status,
                                "groups": merged_groups,
                                "mfa_enabled": False,
                                "pwd_age_days": None,
                                "ssh_keys_count": len(_as_list(attrs.get("sshPublicKey"))),
                                "last_login": _first(attrs.get("modifyTimestamp"), ""),
                                "dn": str(entry.entry_dn),
                            }
                        )
            except Exception as exc:
                warnings.append(f"User search warning: {exc}")

        return _enrich_snapshot(
            {
                "mode": "ldap",
                "connected": True,
                "read_only": True,
                "warning": "; ".join(warnings) if warnings else None,
                "generated_at": now,
                "server": {
                    "label": settings.server_label,
                    "host": settings.host,
                    "port": settings.port,
                    "vendor": vendor,
                    "base_dn": effective_base,
                    "config_dn": settings.config_dn,
                    "tls_active": bool(settings.use_ssl or settings.use_starttls),
                    "ldap_version": 3,
                    "bind_identity": "anonymous" if settings.anonymous_bind else settings.bind_dn,
                    "read_only_enforced": True,
                },
                "configs": configs,
                "groups": groups,
                "users": users,
            }
        )
    except Exception as exc:
        fallback = _enrich_snapshot(build_demo_snapshot(settings.server_label, settings.base_dn))
        fallback["mode"] = "ldap"
        fallback["connected"] = False
        fallback["warning"] = f"Live LDAP connection failed ({exc}). Showing empty-safe preview disabled; switch to Demo mode or check Settings."
        fallback["server"]["host"] = settings.host
        fallback["server"]["port"] = settings.port
        fallback["configs"] = []
        fallback["config_groups"] = []
        fallback["groups"] = []
        fallback["users"] = []
        fallback["heatmap"] = {"metrics": [{"key": k, "label": label} for k, label in HEATMAP_METRICS], "rows": [], "tiles": []}
        fallback["overview"] = {
            "total_configs": 0,
            "total_config_groups": 0,
            "total_groups": 0,
            "total_users": 0,
            "avg_health_score": 0,
            "status_counts": {"ok": 0, "warn": 0, "critical": 0},
            "user_status_counts": {"active": 0, "service": 0, "locked": 0, "disabled": 0},
            "mfa_percent": 0,
        }
        return fallback
    finally:
        if conn is not None:
            try:
                conn.unbind()
            except Exception:
                pass


def fetch_snapshot(settings: DashboardSettings) -> dict[str, Any]:
    """Return enriched read-only dashboard snapshot for demo or live LDAP mode."""
    if settings.mode == "demo":
        return _enrich_snapshot(build_demo_snapshot(settings.server_label, settings.base_dn))
    return _fetch_live_ldap_snapshot(settings)


def build_ldif_preview(snapshot: dict[str, Any], proposed: dict[str, str]) -> dict[str, Any]:
    """Generate a safe, read-only RFC 2849 LDIF diff preview (NEVER applied)."""
    configs_by_id = {c["id"]: c for c in snapshot.get("configs", [])}
    changes: list[dict[str, str]] = []
    lines = [
        "# ==================================================================",
        "# READ-ONLY LDIF CHANGE PREVIEW",
        "# Generated by LDAP Dashboard (strictly read-only — NOT applied!)",
        f"# Timestamp: {datetime.now(timezone.utc).isoformat()}",
        "# Review carefully before applying manually with ldapmodify.",
        "# ==================================================================",
        "",
    ]

    for cfg_id, new_val in proposed.items():
        cfg = configs_by_id.get(cfg_id)
        if not cfg:
            continue
        new_clean = new_val.strip()
        if new_clean == str(cfg["value"]).strip():
            continue
        attr_name = cfg["key"].split("[", 1)[0]
        changes.append(
            {
                "id": cfg_id,
                "dn": cfg["dn"],
                "attribute": attr_name,
                "old_value": str(cfg["value"]),
                "new_value": new_clean,
            }
        )
        lines.extend(
            [
                f"dn: {cfg['dn']}",
                "changetype: modify",
                f"replace: {attr_name}",
                f"{attr_name}: {new_clean}",
                "-",
                "",
            ]
        )

    if not changes:
        lines.append("# No changes detected compared to current read-only snapshot.")

    return {
        "applied": False,
        "read_only": True,
        "change_count": len(changes),
        "changes": changes,
        "ldif": "\n".join(lines),
    }
