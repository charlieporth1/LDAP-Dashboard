# AI Changelog

All notable changes created by the AI assistant for this repository are documented here.

## [1.1.0] — 2026-12-25

### Added
- **Group-Based Web Login (`app/auth.py`)**
  - Added read-only LDAP group authentication verifying both `memberOf` and direct group entries (`member`, `uniqueMember`, `memberUid`) with RFC 4515 filter escaping.
  - Added signed HMAC-SHA256 `HttpOnly` `SameSite=Lax` session cookies with auto-generated `session.secret` (`0600`) or `SESSION_SECRET` env var.
  - Added `/api/auth/status`, `/api/auth/login`, and `/api/auth/logout` endpoints and enforced `require_auth` on all protected API routes.
  - Added demo-mode group login enforcement (e.g., `cporth`/`kwhite` allowed, non-member `bscott` denied `403`, locked `mrossi` denied `403`).
  - Added Login overlay screen, sidebar user/group pill with Sign Out button, and Auth settings section in the Settings view.
  - Added `AUTH_ENABLED`, `AUTH_ALLOWED_GROUPS`, `AUTH_SESSION_HOURS`, `SESSION_SECRET`, and `DEMO_AUTH_PASSWORD` to `.env.example`, `docker-compose.yml`, and `README.md`.

## [1.0.0] — 2026-12-25

### Added
- **FastAPI Backend (`app/`)**
  - `app/config.py`: Editable `DashboardSettings` model persisted to `DATA_DIR/settings.json` with `0600` permissions, environment variable bootstrap defaults, bind password masking (`********`), and enforced `ldap_read_only: Literal[True]`.
  - `app/demo_data.py`: Built-in read-only demo dataset featuring 32 LDAP configuration entries across 7 groups, 7 directory groups, and 20 users for immediate testing without a live LDAP server.
  - `app/ldap_client.py`: Pure-Python `ldap3` read-only LDAPv3 client (`read_only=True` on every connection, no write operations exposed), RootDSE/`cn=config`/groups/users discovery, heatmap computation, and offline RFC 2849 LDIF diff preview generator.
  - `app/main.py`: REST API (`/api/health`, `/api/dashboard`, `/api/heatmap`, `/api/configs`, `/api/users`, `/api/groups`, `/api/settings`, `/api/settings/test`, `/api/ldif-preview`), `/favicon.ico`, and static frontend hosting.
- **Responsive Web Dashboard (`app/static/`)**
  - `index.html`, `styles.css`, `app.js`: Dark-mode-first single-page dashboard with Overview KPIs, full Matrix & Tile Heatmap (with 4 selectable palettes and intensity metrics), LDAP Configs in both **Grouped** and **List** views, Users & Groups directory with drill-down detail drawers, Read-Only LDIF Diff export, and editable Settings form.
  - Zero external CDN dependencies so the UI runs cleanly offline over Tailscale.
- **Icons**
  - `app/static/icon.svg`: Vector dashboard icon featuring a 3×3 config heatmap grid and read-only emerald lock badge.
  - `app/static/icon.png`: 256×256 anti-aliased PNG icon.
  - `app/static/favicon.ico` and root `favicon.ico`: Multi-size `.ico` file containing `16, 32, 48, 64, 128, 256` PNG frames.
- **Docker & Deployment**
  - `Dockerfile`: Lightweight non-root `python:3.12-slim` image with built-in healthcheck (ARM64/AMD64 compatible).
  - `docker-compose.yml`: Ready-to-run Compose stack with persistent `./data:/app/data` volume, `no-new-privileges`, and `cap_drop: ALL`.
  - `.env.example`, `.dockerignore`, `.gitignore`.
- **Documentation**
  - `README.md`: Feature overview, read-only safety guarantees, Docker Compose quickstart, Tailscale deployment instructions for `charles-nano-2-desktop`, environment variables, and API reference.
  - `AI-Changelog.md`: This changelog.

### Notes & Decisions
- **Read-only + Reconfigure**: Per user confirmation, LDAP directory data is strictly read-only at both the client and API layers, while dashboard connection/filter/display settings are editable and proposed config edits export as a read-only LDIF diff preview.
- **Remote Deploy Status (`charles-nano-2-desktop`)**: Reachable over Tailscale (`100.87.29.115`), but SSH login as `charlesp` was rejected by `/usr/local/lib/security/pam_host_acl.py failed: exit code 13`. Per user confirmation, the app was built and tested locally with Docker first and is ready to deploy to `charles-nano-2-desktop` once SSH access/credentials are resolved.
