# LDAP Dashboard (Read-Only)

A modern, Docker-deployable, **strictly read-only** LDAPv3 observability dashboard built with FastAPI, `ldap3`, and a zero-build responsive web UI. It works out of the box in **Demo Mode** and connects cleanly to **OpenLDAP, LLDAP, Active Directory, FreeIPA**, or any generic LDAPv3 server.

<p align="center">
  <img src="app/static/icon.svg" alt="LDAP Dashboard Icon" width="96" height="96" />
</p>

<p align="center">
  <a href="https://hub.docker.com/r/otihoith/ldap-dashboard">Docker Hub: otihoith/ldap-dashboard</a>
</p>

## Features

- **Full Configuration Heatmap**
  - **Domain Matrix Heatmap**: Category × metric scores (`Health Score`, `Compliance`, `Activity`, `Security`, `Stability`, `Drift Level`, `Risk Exposure`) with selectable color palettes (`Cyan`, `Emerald`, `Amber`, `Violet`).
  - **All-Configs Tile Heatmap**: Every discovered LDAP configuration entry rendered as a clickable intensity tile (`Score`, `Drift`, `Risk`, `Activity`).
- **LDAP Configurations — Group & List Views**
  - Switch instantly between **Grouped** (collapsible category cards with health summaries) and **List** (full table) layouts.
  - Real-time search and filtering by group or status (`ok`, `warn`, `critical`).
  - Click any entry to inspect full DN, current vs. default vs. recommended value, and metrics.
- **Users & Groups Directory**
  - Searchable, filterable **Users** table (UID, CN, email, status, MFA badge, password age, SSH key count, group chips, DN).
  - **Groups** card grid with GID, `objectClass`, member counts, and clickable member chips that jump straight to the user record.
- **Group-Based Web Login**
  - Sign in using an LDAP account belonging to an authorized group (configured via `AUTH_ALLOWED_GROUPS` or in **Settings**, e.g. `admins,readonly-auditors`).
  - Checks both `memberOf` and direct directory group entries (`member`, `uniqueMember`, `memberUid`) in strictly read-only mode.
  - Issues signed HMAC-SHA256 `HttpOnly` session cookies (`SameSite=Lax`).
  - In **Demo Mode**, sign in as `cporth` (`admins`) or `kwhite` (`readonly-auditors`) with any password; non-members such as `bscott` are denied (`403`).
- **Editable Dashboard Settings (Read-Only Directory Enforced)**
  - Reconfigure connection profile, TLS/StartTLS, bind DN (passwords are masked after saving), search bases, LDAP filters, refresh interval, heatmap palette, and display density from the **Settings** view.
  - Includes a **Test Read-Only Connection** button before saving.
- **Read-Only LDIF Change Preview**
  - Stage proposed configuration changes in the UI to generate and download a standard RFC 2849 `.ldif` diff file. **Changes are never written to LDAP.**
- **Icons Included**
  - Vector SVG icon: [`app/static/icon.svg`](app/static/icon.svg)
  - 256×256 PNG icon: [`app/static/icon.png`](app/static/icon.png)
  - Multi-size `.ico` (16/32/48/64/128/256): [`favicon.ico`](favicon.ico) and [`app/static/favicon.ico`](app/static/favicon.ico)

## Read-Only Safety Guarantee

LDAP directory data is **always strictly read-only**:

1. Every `ldap3.Connection` is created with `read_only=True`.
2. The backend exposes **no** LDAP `add`, `modify`, `delete`, or `modify_dn` operations.
3. The `ldap_read_only` flag in settings is enforced as `Literal[True]` at validation time and cannot be disabled through the API or UI.
4. Proposed config edits in the **LDIF Diff** view are compared in memory only and exported as a downloadable preview labeled `# READ-ONLY EXPORT — NOT APPLIED TO LDAP`.
5. Bind passwords are stored only in `./data/settings.json` (mode `0600`) and are always masked (`********`) in API responses.

## Docker Image

Pre-built images are published on Docker Hub: **https://hub.docker.com/r/otihoith/ldap-dashboard**

Pull the latest image:

```bash
docker pull otihoith/ldap-dashboard:latest
```

Run it directly with Docker:

```bash
docker run -d \
  --name ldap-dashboard \
  --restart unless-stopped \
  -p 8080:8080 \
  -v ./data:/app/data \
  --security-opt no-new-privileges:true \
  --cap-drop ALL \
  otihoith/ldap-dashboard:latest
```

Open **http://localhost:8080** in your browser.

## Quick Start (Docker Compose)

```bash
cp .env.example .env
docker compose up -d --build
```

Open **http://localhost:8080** in your browser.

By default, the dashboard starts in **Demo Mode** (`LDAP_DASHBOARD_MODE=demo`) with a realistic dataset of 32 LDAP configs, 7 config groups, 7 directory groups, and 20 users.

To connect to a live LDAP server, either:
- Open the **Settings** tab in the dashboard, switch mode to **Live LDAPv3 Server**, enter your read-only bind details, test, and save; **or**
- Set `LDAP_DASHBOARD_MODE=ldap` and your `LDAP_*` variables in `.env` before starting Compose.

## Deploying to `charles-nano-2-desktop` (Tailscale / ARM64)

The Docker image is built on `python:3.12-slim` with pure-Python `ldap3` (no native `libldap` compilation required), so it builds and runs cleanly on both **AMD64** and **ARM64** hosts such as Armbian on `charles-nano-2-desktop`.

```bash
# Once SSH access to charles-nano-2-desktop is available:
rsync -avz --exclude data --exclude .git ./ charles-nano-2-desktop:~/ldap-dashboard/
ssh charles-nano-2-desktop "cd ~/ldap-dashboard && mkdir -p data && docker compose up -d --build"
```

Then browse to `http://charles-nano-2-desktop:8080` (or `http://100.87.29.115:8080` over Tailscale).

## Environment Variables

| Variable | Default | Description |
|---|---|---|
| `LDAP_DASHBOARD_PORT` | `8080` | Host port mapped to container port `8080` |
| `LDAP_DASHBOARD_MODE` | `demo` | `demo` (mock data) or `ldap` (live LDAPv3) |
| `LDAP_SERVER_LABEL` | `Homelab Directory` | Display label shown in UI |
| `LDAP_SERVER_TYPE` | `auto` | `auto`, `openldap`, `lldap`, `ad`, `freeipa`, `generic` |
| `LDAP_HOST` | *(empty)* | Hostname or IP of the LDAP server |
| `LDAP_PORT` | `389` | Port (`389` LDAP/StartTLS, `636` LDAPS) |
| `LDAP_USE_SSL` | `false` | Enable LDAPS |
| `LDAP_USE_STARTTLS` | `false` | Upgrade plain LDAP connection with StartTLS |
| `LDAP_VERIFY_TLS` | `true` | Verify server TLS certificate |
| `LDAP_ANONYMOUS_BIND` | `false` | Use anonymous bind instead of Bind DN |
| `LDAP_BIND_DN` | `cn=readonly,dc=example,dc=local` | Read-only bind account DN |
| `LDAP_BIND_PASSWORD` | *(empty)* | Bind password (masked in API responses) |
| `LDAP_BASE_DN` | `dc=example,dc=local` | Primary directory search base DN |
| `LDAP_CONFIG_DN` | `cn=config` | Server configuration subtree DN (optional) |
| `LDAP_ENABLE_CONFIG_SEARCH` | `true` | Enable read-only `cn=config` search |
| `LDAP_MAX_ENTRIES` | `500` | Max entries per LDAP search |
| `LDAP_REFRESH_INTERVAL` | `60` | UI auto-refresh interval in seconds (`0` disables) |
| `AUTH_ENABLED` | `true` | Require group-based login for the web UI and API |
| `AUTH_ALLOWED_GROUPS` | `admins,readonly-auditors` | Comma-separated LDAP group CNs allowed to sign in |
| `AUTH_SESSION_HOURS` | `12` | Session cookie lifetime in hours |
| `SESSION_SECRET` | *(auto-generated)* | HMAC signing secret (persisted in `./data/session.secret` if unset) |
| `DEMO_AUTH_PASSWORD` | *(empty)* | Optional password enforced in demo mode (leave blank to allow any non-empty password) |

## API Endpoints

| Method | Path | Description |
|---|---|---|
| `GET` | `/api/health` | Container health and active mode (public) |
| `GET` | `/api/auth/status` | Current session status and allowed login groups (public) |
| `POST` | `/api/auth/login` | Authenticate user against LDAP/demo and verify allowed group membership |
| `POST` | `/api/auth/logout` | Clear session cookie |
| `GET` | `/api/dashboard` | Full snapshot (overview, heatmap, configs, groups, users, masked settings) |
| `GET` | `/api/heatmap` | Domain matrix and per-config tile heatmap |
| `GET` | `/api/configs` | Configs by `view=group\|list` with `group`, `status`, `q` filters |
| `GET` | `/api/users` | Users with `q`, `group`, `status` filters |
| `GET` | `/api/groups` | Groups with `q` filter |
| `GET` | `/api/settings` | Current dashboard settings (secret masked) |
| `PUT` | `/api/settings` | Update dashboard settings (`ldap_read_only` stays `true`) |
| `POST` | `/api/settings/test` | Test LDAP connectivity in read-only mode |
| `POST` | `/api/ldif-preview` | Generate read-only RFC 2849 LDIF diff preview |
| `GET` | `/favicon.ico` | Multi-size dashboard `.ico` file |
