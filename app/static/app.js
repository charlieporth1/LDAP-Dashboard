(() => {
  "use strict";

  const state = {
    snapshot: null,
    view: "overview",
    configLayout: "group",
    dirTab: "users",
    palette: "cyan",
    tileMetric: "score",
    stagedChanges: {},
    refreshTimer: null,
  };

  const PALETTES = {
    cyan: [
      [15, 32, 56],
      [14, 72, 102],
      [8, 122, 152],
      [6, 172, 202],
      [34, 211, 238],
    ],
    emerald: [
      [14, 38, 34],
      [14, 78, 62],
      [16, 128, 92],
      [26, 176, 122],
      [52, 211, 153],
    ],
    amber: [
      [42, 32, 18],
      [96, 66, 20],
      [158, 104, 18],
      [214, 148, 22],
      [251, 191, 36],
    ],
    violet: [
      [30, 22, 52],
      [68, 42, 118],
      [108, 68, 178],
      [142, 98, 220],
      [176, 142, 250],
    ],
  };

  const ALERT_PALETTE = [
    [16, 48, 46],
    [48, 86, 48],
    [148, 118, 28],
    [206, 98, 32],
    [220, 62, 62],
  ];

  const VIEW_META = {
    overview: ["Overview", "Read-only LDAP directory observability"],
    heatmap: ["Full Configuration Heatmap", "Every LDAP config scored across health, compliance, drift, and risk"],
    configs: ["LDAP Configurations", "Browse all LDAP configs grouped by category or flat list (read-only)"],
    users: ["Users & Groups", "Inspect LDAP user accounts, MFA status, and group memberships"],
    ldif: ["LDIF Change Preview", "Read-only RFC 2849 diff generator — never writes to LDAP"],
    settings: ["Settings", "Reconfigure dashboard connection, filters, and display preferences"],
  };

  const $ = (sel) => document.querySelector(sel);
  const $$ = (sel) => Array.from(document.querySelectorAll(sel));

  function esc(str) {
    return String(str ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function showToast(msg) {
    const el = $("#toast");
    el.textContent = msg;
    el.classList.remove("hidden");
    clearTimeout(showToast._t);
    showToast._t = setTimeout(() => el.classList.add("hidden"), 2800);
  }

  function interpColor(stops, value) {
    const t = Math.max(0, Math.min(1, value / 100));
    const scaled = t * (stops.length - 1);
    const i = Math.floor(scaled);
    const f = scaled - i;
    const c1 = stops[i];
    const c2 = stops[Math.min(i + 1, stops.length - 1)];
    const r = Math.round(c1[0] + (c2[0] - c1[0]) * f);
    const g = Math.round(c1[1] + (c2[1] - c1[1]) * f);
    const b = Math.round(c1[2] + (c2[2] - c1[2]) * f);
    const lum = 0.299 * r + 0.587 * g + 0.114 * b;
    return {
      bg: `rgb(${r}, ${g}, ${b})`,
      fg: lum > 152 ? "#07111f" : "#f1f5f9",
    };
  }

  function metricColor(metric, value) {
    const isAlert = metric === "drift" || metric === "risk";
    return interpColor(isAlert ? ALERT_PALETTE : (PALETTES[state.palette] || PALETTES.cyan), value);
  }

  function updateLegend() {
    const stops = PALETTES[state.palette] || PALETTES.cyan;
    const cssStops = stops.map((c) => `rgb(${c[0]},${c[1]},${c[2]})`).join(", ");
    const el = $("#legend-scale");
    if (el) el.style.background = `linear-gradient(90deg, ${cssStops})`;
  }

  function setView(view) {
    if (!VIEW_META[view]) view = "overview";
    state.view = view;
    $$(".nav-item").forEach((b) => b.classList.toggle("active", b.dataset.view === view));
    $$(".view").forEach((s) => s.classList.toggle("active", s.id === `view-${view}`));
    $("#page-title").textContent = VIEW_META[view][0];
    $("#page-subtitle").textContent = VIEW_META[view][1];
    $("#sidebar").classList.remove("open");
    if (view === "ldif") renderLdif();
  }

  async function checkAuthAndBoot() {
    try {
      const res = await fetch("/api/auth/status");
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const status = await res.json();
      if (status.auth_enabled && !status.authenticated) {
        showLoginOverlay(status);
        return;
      }
      hideLoginOverlay();
      renderAuthUser(status.user, status.auth_enabled);
      await loadDashboard();
    } catch (err) {
      showToast(`Auth check failed: ${err.message}`);
    }
  }

  function showLoginOverlay(status) {
    if (state.refreshTimer) clearInterval(state.refreshTimer);
    $("#login-overlay").classList.remove("hidden");
    $("#login-subtitle").textContent = status.server_label
      ? `Sign in to ${status.server_label} with an authorized group account.`
      : "Sign in with an LDAP account belonging to an authorized group.";
    const groups = status.allowed_groups || [];
    $("#login-allowed-groups").innerHTML = groups.length
      ? `<span>Allowed groups:</span>` + groups.map((g) => `<span class="chip">${esc(g)}</span>`).join("")
      : `<span>Any active directory user may sign in.</span>`;
    $("#login-demo-hint").classList.toggle("hidden", status.mode !== "demo");
    $("#login-error").classList.add("hidden");
    setTimeout(() => $("#login-username")?.focus(), 50);
  }

  function hideLoginOverlay() {
    $("#login-overlay").classList.add("hidden");
  }

  function renderAuthUser(user, authEnabled) {
    const pill = $("#auth-user-pill");
    if (!authEnabled || !user) {
      pill.classList.add("hidden");
      return;
    }
    pill.classList.remove("hidden");
    $("#auth-user-name").textContent = user.display_name || user.username;
    const grps = (user.matched_groups && user.matched_groups.length) ? user.matched_groups : (user.groups || []);
    $("#auth-user-groups").textContent = grps.length ? grps.join(", ") : "authenticated";
  }

  async function loadDashboard() {
    try {
      const res = await fetch("/api/dashboard");
      if (res.status === 401) {
        await checkAuthAndBoot();
        return;
      }
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const data = await res.json();
      const firstLoad = !state.snapshot;
      state.snapshot = data;
      if (data.session) {
        renderAuthUser(data.session, data.session.auth_enabled !== false);
      }

      if (data.settings) {
        state.palette = data.settings.heatmap_palette || "cyan";
        $("#heatmap-palette").value = state.palette;
        document.body.classList.toggle("compact", !!data.settings.compact_tables);
        if (firstLoad) {
          state.configLayout = data.settings.default_config_layout || "group";
          setView(data.settings.default_view || "overview");
        }
        setupAutoRefresh(data.settings.refresh_interval_seconds || 0);
        populateSettingsForm(data.settings);
      }

      renderHeaderAndBadges();
      renderOverview();
      renderHeatmap();
      populateFilters();
      renderConfigs();
      renderDirectory();
      renderLdif();
      updateLegend();
    } catch (err) {
      showToast(`Failed to load dashboard: ${err.message}`);
    }
  }

  function setupAutoRefresh(seconds) {
    if (state.refreshTimer) clearInterval(state.refreshTimer);
    if (seconds > 0) {
      state.refreshTimer = setInterval(loadDashboard, seconds * 1000);
    }
  }

  function renderHeaderAndBadges() {
    const s = state.snapshot;
    $("#badge-configs").textContent = s.overview.total_configs;
    $("#badge-users").textContent = s.overview.total_users;
    $("#server-name").textContent = s.server.label;
    $("#server-mode").textContent = s.mode === "demo" ? "Demo Dataset • Read-Only" : (s.connected ? "Live LDAPv3 • Read-Only" : "Connection Failed");
    $("#conn-dot").className = `dot ${s.connected ? "ok" : "err"}`;
    $("#last-sync").textContent = `Updated ${new Date(s.generated_at).toLocaleTimeString()}`;

    const banner = $("#warning-banner");
    if (s.warning) {
      banner.textContent = s.warning;
      banner.classList.remove("hidden");
    } else {
      banner.classList.add("hidden");
    }
  }

  function renderOverview() {
    const s = state.snapshot;
    const o = s.overview;
    const scoreColor = o.avg_health_score >= 85 ? "var(--ok)" : o.avg_health_score >= 65 ? "var(--warn)" : "var(--crit)";

    $("#kpi-grid").innerHTML = `
      <div class="kpi">
        <div class="kpi-label">LDAP Config Entries</div>
        <div class="kpi-value">${o.total_configs}</div>
        <div class="kpi-meta"><span>${o.total_config_groups} groups</span> • <span style="color:var(--ok)">${o.status_counts.ok} OK</span></div>
      </div>
      <div class="kpi">
        <div class="kpi-label">Overall Health Score</div>
        <div class="kpi-value" style="color:${scoreColor}">${o.avg_health_score}%</div>
        <div class="kpi-meta"><span style="color:var(--warn)">${o.status_counts.warn} warn</span> • <span style="color:var(--crit)">${o.status_counts.critical} critical</span></div>
      </div>
      <div class="kpi">
        <div class="kpi-label">Directory Users</div>
        <div class="kpi-value">${o.total_users}</div>
        <div class="kpi-meta"><span>${o.user_status_counts.active} active</span> • <span>${o.user_status_counts.service} service</span> • <span>${o.mfa_percent}% MFA</span></div>
      </div>
      <div class="kpi">
        <div class="kpi-label">Directory Groups</div>
        <div class="kpi-value">${o.total_groups}</div>
        <div class="kpi-meta"><span>${s.read_only ? "Read-only enforced" : ""}</span></div>
      </div>
    `;

    // Compact heatmap preview
    $("#overview-heatmap").innerHTML = buildMatrixHeatmapHtml(s.heatmap, true);
    bindMatrixClicks($("#overview-heatmap"));

    // Attention items
    const flagged = s.configs.filter((c) => c.status !== "ok").sort((a, b) => a.score - b.score).slice(0, 6);
    if (!flagged.length) {
      $("#attention-list").innerHTML = `<div class="muted">No warnings or critical configuration items detected.</div>`;
    } else {
      $("#attention-list").innerHTML = flagged
        .map(
          (c) => `
        <div class="att-item" data-cfg-id="${esc(c.id)}">
          <div>
            <div class="att-key">${esc(c.key)}</div>
            <div class="att-sub">${esc(c.group)} • ${esc(c.value)}</div>
          </div>
          <span class="pill ${esc(c.status)}">${esc(c.status)}</span>
        </div>`
        )
        .join("");
      $$("#attention-list .att-item").forEach((el) => {
        el.addEventListener("click", () => openConfigDrawer(el.dataset.cfgId));
      });
    }

    const sv = s.server;
    const fields = [
      ["Label", sv.label],
      ["Vendor", sv.vendor],
      ["Endpoint", `${sv.host}:${sv.port}`],
      ["Base DN", sv.base_dn],
      ["Config DN", sv.config_dn || "(disabled)"],
      ["TLS", sv.tls_active ? "Enabled" : "Plain"],
      ["Bind Identity", sv.bind_identity],
      ["Access Mode", "Strictly Read-Only"],
    ];
    $("#server-details").innerHTML = fields
      .map(([k, v]) => `<div class="kv-item"><div class="kv-k">${esc(k)}</div><div class="kv-v">${esc(v)}</div></div>`)
      .join("");
  }

  function buildMatrixHeatmapHtml(heatmap, compact) {
    if (!heatmap || !heatmap.rows.length) {
      return `<div class="muted">No configuration metrics available yet.</div>`;
    }
    const metrics = compact ? heatmap.metrics.slice(0, 5) : heatmap.metrics;
    const header = `<tr><th>Config Group</th>${metrics.map((m) => `<th>${esc(m.label)}</th>`).join("")}</tr>`;
    const body = heatmap.rows
      .map((row) => {
        const cells = metrics
          .map((m) => {
            const val = row.values[m.key] ?? 0;
            const c = metricColor(m.key, val);
            return `<td class="hm-cell" data-hm-group="${esc(row.group)}" title="${esc(row.group)} — ${esc(m.label)}: ${val}% (OK:${row.status_counts.ok} Warn:${row.status_counts.warn} Crit:${row.status_counts.critical})" style="background:${c.bg};color:${c.fg}">${val}%</td>`;
          })
          .join("");
        return `<tr><td class="hm-row-label">${esc(row.group)}<span class="hm-row-count">(${row.count})</span></td>${cells}</tr>`;
      })
      .join("");
    return `<table class="hm-table"><thead>${header}</thead><tbody>${body}</tbody></table>`;
  }

  function bindMatrixClicks(container) {
    container.querySelectorAll("[data-hm-group]").forEach((cell) => {
      cell.addEventListener("click", () => {
        $("#cfg-group-filter").value = cell.dataset.hmGroup;
        setView("configs");
        renderConfigs();
      });
    });
  }

  function renderHeatmap() {
    const s = state.snapshot;
    const matrixEl = $("#matrix-heatmap");
    matrixEl.innerHTML = buildMatrixHeatmapHtml(s.heatmap, false);
    bindMatrixClicks(matrixEl);

    const tileEl = $("#tile-heatmap");
    const metric = state.tileMetric;
    const tiles = s.heatmap.tiles || [];
    if (!tiles.length) {
      tileEl.innerHTML = `<div class="muted">No configuration entries to display.</div>`;
      return;
    }
    tileEl.innerHTML = tiles
      .map((t) => {
        const val = t[metric] ?? 0;
        const c = metricColor(metric, val);
        return `
        <div class="hm-tile" data-cfg-id="${esc(t.id)}" style="background:${c.bg};color:${c.fg}" title="${esc(t.key)} = ${esc(t.value)}">
          <div class="hm-tile-key">${esc(t.key)}</div>
          <div class="hm-tile-group">${esc(t.group)}</div>
          <div class="hm-tile-bottom">
            <span>${esc(metric.toUpperCase())}: ${val}%</span>
            <span>${esc(t.status.toUpperCase())}</span>
          </div>
        </div>`;
      })
      .join("");
    tileEl.querySelectorAll(".hm-tile").forEach((el) => {
      el.addEventListener("click", () => openConfigDrawer(el.dataset.cfgId));
    });
    updateLegend();
  }

  function populateFilters() {
    const s = state.snapshot;
    const cfgGroupSel = $("#cfg-group-filter");
    const prevCfg = cfgGroupSel.value;
    const cfgGroups = s.config_groups.map((g) => g.name);
    cfgGroupSel.innerHTML = `<option value="">All Groups</option>` + cfgGroups.map((g) => `<option value="${esc(g)}">${esc(g)}</option>`).join("");
    if (cfgGroups.includes(prevCfg)) cfgGroupSel.value = prevCfg;

    const userGroupSel = $("#user-group-filter");
    const prevUg = userGroupSel.value;
    const dirGroups = s.groups.map((g) => g.cn);
    userGroupSel.innerHTML = `<option value="">All Groups</option>` + dirGroups.map((g) => `<option value="${esc(g)}">${esc(g)}</option>`).join("");
    if (dirGroups.includes(prevUg)) userGroupSel.value = prevUg;
  }

  function renderConfigTableRows(items) {
    const showDn = state.snapshot.settings?.show_raw_dn !== false;
    return `
      <div class="table-scroll">
        <table class="data-table">
          <thead>
            <tr>
              <th>Key</th>
              <th>Current Value</th>
              <th>Group</th>
              <th>Status</th>
              <th>Score</th>
              ${showDn ? "<th>DN</th>" : ""}
            </tr>
          </thead>
          <tbody>
            ${items
              .map((c) => {
                const barColor = c.score >= 85 ? "var(--ok)" : c.score >= 65 ? "var(--warn)" : "var(--crit)";
                return `
                <tr class="clickable-row" data-cfg-id="${esc(c.id)}">
                  <td class="mono"><strong>${esc(c.key)}</strong></td>
                  <td class="mono">${esc(c.value)}</td>
                  <td class="muted">${esc(c.group)}</td>
                  <td><span class="pill ${esc(c.status)}">${esc(c.status)}</span></td>
                  <td>
                    <div class="score-wrap">
                      <div class="score-bar"><div class="score-fill" style="width:${c.score}%;background:${barColor}"></div></div>
                      <span class="mono">${c.score}</span>
                    </div>
                  </td>
                  ${showDn ? `<td class="mono muted">${esc(c.dn)}</td>` : ""}
                </tr>`;
              })
              .join("")}
          </tbody>
        </table>
      </div>`;
  }

  function renderConfigs() {
    const s = state.snapshot;
    const q = ($("#cfg-search").value || "").toLowerCase();
    const grp = $("#cfg-group-filter").value;
    const st = $("#cfg-status-filter").value;

    $$("[data-cfg-layout]").forEach((b) => b.classList.toggle("active", b.dataset.cfgLayout === state.configLayout));

    const filtered = s.configs.filter((c) => {
      if (grp && c.group !== grp) return false;
      if (st && c.status !== st) return false;
      if (q) {
        const hay = `${c.key} ${c.value} ${c.group} ${c.dn} ${c.description || ""}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

    const container = $("#configs-container");
    if (!filtered.length) {
      container.innerHTML = `<div class="muted" style="padding:18px 0">No LDAP configurations match your filter.</div>`;
      return;
    }

    if (state.configLayout === "list") {
      container.innerHTML = renderConfigTableRows(filtered);
    } else {
      const byGroup = {};
      filtered.forEach((c) => {
        (byGroup[c.group] ||= []).push(c);
      });
      container.innerHTML = Object.entries(byGroup)
        .map(([name, items]) => {
          const ok = items.filter((i) => i.status === "ok").length;
          const warn = items.filter((i) => i.status === "warn").length;
          const crit = items.filter((i) => i.status === "critical").length;
          const avg = Math.round(items.reduce((acc, i) => acc + i.score, 0) / items.length);
          return `
          <div class="group-card">
            <div class="group-head">
              <div>
                <span class="group-title">${esc(name)}</span>
                <span class="muted" style="margin-left:8px">${items.length} entries</span>
              </div>
              <div class="group-stats">
                <span class="pill ok">${ok} OK</span>
                ${warn ? `<span class="pill warn">${warn} Warn</span>` : ""}
                ${crit ? `<span class="pill critical">${crit} Crit</span>` : ""}
                <span class="mono muted">Avg ${avg}%</span>
              </div>
            </div>
            <div class="group-body">${renderConfigTableRows(items)}</div>
          </div>`;
        })
        .join("");

      container.querySelectorAll(".group-head").forEach((head) => {
        head.addEventListener("click", () => head.parentElement.classList.toggle("collapsed"));
      });
    }

    container.querySelectorAll("[data-cfg-id]").forEach((row) => {
      row.addEventListener("click", () => openConfigDrawer(row.dataset.cfgId));
    });
  }

  function renderDirectory() {
    const s = state.snapshot;
    const q = ($("#dir-search").value || "").toLowerCase();
    const grp = $("#user-group-filter").value;
    const st = $("#user-status-filter").value;
    const showDn = s.settings?.show_raw_dn !== false;

    $$("[data-dir-tab]").forEach((b) => b.classList.toggle("active", b.dataset.dirTab === state.dirTab));
    $("#user-group-filter").classList.toggle("hidden", state.dirTab !== "users");
    $("#user-status-filter").classList.toggle("hidden", state.dirTab !== "users");

    const container = $("#dir-container");
    if (state.dirTab === "groups") {
      const groups = s.groups.filter((g) => {
        if (!q) return true;
        return `${g.cn} ${g.description} ${g.dn} ${(g.members || []).join(" ")}`.toLowerCase().includes(q);
      });
      if (!groups.length) {
        container.innerHTML = `<div class="muted" style="padding:18px 0">No LDAP groups found.</div>`;
        return;
      }
      container.innerHTML = `<div class="dir-groups-grid">${groups
        .map(
          (g) => `
        <div class="dir-group-card">
          <div class="dir-group-head">
            <span class="dir-group-name">cn=${esc(g.cn)}</span>
            <span class="pill ok">${g.member_count} members</span>
          </div>
          <div class="muted" style="margin-bottom:8px">${esc(g.description)}</div>
          <div class="muted mono" style="margin-bottom:8px">gid: ${esc(g.gid)} • ${esc(g.object_class)}</div>
          ${showDn ? `<div class="muted mono" style="margin-bottom:8px;word-break:break-all">${esc(g.dn)}</div>` : ""}
          <div>${(g.members || []).map((m) => `<span class="chip" data-jump-user="${esc(m)}">${esc(m)}</span>`).join("")}</div>
        </div>`
        )
        .join("")}</div>`;

      container.querySelectorAll("[data-jump-user]").forEach((chip) => {
        chip.addEventListener("click", () => {
          state.dirTab = "users";
          $("#dir-search").value = chip.dataset.jumpUser;
          renderDirectory();
        });
      });
      return;
    }

    const users = s.users.filter((u) => {
      if (grp && !(u.groups || []).includes(grp)) return false;
      if (st && u.status !== st) return false;
      if (q) {
        const hay = `${u.uid} ${u.cn} ${u.mail} ${u.department} ${u.title} ${u.dn} ${(u.groups || []).join(" ")}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

    if (!users.length) {
      container.innerHTML = `<div class="muted" style="padding:18px 0">No LDAP users match your filter.</div>`;
      return;
    }

    container.innerHTML = `
      <div class="table-scroll">
        <table class="data-table">
          <thead>
            <tr>
              <th>UID</th>
              <th>Name</th>
              <th>Email</th>
              <th>Status</th>
              <th>MFA</th>
              <th>Groups</th>
              <th>SSH Keys</th>
              ${showDn ? "<th>DN</th>" : ""}
            </tr>
          </thead>
          <tbody>
            ${users
              .map(
                (u) => `
              <tr class="clickable-row" data-uid="${esc(u.uid)}">
                <td class="mono"><strong>${esc(u.uid)}</strong></td>
                <td>${esc(u.cn)}</td>
                <td class="muted">${esc(u.mail)}</td>
                <td><span class="pill ${esc(u.status)}">${esc(u.status)}</span></td>
                <td>${u.mfa_enabled ? `<span class="pill ok">On</span>` : `<span class="pill warn">Off</span>`}</td>
                <td>${(u.groups || []).slice(0, 3).map((g) => `<span class="chip">${esc(g)}</span>`).join("")}${(u.groups || []).length > 3 ? `<span class="muted">+${u.groups.length - 3}</span>` : ""}</td>
                <td class="mono">${u.ssh_keys_count ?? 0}</td>
                ${showDn ? `<td class="mono muted">${esc(u.dn)}</td>` : ""}
              </tr>`
              )
              .join("")}
          </tbody>
        </table>
      </div>`;

    container.querySelectorAll("[data-uid]").forEach((row) => {
      row.addEventListener("click", () => openUserDrawer(row.dataset.uid));
    });
  }

  function openConfigDrawer(cfgId) {
    const c = state.snapshot.configs.find((i) => i.id === cfgId);
    if (!c) return;
    $("#drawer-kicker").textContent = "READ-ONLY LDAP CONFIG";
    $("#drawer-title").textContent = c.key;
    const stagedVal = state.stagedChanges[c.id] ?? c.value;
    $("#drawer-body").innerHTML = `
      <div class="kv-item"><div class="kv-k">Group</div><div class="kv-v">${esc(c.group)}</div></div>
      <div class="kv-item"><div class="kv-k">Distinguished Name</div><div class="kv-v">${esc(c.dn)}</div></div>
      <div class="kv-item"><div class="kv-k">Current Value (Read-Only)</div><div class="kv-v">${esc(c.value)}</div></div>
      <div class="kv-item"><div class="kv-k">Default / Recommended</div><div class="kv-v">Default: ${esc(c.default_value)}<br/>Rec: ${esc(c.recommended_value)}</div></div>
      <div class="kv-item"><div class="kv-k">Status &amp; Metrics</div><div class="kv-v"><span class="pill ${esc(c.status)}">${esc(c.status)}</span> &nbsp; Score ${c.score}% • Drift ${c.drift}% • Risk ${c.risk}%</div></div>
      <div class="kv-item"><div class="kv-k">Description</div><div class="muted" style="margin-top:4px">${esc(c.description || "")}</div></div>
      <div class="kv-item">
        <div class="kv-k">Stage Read-Only LDIF Proposal</div>
        <p class="muted" style="margin:4px 0 8px">Generates an offline LDIF diff preview only. Never modifies the LDAP server.</p>
        <div style="display:flex;gap:8px;flex-wrap:wrap">
          <input type="text" id="stage-input" class="input" style="flex:1;min-width:180px" value="${esc(stagedVal)}" />
          <button class="btn btn-primary btn-sm" id="btn-stage-change">Stage Diff</button>
        </div>
      </div>
    `;
    $("#btn-stage-change").addEventListener("click", () => {
      const next = $("#stage-input").value.trim();
      if (next && next !== String(c.value).trim()) {
        state.stagedChanges[c.id] = next;
        showToast(`Staged read-only LDIF proposal for ${c.key}`);
      } else {
        delete state.stagedChanges[c.id];
        showToast(`Cleared proposal for ${c.key}`);
      }
      updateLdifBadge();
      if (state.view === "ldif") renderLdif();
      closeDrawer();
    });
    openDrawer();
  }

  function openUserDrawer(uid) {
    const u = state.snapshot.users.find((i) => i.uid === uid);
    if (!u) return;
    $("#drawer-kicker").textContent = "READ-ONLY LDAP USER";
    $("#drawer-title").textContent = u.cn;
    $("#drawer-body").innerHTML = `
      <div class="kv-item"><div class="kv-k">UID</div><div class="kv-v">${esc(u.uid)}</div></div>
      <div class="kv-item"><div class="kv-k">Distinguished Name</div><div class="kv-v">${esc(u.dn)}</div></div>
      <div class="kv-item"><div class="kv-k">Email</div><div class="kv-v">${esc(u.mail)}</div></div>
      <div class="kv-item"><div class="kv-k">Department / Title</div><div class="kv-v">${esc(u.department)} — ${esc(u.title)}</div></div>
      <div class="kv-item"><div class="kv-k">Account Status</div><div class="kv-v"><span class="pill ${esc(u.status)}">${esc(u.status)}</span> &nbsp; MFA: ${u.mfa_enabled ? "Enabled" : "Disabled"}</div></div>
      <div class="kv-item"><div class="kv-k">Password Age / SSH Keys</div><div class="kv-v">${u.pwd_age_days != null ? `${u.pwd_age_days} days` : "N/A"} • ${u.ssh_keys_count ?? 0} keys</div></div>
      <div class="kv-item"><div class="kv-k">Group Memberships</div><div style="margin-top:6px">${(u.groups || []).map((g) => `<span class="chip">${esc(g)}</span>`).join("") || "<span class='muted'>None</span>"}</div></div>
      <div class="kv-item"><div class="kv-k">Last Seen / Modified</div><div class="kv-v">${u.last_login ? esc(u.last_login) : "—"}</div></div>
    `;
    openDrawer();
  }

  function openDrawer() {
    $("#drawer-backdrop").classList.remove("hidden");
    $("#detail-drawer").classList.remove("hidden");
  }
  function closeDrawer() {
    $("#drawer-backdrop").classList.add("hidden");
    $("#detail-drawer").classList.add("hidden");
  }

  function updateLdifBadge() {
    const n = Object.keys(state.stagedChanges).length;
    const badge = $("#badge-ldif");
    badge.textContent = n;
    badge.classList.toggle("hidden", n === 0);
  }

  async function renderLdif() {
    updateLdifBadge();
    const listEl = $("#ldif-staged-list");
    const ids = Object.keys(state.stagedChanges);
    if (!ids.length) {
      listEl.innerHTML = `<div class="muted">No proposals staged yet. Click any config in <strong>Heatmap</strong> or <strong>LDAP Configs</strong> to stage a read-only diff.</div>`;
      $("#ldif-output").textContent = "# Stage a config change from LDAP Configs or Heatmap to generate a read-only LDIF diff.";
      return;
    }

    listEl.innerHTML = ids
      .map((id) => {
        const c = state.snapshot.configs.find((i) => i.id === id);
        if (!c) return "";
        return `
        <div class="staged-item">
          <div style="display:flex;justify-content:space-between;align-items:center">
            <strong class="mono">${esc(c.key)}</strong>
            <button class="btn btn-sm btn-ghost" data-remove-stage="${esc(id)}">Remove</button>
          </div>
          <div class="muted mono" style="margin-top:4px">- ${esc(c.value)}</div>
          <div class="mono" style="color:var(--ok)">+ ${esc(state.stagedChanges[id])}</div>
        </div>`;
      })
      .join("");

    listEl.querySelectorAll("[data-remove-stage]").forEach((b) => {
      b.addEventListener("click", () => {
        delete state.stagedChanges[b.dataset.removeStage];
        renderLdif();
      });
    });

    const res = await fetch("/api/ldif-preview", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ proposed: state.stagedChanges }),
    });
    const data = await res.json();
    $("#ldif-output").textContent = data.ldif;
  }

  function populateSettingsForm(settings) {
    const form = $("#settings-form");
    Object.entries(settings).forEach(([k, v]) => {
      const el = form.elements.namedItem(k);
      if (!el) return;
      if (el.type === "checkbox") {
        el.checked = Boolean(v);
      } else if (Array.isArray(v)) {
        el.value = v.join(", ");
      } else {
        el.value = v ?? "";
      }
    });
  }

  function collectSettingsForm() {
    const form = $("#settings-form");
    const out = {};
    Array.from(form.elements).forEach((el) => {
      if (!el.name) return;
      if (el.name === "auth_allowed_groups") {
        out[el.name] = el.value.split(",").map((s) => s.trim()).filter(Boolean);
      } else if (el.type === "checkbox") {
        out[el.name] = el.checked;
      } else if (el.type === "number") {
        out[el.name] = Number(el.value);
      } else {
        out[el.name] = el.value;
      }
    });
    out.ldap_read_only = true;
    return out;
  }

  // Wire events
  function initEvents() {
    $$(".nav-item").forEach((b) => b.addEventListener("click", () => setView(b.dataset.view)));
    $$("[data-goto]").forEach((b) => b.addEventListener("click", () => setView(b.dataset.goto)));
    $("#menu-toggle").addEventListener("click", () => $("#sidebar").classList.toggle("open"));
    $("#btn-refresh").addEventListener("click", () => {
      loadDashboard();
      showToast("Snapshot refreshed (read-only)");
    });
    $("#drawer-close").addEventListener("click", closeDrawer);
    $("#drawer-backdrop").addEventListener("click", closeDrawer);

    $("#heatmap-palette").addEventListener("change", (e) => {
      state.palette = e.target.value;
      renderOverview();
      renderHeatmap();
    });
    $("#tile-metric").addEventListener("change", (e) => {
      state.tileMetric = e.target.value;
      renderHeatmap();
    });

    $("#cfg-search").addEventListener("input", renderConfigs);
    $("#cfg-group-filter").addEventListener("change", renderConfigs);
    $("#cfg-status-filter").addEventListener("change", renderConfigs);
    $$("[data-cfg-layout]").forEach((b) =>
      b.addEventListener("click", () => {
        state.configLayout = b.dataset.cfgLayout;
        renderConfigs();
      })
    );

    $$("[data-dir-tab]").forEach((b) =>
      b.addEventListener("click", () => {
        state.dirTab = b.dataset.dirTab;
        renderDirectory();
      })
    );
    $("#dir-search").addEventListener("input", renderDirectory);
    $("#user-group-filter").addEventListener("change", renderDirectory);
    $("#user-status-filter").addEventListener("change", renderDirectory);

    $("#btn-clear-ldif").addEventListener("click", () => {
      state.stagedChanges = {};
      renderLdif();
      showToast("Cleared staged LDIF proposals");
    });
    $("#btn-copy-ldif").addEventListener("click", async () => {
      await navigator.clipboard.writeText($("#ldif-output").textContent);
      showToast("LDIF preview copied to clipboard");
    });
    $("#btn-download-ldif").addEventListener("click", () => {
      const blob = new Blob([$("#ldif-output").textContent], { type: "text/plain;charset=utf-8" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = "ldap-readonly-preview.ldif";
      a.click();
      URL.revokeObjectURL(url);
    });

    $("#btn-test-conn").addEventListener("click", async () => {
      const status = $("#settings-status");
      status.textContent = "Testing read-only connection…";
      try {
        const res = await fetch("/api/settings/test", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(collectSettingsForm()),
        });
        const data = await res.json();
        status.style.color = data.ok ? "var(--ok)" : "var(--crit)";
        status.textContent = data.message;
      } catch (err) {
        status.style.color = "var(--crit)";
        status.textContent = `Test failed: ${err.message}`;
      }
    });

    $("#settings-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      const status = $("#settings-status");
      status.textContent = "Saving…";
      try {
        const res = await fetch("/api/settings", {
          method: "PUT",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(collectSettingsForm()),
        });
        const data = await res.json();
        if (!res.ok) throw new Error(data.detail || "Save failed");
        status.style.color = "var(--ok)";
        status.textContent = data.message;
        showToast("Dashboard settings saved");
        await loadDashboard();
      } catch (err) {
        status.style.color = "var(--crit)";
        status.textContent = `Save error: ${err.message}`;
      }
    });
    $("#login-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      const errEl = $("#login-error");
      const btn = $("#login-submit");
      errEl.classList.add("hidden");
      btn.disabled = true;
      btn.textContent = "Signing in…";
      try {
        const res = await fetch("/api/auth/login", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            username: $("#login-username").value.trim(),
            password: $("#login-password").value,
          }),
        });
        const data = await res.json();
        if (!res.ok) {
          throw new Error(data.detail || `Sign-in failed (${res.status})`);
        }
        $("#login-password").value = "";
        hideLoginOverlay();
        renderAuthUser(data.user, true);
        showToast(`Signed in as ${data.user.username}`);
        await loadDashboard();
      } catch (err) {
        errEl.textContent = err.message;
        errEl.classList.remove("hidden");
      } finally {
        btn.disabled = false;
        btn.textContent = "Sign In";
      }
    });

    $("#btn-logout").addEventListener("click", async () => {
      await fetch("/api/auth/logout", { method: "POST" });
      state.snapshot = null;
      await checkAuthAndBoot();
      showToast("Signed out");
    });

    initEvents._done = true;
  }

  initEvents();
  checkAuthAndBoot();
})();
