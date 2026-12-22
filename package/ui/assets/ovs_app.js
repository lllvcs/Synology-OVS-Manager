(() => {
  const IS_DSM_CGI = window.location.pathname.includes("3rdparty/ovs_manager") || window.location.pathname.endsWith(".cgi");
  let cachedSynoToken = "";

  const state = {
    status: null,
    topology: null,
    baseline: null,
    health: null,
    config: {
      schema_version: 2,
      settings: {
        restore_on_boot: true,
        wait_timeout_sec: 90,
        wait_bridges: [],
        stop_on_error: false,
        health_check: {
          enabled: false,
          targets: [],
          require_all_fail: true,
          interval_sec: 15,
          fail_threshold: 4,
          ping_timeout_sec: 2,
          action: "rollback_last",
          cooldown_sec: 180,
        },
      },
      nic_bindings: [],
      bridges: [],
      ports: [],
      patch_links: [],
      custom_commands: [],
    },
  };

  const $ = (sel) => document.querySelector(sel);
  const esc = (str) =>
    String(str ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  const t = (key, vars) => (window.OVS_I18N_THEME ? window.OVS_I18N_THEME.t(key, vars) : key);

  let toastTimer = null;
  function showToast(msg, isErr = false) {
    const el = $("#toast");
    el.textContent = msg;
    el.classList.toggle("toast-error", Boolean(isErr));
    el.classList.remove("hidden");
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => el.classList.add("hidden"), 3500);
  }

  async function copyText(text, okMsg) {
    const value = String(text || "");
    if (!value) return;
    try {
      if (navigator.clipboard && window.isSecureContext) {
        await navigator.clipboard.writeText(value);
        showToast(okMsg || t("toast_copied"));
        return;
      }
    } catch (_) {}
    // HTTP 局域网访问 DSM 时无 SecureContext，降级使用 textarea + execCommand
    try {
      const ta = document.createElement("textarea");
      ta.value = value;
      ta.setAttribute("readonly", "");
      ta.style.position = "fixed";
      ta.style.top = "-9999px";
      ta.style.opacity = "0";
      document.body.appendChild(ta);
      ta.focus();
      ta.select();
      const copied = document.execCommand("copy");
      document.body.removeChild(ta);
      if (copied) {
        showToast(okMsg || t("toast_copied"));
        return;
      }
    } catch (_) {}
    showToast(t("toast_copy_fail"), true);
  }

  function parseTrunksInput(raw) {
    const parts = String(raw || "")
      .split(",")
      .map((x) => x.trim())
      .filter(Boolean);
    const out = [];
    for (const part of parts) {
      if (!/^\d+$/.test(part)) return null;
      const vid = Number(part);
      if (!Number.isInteger(vid) || vid < 0 || vid > 4094) return null;
      if (!out.includes(vid)) out.push(vid);
    }
    return out;
  }

  async function ensureSynoToken(forceRefresh = false) {
    if (!IS_DSM_CGI) return "";
    if (cachedSynoToken && !forceRefresh) return cachedSynoToken;
    if (forceRefresh) cachedSynoToken = "";
    if (!forceRefresh) {
      try {
        const urlToken = new URLSearchParams(window.location.search).get("SynoToken");
        if (urlToken) {
          cachedSynoToken = urlToken;
          return cachedSynoToken;
        }
      } catch (_) {}
      try {
        const parentToken = window.parent?.SYNO?.SDS?.Session?.SynoToken || window.top?.SYNO?.SDS?.Session?.SynoToken;
        if (parentToken) {
          cachedSynoToken = parentToken;
          return cachedSynoToken;
        }
      } catch (_) {}
    }
    try {
      const r = await fetch("/webman/login.cgi", { credentials: "same-origin" });
      if (r.ok) {
        const j = await r.json();
        if (j?.SynoToken) {
          cachedSynoToken = j.SynoToken;
          return cachedSynoToken;
        }
      }
    } catch (_) {}
    return "";
  }

  function buildApiUrl(action, query = "") {
    if (IS_DSM_CGI) {
      return `api.cgi?action=${encodeURIComponent(action)}${query ? "&" + query : ""}`;
    }
    const map = {
      status: "/api/status",
      topology: "/api/topology",
      config: "/api/config",
      baseline: "/api/baseline",
      "baseline-capture": "/api/baseline-capture",
      health: "/api/health",
      "health-probe": "/api/health-probe",
      logs: "/api/logs",
      plan: "/api/plan",
      apply: "/api/apply",
      snapshot: "/api/snapshot",
      reset: "/api/reset",
      "delete-bridge": "/api/live/delete-bridge",
      "delete-port": "/api/live/delete-port",
      "export-script": "/api/export-script",
      "exec-mode": "/api/exec-mode",
      "spm-setup": "/api/spm-setup",
    };
    const base = map[action] || `/api/${action}`;
    return query ? `${base}?${query}` : base;
  }

  async function api(action, method = "GET", body = null, query = "", _retried = false) {
    const opts = { method, headers: {}, credentials: "same-origin" };
    if (IS_DSM_CGI) {
      const token = await ensureSynoToken(_retried);
      if (token) opts.headers["X-SYNO-TOKEN"] = token;
    }
    if (body !== null) {
      opts.headers["Content-Type"] = "application/json";
      opts.body = JSON.stringify(body);
    }
    const res = await fetch(buildApiUrl(action, query), opts);
    if (IS_DSM_CGI && res.status === 403 && !_retried) {
      return api(action, method, body, query, true);
    }
    let data;
    try {
      data = await res.json();
    } catch (_) {
      throw new Error(t("req_non_json", { status: res.status }));
    }
    if (!data || !data.ok) throw new Error(data?.error || t("req_failed"));
    return data.data;
  }

  function openModal(title, bodyHtml, footerButtons) {
    $("#modal-title").textContent = title;
    $("#modal-body").innerHTML = bodyHtml;
    const footer = $("#modal-footer");
    footer.innerHTML = "";
    footerButtons.forEach((btn) => {
      const el = document.createElement("button");
      el.className = `btn ${btn.cls || "btn-secondary"}`;
      el.textContent = btn.label;
      el.onclick = btn.onClick;
      footer.appendChild(el);
    });
    $("#modal-backdrop").classList.remove("hidden");
  }

  function closeModal() {
    $("#modal-backdrop").classList.add("hidden");
  }

  function getKnownBridges() {
    const set = new Set();
    (state.topology?.bridges || []).forEach((b) => set.add(b.name));
    (state.config.bridges || []).forEach((b) => set.add(b.name));
    if (set.size === 0) {
      set.add("ovs_eth0");
      set.add("ovs_bond0");
    }
    return Array.from(set).sort();
  }

  function updateCounts() {
    $("#cnt-nics").textContent = (state.config.nic_bindings || []).length;
    $("#cnt-ports").textContent = (state.config.ports || []).length;
    $("#cnt-bridges").textContent = (state.config.bridges || []).length;
    $("#cnt-patches").textContent = (state.config.patch_links || []).length;
    $("#cnt-commands").textContent = (state.config.custom_commands || []).length;
  }

  function switchTab(tabName) {
    document.querySelectorAll(".tab").forEach((el) => el.classList.toggle("active", el.dataset.tab === tabName));
    document.querySelectorAll(".tab-panel").forEach((el) => el.classList.toggle("active", el.id === `tab-${tabName}`));
  }

  function renderStatus() {
    const st = state.status;
    if (!st) return;
    const userBadge = $("#badge-user");
    if (st.dsm_user) {
      userBadge.textContent = `${t("admin_prefix")}${st.dsm_user}`;
      userBadge.className = "badge badge-info";
      userBadge.classList.remove("hidden");
    } else {
      userBadge.classList.add("hidden");
    }
    const badge = $("#badge-mode");
    const banner = $("#auth-banner");
    if ($("#setup-cmd") && st.setup_command) $("#setup-cmd").textContent = st.setup_command;

    if (st.mode === "spm_direct") {
      badge.className = "badge badge-success";
      badge.textContent = t("mode_spm");
      banner.classList.add("hidden");
    } else if (st.mode === "root_agent") {
      badge.className = "badge badge-success";
      badge.textContent = t("mode_agent");
      banner.classList.add("hidden");
    } else if (st.mode === "direct_root") {
      badge.className = "badge badge-success";
      badge.textContent = t("mode_direct");
      banner.classList.add("hidden");
    } else if (st.mode === "mock") {
      badge.className = "badge badge-info";
      badge.textContent = t("mode_mock");
      banner.classList.add("hidden");
    } else {
      badge.className = "badge badge-warning";
      badge.textContent = t("mode_unpriv");
      const detailErr = (st.exec_mode_pref === "root_agent" ? st.agent_error : "") || st.agent_error || st.spm_error;
      if ($("#auth-banner-detail")) {
        $("#auth-banner-detail").textContent = detailErr ? `${t("banner_unauth_desc")} (${detailErr})` : t("banner_unauth_desc");
      }
      banner.classList.remove("hidden");
    }
    renderSetupTab();
  }

  function renderSetupTab() {
    const st = state.status;
    const grid = $("#setup-diag-grid");
    if (!st || !grid) return;

    const modeMap = {
      spm_direct: [t("mode_spm"), "badge-success"],
      root_agent: [t("mode_agent"), "badge-success"],
      direct_root: [t("mode_direct"), "badge-success"],
      mock: [t("mode_mock"), "badge-info"],
      unprivileged: [t("mode_unpriv"), "badge-warning"],
    };
    const [modeLabel, modeCls] = modeMap[st.mode] || [st.mode, "badge-neutral"];

    let spmText = t("spm_not_installed");
    let spmCls = "badge-neutral";
    if (st.spm_authorized) {
      spmText = t("spm_ready");
      spmCls = "badge-success";
    } else if (st.spm_installed && st.spm_active) {
      spmText = t("spm_need_approve");
      spmCls = "badge-warning";
    } else if (st.spm_installed) {
      spmText = t("spm_inactive");
      spmCls = "badge-warning";
    }

    const agentText = st.agent_connected ? t("agent_running") : t("agent_stopped");
    const agentCls = st.agent_connected ? "badge-success" : "badge-neutral";
    const bootText = st.boot_restore_installed ? t("boot_installed") : t("boot_missing");
    const bootCls = st.boot_restore_installed ? "badge-success" : "badge-warning";

    grid.innerHTML = `
      <div class="diag-item">
        <div class="diag-label">${esc(t("diag_active_mode"))}</div>
        <div class="diag-value"><span class="badge ${modeCls}">${esc(modeLabel)}</span></div>
      </div>
      <div class="diag-item">
        <div class="diag-label">${esc(t("diag_spm_status"))}</div>
        <div class="diag-value"><span class="badge ${spmCls}">${esc(spmText)}</span></div>
      </div>
      <div class="diag-item">
        <div class="diag-label">${esc(t("diag_agent_status"))}</div>
        <div class="diag-value"><span class="badge ${agentCls}">${esc(agentText)}</span></div>
      </div>
      <div class="diag-item">
        <div class="diag-label">${esc(t("diag_boot_status"))}</div>
        <div class="diag-value"><span class="badge ${bootCls}">${esc(bootText)}</span></div>
      </div>
    `;

    const sel = $("#select-exec-mode");
    if (sel && st.exec_mode_pref) sel.value = st.exec_mode_pref;

    const cardA = $("#card-scheme-spm");
    const cardB = $("#card-scheme-ssh");
    const badgeA = $("#badge-scheme-a");
    const badgeB = $("#badge-scheme-b");
    if (cardA && badgeA) {
      cardA.classList.toggle("active-scheme", st.mode === "spm_direct");
      badgeA.className = st.mode === "spm_direct" ? "badge badge-success" : st.spm_authorized ? "badge badge-info" : "badge badge-neutral";
      badgeA.textContent = st.mode === "spm_direct" ? t("scheme_active_tag") : st.spm_authorized ? t("scheme_ready_tag") : t("scheme_unready_tag");
    }
    if (cardB && badgeB) {
      cardB.classList.toggle("active-scheme", st.mode === "root_agent");
      badgeB.className = st.mode === "root_agent" ? "badge badge-success" : st.agent_connected ? "badge badge-info" : "badge badge-neutral";
      badgeB.textContent = st.mode === "root_agent" ? t("scheme_active_tag") : st.agent_connected ? t("scheme_ready_tag") : t("scheme_unready_tag");
    }

    const btnRestore = $("#btn-spm-restore-only");
    const btnFull = $("#btn-spm-full-setup");
    if (btnRestore) btnRestore.disabled = !st.spm_authorized;
    if (btnFull) btnFull.disabled = !st.spm_authorized;
  }

  function renderHealthBadgeAndBox() {
    const h = state.health;
    const badge = $("#badge-health");
    const box = $("#health-status-box");
    if (!h) return;

    if (!h.enabled) {
      badge.className = "badge badge-neutral";
      badge.textContent = t("hc_badge_off");
    } else if (h.status === "grace") {
      badge.className = "badge badge-info";
      badge.textContent = t("hc_badge_grace");
    } else if (h.status === "healthy") {
      badge.className = "badge badge-success";
      badge.textContent = t("hc_badge_ok");
    } else if (h.status === "spm_on_demand") {
      badge.className = "badge badge-info";
      badge.textContent = t("hc_badge_spm");
    } else if (h.status === "recovering") {
      badge.className = "badge badge-danger";
      badge.textContent = t("hc_badge_rec");
    } else {
      badge.className = "badge badge-warning";
      badge.textContent = `${t("hc_badge_deg")} (${h.consecutive_failures}/${h.fail_threshold})`;
    }

    const probe = h.last_probe;
    const probeRows = (probe?.results || [])
      .map(
        (r) => `<tr>
        <td><code>${esc(r.target)}</code></td>
        <td>${r.reachable ? `<span class="badge badge-success">${esc(t("hc_reachable"))}</span>` : `<span class="badge badge-danger">${esc(t("hc_unreachable"))}</span>`}</td>
        <td>${r.rtt_ms !== null && r.rtt_ms !== undefined ? `${r.rtt_ms} ms` : esc(r.detail || "-")}</td>
      </tr>`
      )
      .join("");

    box.innerHTML = `
      <div style="margin-bottom:12px">
        <strong>${esc(t("hc_state_label"))}</strong>${h.enabled ? esc(h.status) : esc(t("hc_disabled"))} &nbsp;|&nbsp;
        <strong>${esc(t("hc_consec_fail"))}</strong>${h.consecutive_failures || 0} / ${h.fail_threshold || 4}
        ${h.last_recovery_at ? `<div style="margin-top:6px;color:var(--danger)"><strong>${esc(t("hc_last_recovery"))}</strong>${esc(h.last_recovery_at)} (${esc(h.last_recovery_action)}) - ${esc(h.last_recovery_reason)}</div>` : ""}
      </div>
      <div class="table-wrap">
        <table>
          <thead><tr><th>${esc(t("hc_th_target"))}</th><th>${esc(t("hc_th_status"))}</th><th>${esc(t("hc_th_rtt"))}</th></tr></thead>
          <tbody>${probeRows || `<tr><td colspan="3" class="empty-cell">${esc(t("hc_no_probe"))}</td></tr>`}</tbody>
        </table>
      </div>
      ${probe?.checked_at ? `<p class="muted" style="margin-top:8px">${esc(t("hc_last_checked"))}${esc(probe.checked_at)}</p>` : ""}
    `;
  }

  function renderBaselineSummary() {
    const el = $("#baseline-summary");
    const b = state.baseline;
    el.style.background = "";
    el.style.borderColor = "";
    el.style.color = "";
    if (!b) {
      el.className = "banner banner-warning";
      el.innerHTML = `<div><strong>${esc(t("baseline_none_title"))}</strong><p>${esc(t("baseline_none_desc"))}</p></div>`;
      return;
    }
    const brList = (b.bridges || []).map((x) => `<code>${esc(x.name)}</code>`).join(" ");
    el.className = "banner banner-success";
    el.innerHTML = `<div><strong>${esc(t("baseline_saved_title"))}</strong>（${esc(t("baseline_captured_at"))}${esc(b.captured_at)}）<p>${esc(t("baseline_includes"))}${brList || esc(t("none"))}${esc(t("baseline_vm_excluded"))}</p></div>`;
  }

  function renderTopology() {
    const topo = state.topology;
    const errEl = $("#topo-error");
    const cardsEl = $("#topo-cards");
    const ovsBadge = $("#badge-ovs");

    if (!topo) return;
    if (topo.ovs_ready) {
      ovsBadge.className = "badge badge-success";
      ovsBadge.textContent = t("ovs_ready_badge", { count: topo.bridges.length });
      errEl.classList.add("hidden");
    } else {
      ovsBadge.className = "badge badge-danger";
      ovsBadge.textContent = t("ovs_disconnected_badge");
      errEl.textContent = topo.error || t("ovs_connect_err");
      errEl.classList.remove("hidden");
    }

    $("#raw-show").textContent = topo.raw_show || t("no_output");

    const persistedBridges = new Set((state.config.bridges || []).map((b) => b.name));
    const persistedPorts = new Set((state.config.ports || []).map((p) => p.name));
    (state.config.nic_bindings || []).forEach((n) => persistedPorts.add(n.nic));
    (state.config.patch_links || []).forEach((pl) => {
      persistedPorts.add(pl.port_a);
      persistedPorts.add(pl.port_b);
    });

    if (!topo.bridges || topo.bridges.length === 0) {
      cardsEl.innerHTML = `<div class="card muted">${esc(t("no_live_bridges"))}</div>`;
      return;
    }

    cardsEl.innerHTML = topo.bridges
      .map((br) => {
        const isSyno = br.syno_managed;
        const isPersisted = persistedBridges.has(br.name);
        const tagBadge = isSyno
          ? `<span class="badge badge-info">${esc(t("badge_syno_br"))}</span>`
          : isPersisted
          ? `<span class="badge badge-success">${esc(t("badge_persisted"))}</span>`
          : `<span class="badge badge-warning">${esc(t("badge_unpersisted"))}</span>`;

        const delBtn = !isSyno
          ? `<button class="btn btn-danger btn-sm" data-del-br="${esc(br.name)}">${esc(t("btn_del_live_br"))}</button>`
          : "";

        const rows = (br.ports || [])
          .map((p) => {
            const vlanDesc = [
              p.tag !== null && p.tag !== undefined ? `tag=${p.tag}` : "",
              p.trunks && p.trunks.length ? `trunks=[${p.trunks.join(",")}]` : "",
              p.vlan_mode ? `mode=${p.vlan_mode}` : "",
            ]
              .filter(Boolean)
              .join(" ");
            let pBadge = "";
            if (p.vm_protected) {
              pBadge = `<span class="badge badge-info">${esc(t("badge_vm_protected"))}</span>`;
            } else if (p.name === br.name) {
              pBadge = `<span class="badge badge-neutral">${esc(t("badge_mgmt_port"))}</span>`;
            } else if (persistedPorts.has(p.name)) {
              pBadge = `<span class="badge badge-success">${esc(t("badge_port_persisted"))}</span>`;
            } else if (/^(eth|bond)\d+$/.test(p.name)) {
              pBadge = `<span class="badge badge-neutral">${esc(t("badge_phys_port"))}</span>`;
            } else {
              pBadge = `<span class="badge badge-warning">${esc(t("badge_temp_port"))}</span>`;
            }
            const stateBadge =
              p.state === "UP"
                ? `<span class="badge badge-success">UP</span>`
                : `<span class="badge badge-neutral">${esc(p.state || "DOWN")}</span>`;
            const canDelPort = !p.vm_protected && p.name !== br.name && !/^(eth|bond)\d+$/.test(p.name);
            return `<tr>
              <td><strong>${esc(p.name)}</strong> ${pBadge}</td>
              <td><code>${esc(p.type || "system")}</code>${p.peer ? ` → <code>${esc(p.peer)}</code>` : ""}</td>
              <td>${vlanDesc ? `<code>${esc(vlanDesc)}</code>` : "-"}</td>
              <td>${(p.ips || []).map((ip) => `<code>${esc(ip)}</code>`).join(" ") || "-"}</td>
              <td>${stateBadge} <span class="muted">MTU ${esc(p.mtu || 1500)}</span></td>
              <td>${canDelPort ? `<button class="btn btn-danger btn-sm" data-del-port="${esc(br.name)}|${esc(p.name)}">${esc(t("btn_remove"))}</button>` : "-"}</td>
            </tr>`;
          })
          .join("");

        return `<div class="card">
          <div class="bridge-card-head">
            <div class="bridge-title">
              <span>${esc(t("bridge_label"))} <code>${esc(br.name)}</code></span>
              ${tagBadge}
              ${br.stp_enable ? `<span class="badge badge-neutral">STP</span>` : ""}
            </div>
            <div>${delBtn}</div>
          </div>
          <div class="table-wrap">
            <table>
              <thead>
                <tr><th>${esc(t("th_port"))}</th><th>${esc(t("th_type_peer"))}</th><th>${esc(t("th_vlan"))}</th><th>${esc(t("th_ip_addr"))}</th><th>${esc(t("th_state"))}</th><th>${esc(t("th_live_op"))}</th></tr>
              </thead>
              <tbody>${rows || `<tr><td colspan="6" class="empty-cell">${esc(t("no_ports"))}</td></tr>`}</tbody>
            </table>
          </div>
        </div>`;
      })
      .join("");

    cardsEl.querySelectorAll("[data-del-br]").forEach((btn) => {
      btn.onclick = async () => {
        const br = btn.getAttribute("data-del-br");
        if (!confirm(t("confirm_del_br", { br }))) return;
        try {
          await api("delete-bridge", "POST", { bridge: br });
          showToast(t("toast_del_br_ok", { br }));
          await refreshAll();
        } catch (e) {
          showToast(e.message, true);
        }
      };
    });

    cardsEl.querySelectorAll("[data-del-port]").forEach((btn) => {
      btn.onclick = async () => {
        const [br, port] = btn.getAttribute("data-del-port").split("|");
        if (!confirm(t("confirm_del_port", { br, port }))) return;
        try {
          await api("delete-port", "POST", { bridge: br, port });
          showToast(t("toast_del_port_ok", { port }));
          await refreshAll();
        } catch (e) {
          showToast(e.message, true);
        }
      };
    });
  }

  function renderPhysicalNics() {
    const liveBody = $("#tbody-live-nics");
    const nics = state.topology?.physical_nics || [];
    if (!nics.length) {
      liveBody.innerHTML = `<tr><td colspan="7" class="empty-cell">${esc(t("no_phys_nics"))}</td></tr>`;
    } else {
      liveBody.innerHTML = nics
        .map((n) => {
          const isMigrated = n.current_bridge && n.current_bridge !== n.default_bridge;
          const brTag = n.is_bond_slave
            ? `<span class="badge badge-neutral">${esc(t("bond_member", { master: n.bond_master }))}</span>`
            : n.current_bridge
            ? `<code>${esc(n.current_bridge)}</code> ${isMigrated ? `<span class="badge badge-success">${esc(t("badge_migrated"))}</span>` : ""}`
            : `<span class="badge badge-warning">${esc(t("badge_not_in_ovs"))}</span>`;
          const vlanStr = [
            n.vlan_mode || "",
            n.tag !== null && n.tag !== undefined ? `tag=${n.tag}` : "",
            n.trunks?.length ? `trunks=${n.trunks.join(",")}` : "",
          ]
            .filter(Boolean)
            .join(" ");
          return `<tr>
            <td><strong><code>${esc(n.name)}</code></strong></td>
            <td>${brTag}</td>
            <td><code>${esc(n.default_bridge)}</code></td>
            <td>${n.state === "UP" ? `<span class="badge badge-success">UP</span>` : `<span class="badge badge-neutral">${esc(n.state)}</span>`} <span class="muted">MTU ${esc(n.mtu)}</span></td>
            <td><code>${esc(n.mac || "-")}</code></td>
            <td>${vlanStr ? `<code>${esc(vlanStr)}</code>` : "-"}</td>
            <td>${n.is_bond_slave ? "-" : `<button class="btn btn-secondary btn-sm" data-assign-nic="${esc(n.name)}">${esc(t("btn_change_bridge"))}</button>`}</td>
          </tr>`;
        })
        .join("");

      liveBody.querySelectorAll("[data-assign-nic]").forEach((btn) => {
        btn.onclick = () => {
          const nic = btn.dataset.assignNic;
          const existIdx = (state.config.nic_bindings || []).findIndex((x) => x.nic === nic);
          openNicBindingModal(existIdx, nic);
        };
      });
    }

    const bindBody = $("#tbody-nic-bindings");
    const bindings = state.config.nic_bindings || [];
    if (!bindings.length) {
      bindBody.innerHTML = `<tr><td colspan="7" class="empty-cell">${esc(t("empty_nic_rules"))}</td></tr>`;
      return;
    }
    bindBody.innerHTML = bindings
      .map(
        (nb, idx) => `<tr>
        <td><input type="checkbox" ${nb.enabled ? "checked" : ""} data-toggle-nb="${idx}" /></td>
        <td><strong><code>${esc(nb.nic)}</code></strong></td>
        <td><code>${esc(nb.target_bridge)}</code></td>
        <td>${esc(nb.vlan_mode || t("default_val"))} ${nb.tag !== null && nb.tag !== undefined ? `tag=${nb.tag}` : ""} ${nb.trunks?.length ? `trunks=${nb.trunks.join(",")}` : ""}</td>
        <td>${nb.remove_old_empty_bridge ? esc(t("yes")) : esc(t("no"))}</td>
        <td class="muted">${esc(nb.comment)}</td>
        <td>
          <button class="btn btn-secondary btn-sm" data-edit-nb="${idx}">${esc(t("btn_edit"))}</button>
          <button class="btn btn-danger btn-sm" data-rm-nb="${idx}">${esc(t("btn_delete"))}</button>
        </td>
      </tr>`
      )
      .join("");

    bindBody.querySelectorAll("[data-toggle-nb]").forEach((cb) => {
      cb.onchange = () => {
        state.config.nic_bindings[Number(cb.dataset.toggleNb)].enabled = cb.checked;
      };
    });
    bindBody.querySelectorAll("[data-edit-nb]").forEach((btn) => {
      btn.onclick = () => openNicBindingModal(Number(btn.dataset.editNb));
    });
    bindBody.querySelectorAll("[data-rm-nb]").forEach((btn) => {
      btn.onclick = () => {
        state.config.nic_bindings.splice(Number(btn.dataset.rmNb), 1);
        renderConfigTables();
      };
    });
  }

  function renderPorts() {
    const tbody = $("#tbody-ports");
    if (!state.config.ports.length) {
      tbody.innerHTML = `<tr><td colspan="9" class="empty-cell">${esc(t("empty_ports"))}</td></tr>`;
      return;
    }
    tbody.innerHTML = state.config.ports
      .map(
        (p, idx) => `<tr>
        <td><input type="checkbox" ${p.enabled ? "checked" : ""} data-toggle-port="${idx}" /></td>
        <td><code>${esc(p.bridge)}</code></td>
        <td><strong>${esc(p.name)}</strong></td>
        <td><code>${esc(p.type)}</code></td>
        <td>${p.tag !== null && p.tag !== undefined ? `tag=${p.tag}` : ""}${p.trunks?.length ? ` trunks=${p.trunks.join(",")}` : ""}${p.vlan_mode ? ` (${p.vlan_mode})` : ""}</td>
        <td>${p.ip_cidr ? `<code>${esc(p.ip_cidr)}</code>` : "-"}${p.gateway ? ` <span class="muted">gw ${esc(p.gateway)}</span>` : ""}</td>
        <td>${p.mtu || esc(t("default_val"))} / ${p.link_up ? "UP" : "DOWN"}</td>
        <td class="muted">${esc(p.comment)}</td>
        <td>
          <button class="btn btn-secondary btn-sm" data-edit-port="${idx}">${esc(t("btn_edit"))}</button>
          <button class="btn btn-danger btn-sm" data-rm-port="${idx}">${esc(t("btn_delete"))}</button>
        </td>
      </tr>`
      )
      .join("");

    tbody.querySelectorAll("[data-toggle-port]").forEach((cb) => {
      cb.onchange = () => {
        state.config.ports[Number(cb.dataset.togglePort)].enabled = cb.checked;
      };
    });
    tbody.querySelectorAll("[data-edit-port]").forEach((btn) => {
      btn.onclick = () => openPortModal(Number(btn.dataset.editPort));
    });
    tbody.querySelectorAll("[data-rm-port]").forEach((btn) => {
      btn.onclick = () => {
        state.config.ports.splice(Number(btn.dataset.rmPort), 1);
        renderConfigTables();
      };
    });
  }

  function renderBridges() {
    const tbody = $("#tbody-bridges");
    if (!state.config.bridges.length) {
      tbody.innerHTML = `<tr><td colspan="8" class="empty-cell">${esc(t("empty_bridges"))}</td></tr>`;
      return;
    }
    tbody.innerHTML = state.config.bridges
      .map(
        (b, idx) => `<tr>
        <td><input type="checkbox" ${b.enabled ? "checked" : ""} data-toggle-br="${idx}" /></td>
        <td><strong><code>${esc(b.name)}</code></strong></td>
        <td>${b.parent ? `<code>${esc(b.parent)}</code>` : "-"}</td>
        <td>${b.vlan ?? "-"}</td>
        <td>${esc(b.fail_mode || t("default_val"))}</td>
        <td>${b.stp_enable ? esc(t("on")) : esc(t("off"))}</td>
        <td class="muted">${esc(b.comment)}</td>
        <td>
          <button class="btn btn-secondary btn-sm" data-edit-br="${idx}">${esc(t("btn_edit"))}</button>
          <button class="btn btn-danger btn-sm" data-rm-br="${idx}">${esc(t("btn_delete"))}</button>
        </td>
      </tr>`
      )
      .join("");

    tbody.querySelectorAll("[data-toggle-br]").forEach((cb) => {
      cb.onchange = () => {
        state.config.bridges[Number(cb.dataset.toggleBr)].enabled = cb.checked;
      };
    });
    tbody.querySelectorAll("[data-edit-br]").forEach((btn) => {
      btn.onclick = () => openBridgeModal(Number(btn.dataset.editBr));
    });
    tbody.querySelectorAll("[data-rm-br]").forEach((btn) => {
      btn.onclick = () => {
        state.config.bridges.splice(Number(btn.dataset.rmBr), 1);
        renderConfigTables();
      };
    });
  }

  function renderPatches() {
    const tbody = $("#tbody-patches");
    if (!state.config.patch_links.length) {
      tbody.innerHTML = `<tr><td colspan="7" class="empty-cell">${esc(t("empty_patches"))}</td></tr>`;
      return;
    }
    tbody.innerHTML = state.config.patch_links
      .map(
        (pl, idx) => `<tr>
        <td><input type="checkbox" ${pl.enabled ? "checked" : ""} data-toggle-pl="${idx}" /></td>
        <td><code>${esc(pl.bridge_a)}</code> / <strong>${esc(pl.port_a)}</strong></td>
        <td>${pl.tag_a ?? "-"}</td>
        <td><code>${esc(pl.bridge_b)}</code> / <strong>${esc(pl.port_b)}</strong></td>
        <td>${pl.tag_b ?? "-"}</td>
        <td class="muted">${esc(pl.comment)}</td>
        <td>
          <button class="btn btn-secondary btn-sm" data-edit-pl="${idx}">${esc(t("btn_edit"))}</button>
          <button class="btn btn-danger btn-sm" data-rm-pl="${idx}">${esc(t("btn_delete"))}</button>
        </td>
      </tr>`
      )
      .join("");

    tbody.querySelectorAll("[data-toggle-pl]").forEach((cb) => {
      cb.onchange = () => {
        state.config.patch_links[Number(cb.dataset.togglePl)].enabled = cb.checked;
      };
    });
    tbody.querySelectorAll("[data-edit-pl]").forEach((btn) => {
      btn.onclick = () => openPatchModal(Number(btn.dataset.editPl));
    });
    tbody.querySelectorAll("[data-rm-pl]").forEach((btn) => {
      btn.onclick = () => {
        state.config.patch_links.splice(Number(btn.dataset.rmPl), 1);
        renderConfigTables();
      };
    });
  }

  function renderCommands() {
    const tbody = $("#tbody-commands");
    if (!state.config.custom_commands.length) {
      tbody.innerHTML = `<tr><td colspan="4" class="empty-cell">${esc(t("empty_cmds"))}</td></tr>`;
      return;
    }
    tbody.innerHTML = state.config.custom_commands
      .map(
        (c, idx) => `<tr>
        <td><input type="checkbox" ${c.enabled ? "checked" : ""} data-toggle-cmd="${idx}" /></td>
        <td><code>${esc(c.command)}</code></td>
        <td class="muted">${esc(c.comment)}</td>
        <td>
          <button class="btn btn-secondary btn-sm" data-edit-cmd="${idx}">${esc(t("btn_edit"))}</button>
          <button class="btn btn-danger btn-sm" data-rm-cmd="${idx}">${esc(t("btn_delete"))}</button>
        </td>
      </tr>`
      )
      .join("");

    tbody.querySelectorAll("[data-toggle-cmd]").forEach((cb) => {
      cb.onchange = () => {
        state.config.custom_commands[Number(cb.dataset.toggleCmd)].enabled = cb.checked;
      };
    });
    tbody.querySelectorAll("[data-edit-cmd]").forEach((btn) => {
      btn.onclick = () => openCmdModal(Number(btn.dataset.editCmd));
    });
    tbody.querySelectorAll("[data-rm-cmd]").forEach((btn) => {
      btn.onclick = () => {
        state.config.custom_commands.splice(Number(btn.dataset.rmCmd), 1);
        renderConfigTables();
      };
    });
  }

  function renderSettings() {
    const s = state.config.settings || {};
    $("#set-restore-boot").checked = s.restore_on_boot !== false;
    $("#set-wait-timeout").value = s.wait_timeout_sec ?? 90;
    $("#set-wait-bridges").value = (s.wait_bridges || []).join(", ");
    $("#set-stop-error").checked = Boolean(s.stop_on_error);

    const hc = s.health_check || {};
    $("#hc-enabled").checked = Boolean(hc.enabled);
    $("#hc-targets").value = (hc.targets || []).join(", ");
    $("#hc-interval").value = hc.interval_sec ?? 15;
    $("#hc-threshold").value = hc.fail_threshold ?? 4;
    $("#hc-timeout").value = hc.ping_timeout_sec ?? 2;
    $("#hc-cooldown").value = hc.cooldown_sec ?? 180;
    $("#hc-action").value = hc.action || "rollback_last";
    $("#hc-all-fail").checked = hc.require_all_fail !== false;
  }

  function collectSettingsFromUI() {
    const prevExecMode = state.config.settings?.exec_mode || state.status?.exec_mode_pref || "auto";
    state.config.settings = {
      exec_mode: prevExecMode,
      restore_on_boot: $("#set-restore-boot").checked,
      wait_timeout_sec: Number($("#set-wait-timeout").value) || 90,
      wait_bridges: $("#set-wait-bridges")
        .value.split(",")
        .map((x) => x.trim())
        .filter(Boolean),
      stop_on_error: $("#set-stop-error").checked,
      health_check: {
        enabled: $("#hc-enabled").checked,
        targets: $("#hc-targets")
          .value.split(/[\s,;]+/)
          .map((x) => x.trim())
          .filter(Boolean),
        require_all_fail: $("#hc-all-fail").checked,
        interval_sec: Number($("#hc-interval").value) || 15,
        fail_threshold: Number($("#hc-threshold").value) || 4,
        ping_timeout_sec: Number($("#hc-timeout").value) || 2,
        action: $("#hc-action").value || "rollback_last",
        cooldown_sec: Number($("#hc-cooldown").value) || 180,
      },
    };
  }

  function renderConfigTables() {
    renderPhysicalNics();
    renderPorts();
    renderBridges();
    renderPatches();
    renderCommands();
    renderSettings();
    updateCounts();
  }

  function openSwitchWizard() {
    const bridges = getKnownBridges();
    const nics = (state.topology?.physical_nics || []).filter((n) => !n.is_bond_slave);
    const brOpts = bridges.map((b) => `<option value="${esc(b)}">${esc(b)}</option>`).join("");
    const nicChecks = nics.length
      ? nics
          .map(
            (n) => `<label class="checkbox-row" style="margin-bottom:6px">
            <input type="checkbox" class="wiz-nic-cb" value="${esc(n.name)}" />
            <span><code>${esc(n.name)}</code>${esc(t("wiz_nic_info", { br: n.current_bridge || t("wiz_unbound"), state: n.state }))}</span>
          </label>`
          )
          .join("")
      : `<p class="muted">${esc(t("wiz_no_nics"))}</p>`;

    openModal(
      t("wiz_title"),
      `<p class="muted" style="margin-top:0;margin-bottom:12px">${esc(t("wiz_desc"))}</p>
      <div class="form-group">
        <label>${esc(t("wiz_target_br"))}</label>
        <select id="wiz-target-br">${brOpts}</select>
      </div>
      <div class="form-group">
        <label>${esc(t("wiz_select_nics"))}</label>
        <div style="border:1px solid var(--border);border-radius:7px;padding:10px;max-height:180px;overflow-y:auto">${nicChecks}</div>
      </div>
      <div class="form-group">
        <label class="checkbox-row">
          <input type="checkbox" id="wiz-rm-old" />
          <span>${esc(t("wiz_rm_old"))}</span>
        </label>
      </div>`,
      [
        { label: t("btn_cancel"), onClick: closeModal },
        {
          label: t("wiz_btn_gen"),
          cls: "btn-primary",
          onClick: () => {
            const targetBr = $("#wiz-target-br").value;
            const rmOld = $("#wiz-rm-old").checked;
            const selected = Array.from(document.querySelectorAll(".wiz-nic-cb:checked")).map((el) => el.value);
            if (!selected.length) {
              showToast(t("wiz_err_none"), true);
              return;
            }
            state.config.nic_bindings = state.config.nic_bindings || [];
            selected.forEach((nic) => {
              const idx = state.config.nic_bindings.findIndex((x) => x.nic === nic);
              const entry = {
                nic,
                target_bridge: targetBr,
                tag: null,
                trunks: [],
                vlan_mode: "",
                mtu: null,
                flush_nic_ip: true,
                remove_old_empty_bridge: rmOld,
                enabled: true,
                comment: t("wiz_comment", { br: targetBr }),
              };
              if (idx >= 0) state.config.nic_bindings[idx] = entry;
              else state.config.nic_bindings.push(entry);
            });
            renderConfigTables();
            closeModal();
            showToast(t("wiz_toast_ok", { count: selected.length }));
          },
        },
      ]
    );
  }

  function openNicBindingModal(editIdx = -1, prefillNic = "") {
    const item =
      editIdx >= 0
        ? state.config.nic_bindings[editIdx]
        : {
            nic: prefillNic || "",
            target_bridge: getKnownBridges()[0] || "ovs_eth0",
            tag: "",
            trunks: [],
            vlan_mode: "",
            mtu: "",
            flush_nic_ip: true,
            remove_old_empty_bridge: false,
            enabled: true,
            comment: "",
          };
    const brOpts = getKnownBridges()
      .map((b) => `<option value="${esc(b)}" ${b === item.target_bridge ? "selected" : ""}>${esc(b)}</option>`)
      .join("");
    openModal(
      editIdx >= 0 ? t("nb_modal_edit") : t("nb_modal_add"),
      `<div class="form-row-2">
        <div class="form-group">
          <label>${esc(t("nb_nic_label"))}</label>
          <input type="text" id="m-nb-nic" value="${esc(item.nic)}" placeholder="eth1" />
        </div>
        <div class="form-group">
          <label>${esc(t("th_target_bridge"))}</label>
          <select id="m-nb-br">${brOpts}</select>
        </div>
      </div>
      <div class="form-row-2">
        <div class="form-group">
          <label>VLAN Mode</label>
          <select id="m-nb-vmode">
            <option value="" ${!item.vlan_mode ? "selected" : ""}>${esc(t("nb_vmode_default"))}</option>
            <option value="access" ${item.vlan_mode === "access" ? "selected" : ""}>access</option>
            <option value="trunk" ${item.vlan_mode === "trunk" ? "selected" : ""}>trunk</option>
            <option value="native-untagged" ${item.vlan_mode === "native-untagged" ? "selected" : ""}>native-untagged</option>
            <option value="native-tagged" ${item.vlan_mode === "native-tagged" ? "selected" : ""}>native-tagged</option>
          </select>
        </div>
        <div class="form-group">
          <label>${esc(t("nb_tag_label"))}</label>
          <input type="number" id="m-nb-tag" value="${item.tag ?? ""}" />
        </div>
      </div>
      <div class="form-row-2">
        <div class="form-group">
          <label>${esc(t("nb_trunks_label"))}</label>
          <input type="text" id="m-nb-trunks" value="${esc((item.trunks || []).join(","))}" placeholder="10,20,30" />
        </div>
        <div class="form-group">
          <label>${esc(t("nb_mtu_label"))}</label>
          <input type="number" id="m-nb-mtu" value="${item.mtu ?? ""}" placeholder="1500" />
        </div>
      </div>
      <div class="form-group">
        <label>${esc(t("th_comment"))}</label>
        <input type="text" id="m-nb-comment" value="${esc(item.comment)}" placeholder="${esc(t("nb_comment_ph"))}" />
      </div>
      <label class="checkbox-row" style="margin-bottom:6px">
        <input type="checkbox" id="m-nb-flush" ${item.flush_nic_ip !== false ? "checked" : ""} />
        <span>${esc(t("nb_flush_label"))}</span>
      </label>
      <label class="checkbox-row">
        <input type="checkbox" id="m-nb-rmold" ${item.remove_old_empty_bridge ? "checked" : ""} />
        <span>${esc(t("nb_rmold_label"))}</span>
      </label>`,
      [
        { label: t("btn_cancel"), onClick: closeModal },
        {
          label: t("btn_ok"),
          cls: "btn-primary",
          onClick: () => {
            const trunks = parseTrunksInput($("#m-nb-trunks").value);
            if (trunks === null) {
              showToast(t("err_invalid_trunks"), true);
              return;
            }
            const entry = {
              nic: $("#m-nb-nic").value.trim(),
              target_bridge: $("#m-nb-br").value,
              vlan_mode: $("#m-nb-vmode").value,
              tag: $("#m-nb-tag").value === "" ? null : Number($("#m-nb-tag").value),
              trunks,
              mtu: $("#m-nb-mtu").value === "" ? null : Number($("#m-nb-mtu").value),
              flush_nic_ip: $("#m-nb-flush").checked,
              remove_old_empty_bridge: $("#m-nb-rmold").checked,
              enabled: editIdx >= 0 ? Boolean(item.enabled) : true,
              comment: $("#m-nb-comment").value.trim(),
            };
            if (!entry.nic) {
              showToast(t("err_enter_nic"), true);
              return;
            }
            state.config.nic_bindings = state.config.nic_bindings || [];
            if (editIdx >= 0) state.config.nic_bindings[editIdx] = entry;
            else state.config.nic_bindings.push(entry);
            renderConfigTables();
            closeModal();
          },
        },
      ]
    );
  }

  function openPortModal(editIdx = -1) {
    const item =
      editIdx >= 0
        ? state.config.ports[editIdx]
        : {
            bridge: getKnownBridges()[0] || "ovs_eth0",
            name: "",
            type: "internal",
            tag: "",
            trunks: [],
            vlan_mode: "",
            ip_cidr: "",
            gateway: "",
            mtu: "",
            link_up: true,
            enabled: true,
            comment: "",
          };
    const brOpts = getKnownBridges()
      .map((b) => `<option value="${esc(b)}" ${b === item.bridge ? "selected" : ""}>${esc(b)}</option>`)
      .join("");

    openModal(
      editIdx >= 0 ? t("port_modal_edit") : t("port_modal_add"),
      `<div class="form-row-2">
        <div class="form-group"><label>${esc(t("th_bridge"))}</label><select id="m-p-bridge">${brOpts}</select></div>
        <div class="form-group"><label>${esc(t("port_name_label"))}</label><input type="text" id="m-p-name" value="${esc(item.name)}" placeholder="vlan40" /></div>
      </div>
      <div class="form-row-2">
        <div class="form-group">
          <label>${esc(t("port_type_label"))}</label>
          <select id="m-p-type">
            <option value="internal" ${item.type === "internal" ? "selected" : ""}>${esc(t("port_type_internal"))}</option>
            <option value="system" ${item.type === "system" ? "selected" : ""}>${esc(t("port_type_system"))}</option>
          </select>
        </div>
        <div class="form-group">
          <label>VLAN Mode</label>
          <select id="m-p-vmode">
            <option value="" ${!item.vlan_mode ? "selected" : ""}>${esc(t("port_vmode_auto"))}</option>
            <option value="access" ${item.vlan_mode === "access" ? "selected" : ""}>access</option>
            <option value="trunk" ${item.vlan_mode === "trunk" ? "selected" : ""}>trunk</option>
            <option value="native-untagged" ${item.vlan_mode === "native-untagged" ? "selected" : ""}>native-untagged</option>
            <option value="native-tagged" ${item.vlan_mode === "native-tagged" ? "selected" : ""}>native-tagged</option>
          </select>
        </div>
      </div>
      <div class="form-row-2">
        <div class="form-group"><label>${esc(t("port_tag_label"))}</label><input type="number" id="m-p-tag" value="${item.tag ?? ""}" placeholder="40" /></div>
        <div class="form-group"><label>${esc(t("nb_trunks_label"))}</label><input type="text" id="m-p-trunks" value="${esc((item.trunks || []).join(","))}" placeholder="10,20,30" /></div>
      </div>
      <div class="form-row-2">
        <div class="form-group"><label>${esc(t("port_ip_label"))}</label><input type="text" id="m-p-ip" value="${esc(item.ip_cidr)}" placeholder="10.10.40.10/24" /></div>
        <div class="form-group"><label>${esc(t("port_mtu_label"))}</label><input type="number" id="m-p-mtu" value="${item.mtu ?? ""}" placeholder="1500" /></div>
      </div>
      <div class="form-group"><label>${esc(t("port_gw_label"))}</label><input type="text" id="m-p-gw" value="${esc(item.gateway || "")}" placeholder="" /></div>
      <div class="form-group"><label>${esc(t("th_comment"))}</label><input type="text" id="m-p-comment" value="${esc(item.comment)}" /></div>
      <label class="checkbox-row"><input type="checkbox" id="m-p-up" ${item.link_up ? "checked" : ""} /><span>${esc(t("port_up_label"))}</span></label>`,
      [
        { label: t("btn_cancel"), onClick: closeModal },
        {
          label: t("btn_ok"),
          cls: "btn-primary",
          onClick: () => {
            const trunks = parseTrunksInput($("#m-p-trunks").value);
            if (trunks === null) {
              showToast(t("err_invalid_trunks"), true);
              return;
            }
            const entry = {
              bridge: $("#m-p-bridge").value,
              name: $("#m-p-name").value.trim(),
              type: $("#m-p-type").value,
              vlan_mode: $("#m-p-vmode").value,
              tag: $("#m-p-tag").value === "" ? null : Number($("#m-p-tag").value),
              trunks,
              ip_cidr: $("#m-p-ip").value.trim(),
              gateway: $("#m-p-gw").value.trim(),
              mtu: $("#m-p-mtu").value === "" ? null : Number($("#m-p-mtu").value),
              link_up: $("#m-p-up").checked,
              enabled: editIdx >= 0 ? Boolean(item.enabled) : true,
              comment: $("#m-p-comment").value.trim(),
            };
            if (!entry.name) {
              showToast(t("err_enter_port"), true);
              return;
            }
            if (editIdx >= 0) state.config.ports[editIdx] = entry;
            else state.config.ports.push(entry);
            renderConfigTables();
            closeModal();
          },
        },
      ]
    );
  }

  function openBridgeModal(editIdx = -1) {
    const item =
      editIdx >= 0
        ? state.config.bridges[editIdx]
        : { name: "", parent: "", vlan: "", fail_mode: "", stp_enable: false, enabled: true, comment: "" };
    openModal(
      editIdx >= 0 ? t("br_modal_edit") : t("br_modal_add"),
      `<div class="form-group"><label>${esc(t("br_name_label"))}</label><input type="text" id="m-b-name" value="${esc(item.name)}" placeholder="br_lab" /></div>
      <div class="form-row-2">
        <div class="form-group"><label>${esc(t("br_parent_label"))}</label><input type="text" id="m-b-parent" value="${esc(item.parent)}" /></div>
        <div class="form-group"><label>${esc(t("br_vlan_label"))}</label><input type="number" id="m-b-vlan" value="${item.vlan ?? ""}" /></div>
      </div>
      <div class="form-group">
        <label>Fail Mode</label>
        <select id="m-b-fail">
          <option value="" ${!item.fail_mode ? "selected" : ""}>${esc(t("default_val"))}</option>
          <option value="standalone" ${item.fail_mode === "standalone" ? "selected" : ""}>standalone</option>
          <option value="secure" ${item.fail_mode === "secure" ? "selected" : ""}>secure</option>
        </select>
      </div>
      <div class="form-group"><label>${esc(t("th_comment"))}</label><input type="text" id="m-b-comment" value="${esc(item.comment)}" /></div>
      <label class="checkbox-row"><input type="checkbox" id="m-b-stp" ${item.stp_enable ? "checked" : ""} /><span>${esc(t("br_stp_label"))}</span></label>`,
      [
        { label: t("btn_cancel"), onClick: closeModal },
        {
          label: t("btn_ok"),
          cls: "btn-primary",
          onClick: () => {
            const entry = {
              name: $("#m-b-name").value.trim(),
              parent: $("#m-b-parent").value.trim(),
              vlan: $("#m-b-vlan").value === "" ? null : Number($("#m-b-vlan").value),
              fail_mode: $("#m-b-fail").value,
              stp_enable: $("#m-b-stp").checked,
              enabled: editIdx >= 0 ? Boolean(item.enabled) : true,
              comment: $("#m-b-comment").value.trim(),
            };
            if (!entry.name) {
              showToast(t("err_enter_br"), true);
              return;
            }
            if (editIdx >= 0) state.config.bridges[editIdx] = entry;
            else state.config.bridges.push(entry);
            renderConfigTables();
            closeModal();
          },
        },
      ]
    );
  }

  function openPatchModal(editIdx = -1) {
    const bridges = getKnownBridges();
    const item =
      editIdx >= 0
        ? state.config.patch_links[editIdx]
        : { bridge_a: bridges[0] || "ovs_eth0", port_a: "", bridge_b: bridges[0] || "ovs_eth0", port_b: "", tag_a: "", tag_b: "", enabled: true, comment: "" };
    const optsA = bridges.map((b) => `<option value="${esc(b)}" ${b === item.bridge_a ? "selected" : ""}>${esc(b)}</option>`).join("");
    const optsB = bridges.map((b) => `<option value="${esc(b)}" ${b === item.bridge_b ? "selected" : ""}>${esc(b)}</option>`).join("");
    openModal(
      editIdx >= 0 ? t("pl_modal_edit") : t("pl_modal_add"),
      `<div class="form-row-2">
        <div class="form-group"><label>${esc(t("pl_br_a"))}</label><select id="m-pl-ba">${optsA}</select></div>
        <div class="form-group"><label>${esc(t("pl_port_a"))}</label><input type="text" id="m-pl-pa" value="${esc(item.port_a)}" placeholder="patch-a-to-b" /></div>
      </div>
      <div class="form-row-2">
        <div class="form-group"><label>${esc(t("pl_br_b"))}</label><select id="m-pl-bb">${optsB}</select></div>
        <div class="form-group"><label>${esc(t("pl_port_b"))}</label><input type="text" id="m-pl-pb" value="${esc(item.port_b)}" placeholder="patch-b-to-a" /></div>
      </div>
      <div class="form-row-2">
        <div class="form-group"><label>${esc(t("pl_tag_a"))}</label><input type="number" id="m-pl-ta" value="${item.tag_a ?? ""}" /></div>
        <div class="form-group"><label>${esc(t("pl_tag_b"))}</label><input type="number" id="m-pl-tb" value="${item.tag_b ?? ""}" /></div>
      </div>
      <div class="form-group"><label>${esc(t("th_comment"))}</label><input type="text" id="m-pl-comment" value="${esc(item.comment || "")}" /></div>`,
      [
        { label: t("btn_cancel"), onClick: closeModal },
        {
          label: t("btn_ok"),
          cls: "btn-primary",
          onClick: () => {
            const entry = {
              bridge_a: $("#m-pl-ba").value,
              port_a: $("#m-pl-pa").value.trim(),
              bridge_b: $("#m-pl-bb").value,
              port_b: $("#m-pl-pb").value.trim(),
              tag_a: $("#m-pl-ta").value === "" ? null : Number($("#m-pl-ta").value),
              tag_b: $("#m-pl-tb").value === "" ? null : Number($("#m-pl-tb").value),
              enabled: editIdx >= 0 ? Boolean(item.enabled) : true,
              comment: $("#m-pl-comment").value.trim(),
            };
            if (!entry.port_a || !entry.port_b) {
              showToast(t("err_enter_patch"), true);
              return;
            }
            if (editIdx >= 0) state.config.patch_links[editIdx] = entry;
            else state.config.patch_links.push(entry);
            renderConfigTables();
            closeModal();
          },
        },
      ]
    );
  }

  function openCmdModal(editIdx = -1) {
    const item =
      editIdx >= 0
        ? state.config.custom_commands[editIdx]
        : { id: `cmd_${Date.now()}`, command: "", enabled: true, comment: "" };
    openModal(
      editIdx >= 0 ? t("cmd_modal_edit") : t("cmd_modal_add"),
      `<div class="form-group">
        <label>${esc(t("cmd_label"))}</label>
        <input type="text" id="m-c-cmd" value="${esc(item.command)}" placeholder="ovs-vsctl set port eth0 trunks=10,20,30" />
      </div>
      <div class="form-group"><label>${esc(t("th_comment"))}</label><input type="text" id="m-c-comment" value="${esc(item.comment || "")}" /></div>`,
      [
        { label: t("btn_cancel"), onClick: closeModal },
        {
          label: t("btn_ok"),
          cls: "btn-primary",
          onClick: () => {
            const command = $("#m-c-cmd").value.trim();
            if (!command) {
              showToast(t("err_enter_cmd"), true);
              return;
            }
            const entry = {
              id: item.id || `cmd_${Date.now()}`,
              command,
              enabled: editIdx >= 0 ? Boolean(item.enabled) : true,
              comment: $("#m-c-comment").value.trim(),
            };
            if (editIdx >= 0) state.config.custom_commands[editIdx] = entry;
            else state.config.custom_commands.push(entry);
            renderConfigTables();
            closeModal();
          },
        },
      ]
    );
  }

  function openResetModal() {
    const hasBaseline = Boolean(state.baseline && state.baseline.bridges?.length);
    const baselineOptLabel = hasBaseline
      ? t("reset_opt_baseline_has", { time: state.baseline.captured_at })
      : t("reset_opt_baseline_none");
    openModal(
      t("reset_modal_title"),
      `<div class="banner banner-danger" style="margin-top:0;margin-bottom:14px">
        <div>
          <strong>${esc(t("reset_warn_title"))}</strong>
          <p style="margin-bottom:0">${t("reset_warn_desc")}</p>
        </div>
      </div>
      <div class="form-group">
        <label for="m-reset-mode">${esc(t("reset_mode_label"))}</label>
        <select id="m-reset-mode">
          <option value="baseline" ${hasBaseline ? "selected" : ""}>${esc(baselineOptLabel)}</option>
          <option value="rule" ${!hasBaseline ? "selected" : ""}>${esc(t("reset_opt_rule"))}</option>
          <option value="config_only">${esc(t("reset_opt_config"))}</option>
        </select>
      </div>
      <div class="form-group">
        <label for="m-reset-confirm">${t("reset_confirm_label")}</label>
        <input type="text" id="m-reset-confirm" placeholder="${esc(t("reset_confirm_ph"))}" autocomplete="off" />
      </div>`,
      [
        { label: t("btn_cancel"), onClick: closeModal },
        {
          label: t("reset_btn_confirm"),
          cls: "btn-danger",
          onClick: async () => {
            const val = ($("#m-reset-confirm")?.value || "").trim().toUpperCase();
            if (val !== "RESET") {
              showToast(t("reset_err_confirm"), true);
              return;
            }
            const mode = $("#m-reset-mode").value;
            try {
              const res = await api("reset", "POST", { mode });
              state.config = res.config;
              const lines = (res.actions || [])
                .map((a) => `[${a.rc === 0 ? "OK" : "ERR " + a.rc}] ${a.step}\n    ${a.command}`)
                .join("\n");
              openModal(
                t("reset_done_title", { mode }),
                `<pre>${esc(lines || t("reset_done_empty"))}</pre>`,
                [{ label: t("btn_done"), cls: "btn-primary", onClick: () => { closeModal(); refreshAll(); } }]
              );
            } catch (e) {
              showToast(t("reset_err", { err: e.message }), true);
            }
          },
        },
      ]
    );
  }

  async function refreshLogs() {
    try {
      const data = await api("logs", "GET", null, "lines=200");
      $("#logs-view").textContent = data.logs || t("logs_empty");
    } catch (e) {
      $("#logs-view").textContent = t("logs_err", { err: e.message });
    }
  }

  async function refreshHealth() {
    try {
      state.health = await api("health");
      renderHealthBadgeAndBox();
    } catch (_) {}
  }

  async function refreshAll() {
    const [rStatus, rTopo, rCfg, rBase, rHealth] = await Promise.allSettled([
      api("status"),
      api("topology"),
      api("config"),
      api("baseline"),
      api("health"),
    ]);
    if (rStatus.status === "fulfilled") {
      state.status = rStatus.value;
      renderStatus();
    } else {
      showToast(t("status_load_err", { err: rStatus.reason?.message || rStatus.reason }), true);
    }
    if (rTopo.status === "fulfilled") {
      state.topology = rTopo.value;
      renderTopology();
    }
    if (rCfg.status === "fulfilled") {
      state.config = rCfg.value;
      renderConfigTables();
    }
    if (rBase.status === "fulfilled") {
      state.baseline = rBase.value;
      renderBaselineSummary();
    }
    if (rHealth.status === "fulfilled") {
      state.health = rHealth.value;
      renderHealthBadgeAndBox();
    }
    await refreshLogs();
  }

  // 事件绑定
  document.querySelectorAll(".tab").forEach((tab) => {
    tab.onclick = () => switchTab(tab.dataset.tab);
  });

  document.addEventListener("keydown", (ev) => {
    if (ev.key === "Escape" && !$("#modal-backdrop").classList.contains("hidden")) {
      closeModal();
    }
  });

  $("#modal-close").onclick = closeModal;
  $("#btn-refresh").onclick = refreshAll;
  $("#btn-refresh-logs").onclick = refreshLogs;
  $("#btn-refresh-health").onclick = refreshHealth;
  $("#btn-switch-wizard").onclick = openSwitchWizard;
  $("#btn-add-nic").onclick = () => openNicBindingModal(-1);
  $("#btn-add-port").onclick = () => openPortModal(-1);
  $("#btn-add-bridge").onclick = () => openBridgeModal(-1);
  $("#btn-add-patch").onclick = () => openPatchModal(-1);
  $("#btn-add-cmd").onclick = () => openCmdModal(-1);
  $("#btn-reset").onclick = openResetModal;
  $("#btn-reset-settings").onclick = openResetModal;

  $("#btn-copy-setup").onclick = () => {
    copyText($("#setup-cmd").textContent.trim(), t("toast_copied"));
  };

  $("#btn-capture-baseline").onclick = async () => {
    if (!confirm(t("confirm_capture_baseline"))) return;
    try {
      state.baseline = await api("baseline-capture", "POST", {});
      renderBaselineSummary();
      showToast(t("toast_baseline_ok"));
    } catch (e) {
      showToast(e.message, true);
    }
  };

  $("#btn-save-health").onclick = async () => {
    collectSettingsFromUI();
    try {
      state.config = await api("config", "POST", { config: state.config });
      renderSettings();
      await refreshHealth();
      showToast(t("toast_health_saved"));
    } catch (e) {
      showToast(e.message, true);
    }
  };

  $("#btn-probe-now").onclick = async () => {
    collectSettingsFromUI();
    const targets = state.config.settings.health_check.targets;
    if (!targets.length) {
      showToast(t("toast_probe_need_target"), true);
      return;
    }
    try {
      const probe = await api("health-probe", "POST", {
        targets,
        ping_timeout_sec: state.config.settings.health_check.ping_timeout_sec,
      });
      state.health = { ...(state.health || {}), last_probe: probe };
      renderHealthBadgeAndBox();
      showToast(probe.any_reachable ? t("toast_probe_ok") : t("toast_probe_fail"), !probe.any_reachable);
    } catch (e) {
      showToast(t("toast_probe_err", { err: e.message }), true);
    }
  };

  $("#btn-snapshot").onclick = async () => {
    try {
      state.config = await api("snapshot", "POST", {});
      renderConfigTables();
      renderTopology();
      showToast(t("toast_snapshot_ok"));
    } catch (e) {
      showToast(e.message, true);
    }
  };

  $("#btn-save-only").onclick = async () => {
    collectSettingsFromUI();
    try {
      state.config = await api("config", "POST", { config: state.config });
      renderConfigTables();
      showToast(t("toast_save_only_ok"));
    } catch (e) {
      showToast(e.message, true);
    }
  };

  $("#btn-dryrun").onclick = async () => {
    collectSettingsFromUI();
    try {
      const plan = await api("plan", "POST", { config: state.config });
      const text = plan.length
        ? plan.map((s, i) => `# ${i + 1}. ${s.step}\n${s.display}`).join("\n\n")
        : t("plan_empty");
      openModal(
        t("plan_modal_title", { count: plan.length }),
        `<pre>${esc(text)}</pre>`,
        [{ label: t("btn_close"), onClick: closeModal }]
      );
    } catch (e) {
      showToast(e.message, true);
    }
  };

  $("#btn-apply").onclick = async () => {
    collectSettingsFromUI();
    try {
      const res = await api("apply", "POST", { config: state.config, save: true, dry_run: false });
      const lines = (res.results || [])
        .map((r) => `[${r.rc === 0 ? "OK" : "ERR " + r.rc}] ${r.command}${r.stderr ? "\n    -> " + r.stderr : ""}`)
        .join("\n");
      openModal(
        res.ok ? t("apply_ok_title") : t("apply_partial_title"),
        `<pre>${esc(lines || t("apply_no_cmds"))}</pre>`,
        [{ label: t("btn_done"), cls: "btn-primary", onClick: () => { closeModal(); refreshAll(); } }]
      );
    } catch (e) {
      showToast(e.message, true);
    }
  };

  $("#btn-export-script").onclick = async () => {
    collectSettingsFromUI();
    try {
      const data = await api("export-script", "POST", { config: state.config });
      openModal(
        t("export_modal_title"),
        `<pre>${esc(data.script)}</pre>`,
        [
          {
            label: t("btn_copy_script"),
            cls: "btn-primary",
            onClick: () => copyText(data.script, t("toast_script_copied")),
          },
          { label: t("btn_close"), onClick: closeModal },
        ]
      );
    } catch (e) {
      showToast(e.message, true);
    }
  };

  $("#btn-export-json").onclick = () => {
    collectSettingsFromUI();
    const blob = new Blob([JSON.stringify(state.config, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "dsm-ovs-config.json";
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  };

  $("#input-import-json").onchange = async (ev) => {
    const file = ev.target.files?.[0];
    if (!file) return;
    try {
      const parsed = JSON.parse(await file.text());
      state.config = await api("config", "POST", { config: parsed });
      renderConfigTables();
      showToast(t("toast_import_ok"));
    } catch (e) {
      showToast(t("toast_import_err", { err: e.message }), true);
    }
    ev.target.value = "";
  };

  if ($("#btn-goto-setup")) {
    $("#btn-goto-setup").onclick = () => switchTab("setup");
  }
  if ($("#btn-recheck-priv")) {
    $("#btn-recheck-priv").onclick = async () => {
      const btn = $("#btn-recheck-priv");
      btn.disabled = true;
      btn.textContent = t("btn_rechecking");
      try {
        await refreshAll();
        const m = state.status?.mode || "unprivileged";
        const labelMap = {
          spm_direct: t("mode_spm"),
          root_agent: t("mode_agent"),
          direct_root: t("mode_direct"),
          mock: t("mode_mock"),
          unprivileged: t("mode_unpriv"),
        };
        showToast(`${t("toast_recheck_done")}${labelMap[m] || m}`, m === "unprivileged");
      } finally {
        btn.disabled = false;
        btn.textContent = t("btn_recheck_priv");
      }
    };
  }
  if ($("#btn-save-exec-mode")) {
    $("#btn-save-exec-mode").onclick = async () => {
      const btn = $("#btn-save-exec-mode");
      const exec_mode = $("#select-exec-mode").value;
      btn.disabled = true;
      try {
        const res = await api("exec-mode", "POST", { exec_mode });
        if (res && res.status) state.status = { ...state.status, ...res.status };
        renderStatus();
        const activeMode = state.status?.mode || "unprivileged";
        const labelMap = {
          spm_direct: t("mode_spm"),
          root_agent: t("mode_agent"),
          direct_root: t("mode_direct"),
          mock: t("mode_mock"),
          unprivileged: t("mode_unpriv"),
        };
        showToast(`${t("toast_mode_saved")} (${labelMap[activeMode] || activeMode})`, activeMode === "unprivileged");
        await refreshAll();
      } catch (e) {
        showToast(e.message, true);
      } finally {
        btn.disabled = false;
      }
    };
  }

  async function runSpmSetup(restoreOnly) {
    const outEl = $("#spm-setup-output");
    try {
      const res = await api("spm-setup", "POST", { restore_only: restoreOnly });
      if (outEl) {
        outEl.textContent = res.output || res.message || "OK";
        outEl.classList.remove("hidden");
      }
      showToast(res.message || t("toast_spm_setup_ok"));
      await refreshAll();
    } catch (e) {
      if (outEl) {
        outEl.textContent = e.message;
        outEl.classList.remove("hidden");
      }
      showToast(e.message, true);
    }
  }
  if ($("#btn-spm-restore-only")) $("#btn-spm-restore-only").onclick = () => runSpmSetup(true);
  if ($("#btn-spm-full-setup")) $("#btn-spm-full-setup").onclick = () => runSpmSetup(false);

  document.querySelectorAll("[data-copy]").forEach((btn) => {
    btn.onclick = () => {
      const target = document.getElementById(btn.dataset.copy);
      if (target) copyText(target.textContent.trim(), t("toast_copied"));
    };
  });

  if (window.OVS_I18N_THEME) {
    window.OVS_I18N_THEME.init(() => {
      renderStatus();
      renderTopology();
      renderConfigTables();
      renderBaselineSummary();
      renderHealthBadgeAndBox();
    });
  }

  refreshAll();
})();
