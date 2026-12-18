function getBridge() {
  return window.AstrBotPluginView || window.AstrBotPluginPage || null;
}

function safeGetStorage(key) {
  try {
    return window.localStorage ? window.localStorage.getItem(key) : null;
  } catch {
    return null;
  }
}

function safeSetStorage(key, value) {
  try {
    if (window.localStorage) window.localStorage.setItem(key, value);
  } catch {
    // Sandboxed iframes without allow-same-origin cannot access localStorage
  }
}

function unwrapPayload(res) {
  if (res && typeof res === "object" && res.data && typeof res.data === "object") {
    if (!("items" in res) && !("stats" in res) && !("item" in res) && !("request_id" in res)) {
      return res.data;
    }
  }
  return res;
}

function showBanner(msg) {
  const banner = document.querySelector("#bridge-banner");
  if (!banner) return;
  if (!msg) {
    banner.hidden = true;
    banner.textContent = "";
  } else {
    banner.textContent = msg;
    banner.hidden = false;
  }
}

window.addEventListener("error", (e) => {
  showBanner(`页面脚本错误：${e.message || e.error || "未知错误"}`);
});

window.addEventListener("unhandledrejection", (e) => {
  const reason = e.reason;
  showBanner(`异步请求异常：${(reason && reason.message) || reason || "未知错误"}`);
});

const state = {
  tab: "approval",
  overview: null,
  pending: [],
  audits: [],
  auditTotal: 0,
  auditPage: 0,
  auditLimit: 25,
  auditStatus: "all",
  auditSource: "all",
  auditSearch: "",
  blacklist: [],
  pollTimer: null,
  tickTimer: null,
  busyIds: new Set(),
};

const $ = (sel) => document.querySelector(sel);

const STATUS_META = {
  pending: { label: "待审批", cls: "warn" },
  approved: { label: "执行中", cls: "info" },
  executed: { label: "已执行", cls: "ok" },
  failed: { label: "执行失败", cls: "err" },
  denied: { label: "已拒绝", cls: "err" },
  blocked: { label: "黑名单拦截", cls: "err" },
  expired: { label: "已过期", cls: "muted" },
};

const CHANNEL_LABEL = {
  same_chat: "当前对话",
  remote_chat: "跨会话转发",
  web_ui: "Web 面板",
  blacklist: "黑名单引擎",
  bypass_guard: "越权拦截守卫",
};

function esc(str) {
  return String(str ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

function fmtTime(ts) {
  if (!ts) return "—";
  const d = new Date(ts * 1000);
  const pad = (n) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
}

function toast(message, kind = "info") {
  const host = $("#toasts");
  const el = document.createElement("div");
  el.className = `toast ${kind}`;
  el.textContent = message;
  host.appendChild(el);
  setTimeout(() => el.remove(), 3400);
}

async function apiGet(endpoint, params) {
  const bridge = getBridge();
  if (!bridge) throw new Error("未检测到 AstrBot 插件页面 Bridge，请在 AstrBot WebUI 中打开本界面。");
  const raw = await bridge.apiGet(endpoint, params);
  return unwrapPayload(raw);
}

async function apiPost(endpoint, body) {
  const bridge = getBridge();
  if (!bridge) throw new Error("未检测到 AstrBot 插件页面 Bridge，请在 AstrBot WebUI 中打开本界面。");
  const raw = await bridge.apiPost(endpoint, body);
  return unwrapPayload(raw);
}

function initTheme() {
  const saved = safeGetStorage("sudo_guard_theme");
  const prefersDark = window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches;
  const theme = saved || (prefersDark ? "dark" : "light");
  document.documentElement.setAttribute("data-theme", theme);
}

function toggleTheme() {
  const cur = document.documentElement.getAttribute("data-theme") || "light";
  const next = cur === "dark" ? "light" : "dark";
  document.documentElement.setAttribute("data-theme", next);
  safeSetStorage("sudo_guard_theme", next);
}

function switchTab(tab) {
  state.tab = tab;
  document.querySelectorAll(".nav-item[data-tab]").forEach((btn) => {
    btn.setAttribute("aria-current", btn.dataset.tab === tab ? "page" : "false");
  });
  $("#tab-approval").hidden = tab !== "approval";
  $("#tab-audit").hidden = tab !== "audit";
  if (tab === "approval") {
    $("#page-title").textContent = "审批中心";
    $("#page-subtitle").textContent = "实时处理待审批的 Linux sudo 命令请求";
    loadPending();
  } else {
    $("#page-title").textContent = "审计日志";
    $("#page-subtitle").textContent = "检索并审查所有 sudo 命令的申请、审批与执行记录";
    loadAudit();
  }
}

async function loadOverview() {
  const res = await apiGet("overview");
  state.overview = res;
  const stats = res.stats || {};
  $("#kpi-pending").textContent = String(res.pending_count ?? 0);
  $("#kpi-timeout-hint").textContent = `有效期 ${res.approval_timeout_seconds ?? 60}s · 执行超时 ${res.exec_timeout_seconds ?? 30}s`;
  $("#kpi-executed").textContent = String(stats.executed ?? 0);
  $("#kpi-24h-hint").textContent = `近 24 小时共 ${stats.recent_24h ?? 0} 条记录`;
  const blockedTotal = (stats.denied ?? 0) + (stats.blocked ?? 0) + (stats.expired ?? 0);
  $("#kpi-blocked").textContent = String(blockedTotal);
  $("#kpi-blocked-hint").textContent = `拒绝 ${stats.denied ?? 0} · 拦截 ${stats.blocked ?? 0} · 过期 ${stats.expired ?? 0}`;
  $("#kpi-admins").textContent = `${res.sudo_admins_count ?? 0} 位 Sudo 管理员`;
  $("#kpi-rules-hint").textContent = `${res.blacklist_enabled ?? 0}/${res.blacklist_total ?? 0} 条黑名单规则生效`;

  const badge = $("#nav-pending-badge");
  const pCount = res.pending_count ?? 0;
  badge.textContent = String(pCount);
  badge.hidden = pCount === 0;
  $("#nav-blacklist-count").textContent = String(res.blacklist_enabled ?? 0);

  const webUser = res.web_user || "Admin";
  $("#user-avatar").textContent = webUser.slice(0, 1).toUpperCase();
  $("#user-name").textContent = webUser;
  $("#user-role").textContent = "WebUI 控制台";
}

async function loadPending() {
  const res = await apiGet("requests");
  state.pending = res.items || [];
  renderPending();
}

function renderPending() {
  const container = $("#pending-container");
  const canApprove = state.overview ? state.overview.can_approve : true;
  const totalSec = (state.overview && state.overview.approval_timeout_seconds) || 60;

  if (!state.pending.length) {
    container.innerHTML = `<div class="empty">当前没有待审批的 Sudo 请求。使用 <code>/sudo run &lt;命令&gt;</code> 或让 AI 调用工具即可发起申请。</div>`;
    return;
  }

  const now = Date.now() / 1000;
  const html = state.pending
    .map((item) => {
      const rem = Math.max(0, Math.round(item.expires_at - now));
      const pct = Math.max(0, Math.min(100, (rem / Math.max(1, totalSec)) * 100));
      const urgent = rem <= 15 ? "urgent" : "";
      const busy = state.busyIds.has(item.request_id);
      const srcBadge =
        item.source_type === "llm_tool"
          ? `<span class="badge info"><span class="dot"></span>AI 工具</span>`
          : `<span class="badge muted"><span class="dot"></span>手动指令</span>`;
      const fwdBadge = item.forwarded_at
        ? `<span class="badge warn"><span class="dot"></span>已转发</span>`
        : "";
      const reasonLine = item.reason ? `<span>说明：${esc(item.reason)}</span>` : "";

      return `
        <article class="pending-card" data-req-id="${esc(item.request_id)}">
          <div class="pending-top">
            <span class="req-id">#${esc(item.request_id)}</span>
            ${srcBadge}
            ${fwdBadge}
            <span class="badge muted">${esc(fmtTime(item.created_at))}</span>
          </div>
          <div class="pending-meta">
            <span>申请人：<strong>${esc(item.requester_name)}</strong> (${esc(item.requester_id)})</span>
            <span>会话：<code class="mono">${esc(item.origin_umo)}</code></span>
            ${reasonLine}
          </div>
          <div class="cmd-box">sudo ${esc(item.command)}</div>
          <div class="pending-foot">
            <div class="countdown-wrap">
              <div class="countdown-label" data-countdown="${esc(item.request_id)}">剩余有效期：${rem} 秒</div>
              <div class="countdown-bar ${urgent}" data-bar="${esc(item.request_id)}"><span style="width:${pct}%"></span></div>
            </div>
            <div class="pending-actions">
              <button class="btn danger" data-action="deny" data-id="${esc(item.request_id)}" ${!canApprove || busy ? "disabled" : ""}>拒绝</button>
              <button class="btn primary" data-action="approve" data-id="${esc(item.request_id)}" ${!canApprove || busy || rem <= 0 ? "disabled" : ""}>
                ${busy ? "执行中..." : "批准并执行"}
              </button>
            </div>
          </div>
        </article>`;
    })
    .join("");

  container.innerHTML = `<div class="pending-list">${html}</div>`;
}

function tickCountdowns() {
  if (!state.pending.length) return;
  const now = Date.now() / 1000;
  const totalSec = (state.overview && state.overview.approval_timeout_seconds) || 60;
  let needReload = false;

  for (const item of state.pending) {
    const rem = Math.max(0, Math.round(item.expires_at - now));
    const label = document.querySelector(`[data-countdown="${item.request_id}"]`);
    const bar = document.querySelector(`[data-bar="${item.request_id}"]`);
    if (label) label.textContent = rem > 0 ? `剩余有效期：${rem} 秒` : "已过期";
    if (bar) {
      const pct = Math.max(0, Math.min(100, (rem / Math.max(1, totalSec)) * 100));
      bar.classList.toggle("urgent", rem <= 15);
      const span = bar.querySelector("span");
      if (span) span.style.width = `${pct}%`;
    }
    if (rem === 0) needReload = true;
  }
  if (needReload) {
    refreshAll();
  }
}

async function handleApprove(requestId) {
  state.busyIds.add(requestId);
  renderPending();
  try {
    const res = await apiPost("requests/approve", { request_id: requestId });
    if (res.status !== "ok") {
      toast(res.message || "审批失败", "err");
    } else {
      toast(`#${requestId} 已执行完成（退出码 ${res.exit_code}，耗时 ${res.duration_ms}ms）`, res.exit_code === 0 ? "ok" : "err");
    }
  } catch (err) {
    toast(err.message || "审批请求异常", "err");
  } finally {
    state.busyIds.delete(requestId);
    await refreshAll();
  }
}

function openDenyDialog(requestId) {
  openModal({
    title: `拒绝审批单 #${requestId}`,
    body: `
      <p class="card-sub" style="margin:0">拒绝后将立即通知原会话，该审批单将作废。</p>
      <input class="input" id="deny-reason-input" placeholder="可选：输入拒绝原因（如：请缩小操作范围）" />
    `,
    footer: `
      <button class="btn" id="modal-cancel" type="button">取消</button>
      <button class="btn danger" id="modal-confirm-deny" type="button">确认拒绝</button>
    `,
    onMount() {
      $("#modal-cancel").onclick = closeModal;
      $("#modal-confirm-deny").onclick = async () => {
        const reason = $("#deny-reason-input").value.trim();
        closeModal();
        try {
          const res = await apiPost("requests/deny", { request_id: requestId, reason });
          if (res.status !== "ok") toast(res.message || "拒绝失败", "err");
          else toast(`已拒绝审批单 #${requestId}`, "ok");
        } catch (err) {
          toast(err.message || "操作失败", "err");
        }
        await refreshAll();
      };
    },
  });
}

async function loadAudit() {
  const res = await apiGet("audit", {
    status: state.auditStatus,
    source_type: state.auditSource,
    search: state.auditSearch,
    limit: state.auditLimit,
    offset: state.auditPage * state.auditLimit,
  });
  state.audits = res.items || [];
  state.auditTotal = res.total || 0;
  renderAudit();
}

function renderAudit() {
  const tbody = $("#audit-tbody");
  if (!state.audits.length) {
    tbody.innerHTML = `<tr><td colspan="7" class="empty">暂无符合条件的审计记录</td></tr>`;
  } else {
    tbody.innerHTML = state.audits
      .map((row) => {
        const st = STATUS_META[row.status] || { label: row.status, cls: "muted" };
        const src = row.source_type === "llm_tool" ? "AI 工具" : "手动指令";
        const ch = CHANNEL_LABEL[row.approval_channel] || row.approval_channel || "—";
        const exitInfo =
          row.exit_code !== null && row.exit_code !== undefined
            ? `code ${row.exit_code} · ${row.duration_ms ?? 0}ms`
            : "—";
        return `
          <tr data-audit-id="${esc(row.request_id)}">
            <td class="mono"><strong>#${esc(row.request_id)}</strong></td>
            <td><span class="badge ${st.cls}"><span class="dot"></span>${esc(st.label)}</span></td>
            <td><div class="cmd-cell" title="${esc(row.command)}">sudo ${esc(row.command)}</div></td>
            <td>
              <div>${esc(row.requester_name)}</div>
              <div class="sub-cell">${esc(src)} · ${esc(row.requester_id)}</div>
            </td>
            <td>
              <div>${esc(row.approver_name || "—")}</div>
              <div class="sub-cell">${esc(ch)}</div>
            </td>
            <td class="num mono">${esc(exitInfo)}</td>
            <td class="mono">${esc(fmtTime(row.created_at))}</td>
          </tr>`;
      })
      .join("");
  }

  const totalPages = Math.max(1, Math.ceil(state.auditTotal / state.auditLimit));
  $("#audit-summary").textContent = `共 ${state.auditTotal} 条审计记录`;
  $("#audit-page-info").textContent = `${state.auditPage + 1} / ${totalPages}`;
  $("#audit-prev").disabled = state.auditPage <= 0;
  $("#audit-next").disabled = state.auditPage + 1 >= totalPages;
}

async function openAuditDetail(requestId) {
  try {
    const res = await apiGet(`audit/${encodeURIComponent(requestId)}`);
    if (res.status !== "ok" || !res.item) {
      toast(res.message || "加载详情失败", "err");
      return;
    }
    const r = res.item;
    const st = STATUS_META[r.status] || { label: r.status, cls: "muted" };
    openModal({
      title: `审计详情 #${r.request_id}`,
      body: `
        <dl class="kv">
          <dt>状态</dt><dd><span class="badge ${st.cls}"><span class="dot"></span>${esc(st.label)}</span></dd>
          <dt>执行命令</dt><dd><code class="mono">sudo ${esc(r.command)}</code></dd>
          <dt>申请人</dt><dd>${esc(r.requester_name)} (${esc(r.requester_id)}) · ${r.source_type === "llm_tool" ? "AI 工具" : "手动指令"}</dd>
          <dt>来源会话</dt><dd class="mono">${esc(r.origin_umo)}</dd>
          <dt>审批人</dt><dd>${esc(r.approver_name || "—")} (${esc(CHANNEL_LABEL[r.approval_channel] || r.approval_channel || "—")})</dd>
          <dt>备注 / 原因</dt><dd>${esc(r.reason || "—")}</dd>
          <dt>退出码 / 耗时</dt><dd class="mono">${r.exit_code ?? "—"} / ${r.duration_ms != null ? `${r.duration_ms} ms` : "—"}</dd>
          <dt>创建 / 审批时间</dt><dd class="mono">${esc(fmtTime(r.created_at))} / ${esc(fmtTime(r.decided_at))}</dd>
        </dl>
        <div>
          <div class="card-sub" style="margin-bottom:6px">STDOUT</div>
          <pre class="term">${esc(r.stdout || "（无标准输出）")}</pre>
        </div>
        <div>
          <div class="card-sub" style="margin-bottom:6px">STDERR</div>
          <pre class="term">${esc(r.stderr || "（无错误输出）")}</pre>
        </div>
      `,
      footer: `<button class="btn primary" id="modal-close" type="button">关闭</button>`,
      onMount() {
        $("#modal-close").onclick = closeModal;
      },
    });
  } catch (err) {
    toast(err.message || "加载详情异常", "err");
  }
}

async function openBlacklistModal() {
  const canEdit = state.overview ? state.overview.can_approve : true;
  const renderList = async () => {
    const res = await apiGet("blacklist");
    state.blacklist = res.items || [];
    const listEl = $("#blacklist-items");
    if (!listEl) return;
    if (!state.blacklist.length) {
      listEl.innerHTML = `<div class="empty">当前没有任何黑名单规则（所有命令都将进入审批流程）。</div>`;
      return;
    }
    listEl.innerHTML = state.blacklist
      .map(
        (rule) => `
      <div class="rule-row">
        <div class="rule-main">
          <div class="rule-pattern">${esc(rule.pattern)}</div>
          <div class="rule-desc">
            <span class="badge ${rule.is_builtin ? "info" : "muted"}">${rule.is_builtin ? "内置" : "自定义"}</span>
            <span class="badge muted">${rule.is_regex ? "正则" : "关键词"}</span>
            ${esc(rule.description || "无说明")}
          </div>
        </div>
        <button class="btn small" data-rule-toggle="${rule.id}" data-next="${!rule.enabled}" ${!canEdit ? "disabled" : ""}>
          ${rule.enabled ? "已启用" : "已停用"}
        </button>
        <button class="btn small danger" data-rule-del="${rule.id}" ${!canEdit ? "disabled" : ""}>删除</button>
      </div>`
      )
      .join("");
  };

  openModal({
    title: "高危命令黑名单管理",
    body: `
      <div class="card-sub">支持新增自定义规则，也支持直接停用或删除内置规则。删除内置规则后重启不会自动恢复，除非手动点击下方“恢复内置规则”。</div>
      <form class="rule-form" id="add-rule-form">
        <input class="input" id="rule-pattern" placeholder="规则内容（关键词或正则表达式）" required ${!canEdit ? "disabled" : ""} />
        <input class="input" id="rule-desc" placeholder="规则说明（可选）" ${!canEdit ? "disabled" : ""} />
        <label class="poll-toggle"><input type="checkbox" id="rule-regex" ${!canEdit ? "disabled" : ""} /><span>正则</span></label>
        <button class="btn primary" type="submit" ${!canEdit ? "disabled" : ""}>添加规则</button>
      </form>
      <div id="blacklist-items" style="display:flex;flex-direction:column;gap:8px">
        <div class="empty">加载中...</div>
      </div>
    `,
    footer: `
      <button class="btn" id="btn-reset-rules" type="button" ${!canEdit ? "disabled" : ""}>恢复默认内置规则</button>
      <button class="btn primary" id="modal-close" type="button">完成</button>
    `,
    async onMount() {
      $("#modal-close").onclick = () => {
        closeModal();
        loadOverview();
      };
      $("#btn-reset-rules").onclick = async () => {
        const res = await apiPost("blacklist/reset", {});
        toast(`已补回 ${res.restored ?? 0} 条缺失的内置规则`, "ok");
        await renderList();
        await loadOverview();
      };
      $("#add-rule-form").onsubmit = async (e) => {
        e.preventDefault();
        const pattern = $("#rule-pattern").value.trim();
        const description = $("#rule-desc").value.trim();
        const is_regex = $("#rule-regex").checked;
        if (!pattern) return;
        const res = await apiPost("blacklist/add", { pattern, description, is_regex });
        if (res.status !== "ok") {
          toast(res.message || "添加失败", "err");
          return;
        }
        $("#rule-pattern").value = "";
        $("#rule-desc").value = "";
        $("#rule-regex").checked = false;
        toast("已新增黑名单规则", "ok");
        await renderList();
        await loadOverview();
      };
      $("#blacklist-items").onclick = async (e) => {
        const delBtn = e.target.closest("[data-rule-del]");
        if (delBtn) {
          const id = Number(delBtn.dataset.ruleDel);
          const res = await apiPost("blacklist/delete", { id });
          if (res.status === "ok") toast("已删除规则", "ok");
          else toast(res.message || "删除失败", "err");
          await renderList();
          await loadOverview();
          return;
        }
        const toggleBtn = e.target.closest("[data-rule-toggle]");
        if (toggleBtn) {
          const id = Number(toggleBtn.dataset.ruleToggle);
          const enabled = toggleBtn.dataset.next === "true";
          const res = await apiPost("blacklist/toggle", { id, enabled });
          if (res.status === "ok") toast(enabled ? "已启用规则" : "已停用规则", "ok");
          await renderList();
          await loadOverview();
        }
      };
      await renderList();
    },
  });
}

function openModal({ title, body, footer, onMount }) {
  const overlay = $("#overlay");
  overlay.innerHTML = `
    <div class="dialog" role="dialog" aria-modal="true">
      <div class="dialog-head">
        <h3>${esc(title)}</h3>
        <button class="btn icon-only ghost" id="modal-x" type="button" aria-label="关闭">✕</button>
      </div>
      <div class="dialog-body">${body}</div>
      <div class="dialog-foot">${footer || ""}</div>
    </div>
  `;
  overlay.hidden = false;
  $("#modal-x").onclick = closeModal;
  overlay.onclick = (e) => {
    if (e.target === overlay) closeModal();
  };
  if (onMount) onMount();
}

function closeModal() {
  const overlay = $("#overlay");
  overlay.hidden = true;
  overlay.innerHTML = "";
}

async function refreshAll() {
  try {
    await loadOverview();
    if (state.tab === "approval") {
      await loadPending();
    } else {
      await loadAudit();
    }
    $("#bridge-banner").hidden = true;
  } catch (err) {
    const banner = $("#bridge-banner");
    banner.textContent = err.message || "与插件后端通信失败";
    banner.hidden = false;
  }
}

function bindEvents() {
  document.querySelectorAll(".nav-item[data-tab]").forEach((btn) => {
    btn.addEventListener("click", () => switchTab(btn.dataset.tab));
  });
  $("#btn-theme").addEventListener("click", toggleTheme);
  $("#btn-refresh").addEventListener("click", refreshAll);
  $("#btn-open-blacklist").addEventListener("click", openBlacklistModal);
  $("#btn-blacklist-inline").addEventListener("click", openBlacklistModal);

  $("#pending-container").addEventListener("click", (e) => {
    const btn = e.target.closest("button[data-action]");
    if (!btn) return;
    const id = btn.dataset.id;
    if (btn.dataset.action === "approve") handleApprove(id);
    if (btn.dataset.action === "deny") openDenyDialog(id);
  });

  $("#audit-tbody").addEventListener("click", (e) => {
    const tr = e.target.closest("tr[data-audit-id]");
    if (tr) openAuditDetail(tr.dataset.auditId);
  });

  let searchTimer = null;
  $("#audit-search").addEventListener("input", (e) => {
    clearTimeout(searchTimer);
    searchTimer = setTimeout(() => {
      state.auditSearch = e.target.value.trim();
      state.auditPage = 0;
      loadAudit();
    }, 260);
  });
  $("#audit-status").addEventListener("change", (e) => {
    state.auditStatus = e.target.value;
    state.auditPage = 0;
    loadAudit();
  });
  $("#audit-source").addEventListener("change", (e) => {
    state.auditSource = e.target.value;
    state.auditPage = 0;
    loadAudit();
  });
  $("#audit-prev").addEventListener("click", () => {
    if (state.auditPage > 0) {
      state.auditPage -= 1;
      loadAudit();
    }
  });
  $("#audit-next").addEventListener("click", () => {
    state.auditPage += 1;
    loadAudit();
  });

  $("#auto-refresh").addEventListener("change", (e) => {
    if (e.target.checked) startPolling();
    else stopPolling();
  });
}

function startPolling() {
  stopPolling();
  state.pollTimer = setInterval(() => {
    if (document.visibilityState === "visible") {
      loadOverview().catch(() => {});
      if (state.tab === "approval") loadPending().catch(() => {});
    }
  }, 3000);
}

function stopPolling() {
  if (state.pollTimer) {
    clearInterval(state.pollTimer);
    state.pollTimer = null;
  }
}

async function waitForBridge(timeoutMs = 3000) {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    const b = getBridge();
    if (b) return b;
    await new Promise((r) => setTimeout(r, 60));
  }
  return getBridge();
}

async function init() {
  try {
    initTheme();
    bindEvents();

    const bridge = await waitForBridge(3000);
    if (!bridge) {
      showBanner("未检测到 AstrBot 插件页面 Bridge SDK，请将插件部署到 AstrBot 后从 WebUI 打开「Sudo 审批与审计」。");
      $("#pending-container").innerHTML = `<div class="empty">未连接到 AstrBot 插件宿主。</div>`;
      return;
    }

    if (typeof bridge.ready === "function") {
      try {
        await Promise.race([
          bridge.ready(),
          new Promise((_, reject) =>
            setTimeout(() => reject(new Error("Bridge ready() 超时")), 6000)
          ),
        ]);
      } catch (readyErr) {
        showBanner(`Bridge 初始化提示：${readyErr.message || readyErr}（正在尝试直接拉取数据）`);
      }
    }

    await refreshAll();
    startPolling();
    state.tickTimer = setInterval(tickCountdowns, 1000);
  } catch (err) {
    showBanner(`初始化失败：${err.message || err}`);
    $("#pending-container").innerHTML = `<div class="empty">加载失败：${esc(err.message || err)}</div>`;
  }
}

init();
