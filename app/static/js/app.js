/* VulnWatch SOC Dashboard Frontend (Vanilla ES) */
const state = {
  auth: { auth_enabled: true, needs_setup: false, authenticated: false, username: null },
  tab: "dashboard",
  articles: { page: 1, page_size: 15, source_group: "", search: "", urgent_only: false, asset_tag: "", asset_impacted_only: false },
  cveFilter: {
    asset_tag: "",
    asset_impacted_only: false,
    severity: "",
    triage: "",
    hide_resolved: false,
    sort: "latest",
    page: 1,
    page_size: 25,
    total: 0,
  },
  cveItems: [],
  selectedCveIds: new Set(),
  cveDetailHideResolved: false,
  triageModal: {
    cveIds: [],
    scope: "impacted_only",
    mode: "auto",
    pattern: "",
    candidates: [],
    matchedTags: [],
    selectedTags: new Set(),
    resolvedMode: "auto",
    error: "",
  },
  dispatchModal: {
    type: "article",
    id: null,
    cveId: "",
    label: "",
  },
  modalStack: [],
  feeds: [],
  channels: [],
  deliveryDefaults: {
    synology: { send_interval_sec: 2.5, retry_delay_sec: 3.0, max_retries: 3 },
    telegram: { send_interval_sec: 0.5, retry_delay_sec: 2.0, max_retries: 2 },
    discord: { send_interval_sec: 1.0, retry_delay_sec: 2.0, max_retries: 2 },
  },
  assetProfiles: [],
  selectedAssetProfile: null,
  currentCve: null,
  logTab: "delivery",
  botWhitelistEnabled: true,
  botUsers: {
    items: [],
    counts: { pending: 0, approved: 0, blocked: 0, total: 0 },
    statusFilter: "",
    platformFilter: "",
  },
};

const TAB_TITLES = {
  dashboard: "보안 피드 대시보드",
  cve: "CVE 분석 · 조회",
  assets: "자산 / 기술스택 관리 (rpm -qa)",
  feeds: "RSS 피드 관리",
  channels: "봇 채널 설정 (Telegram · Discord · Synology Chat)",
  logs: "통합 로그 센터 (발송 · 수집 · 인증 · 감사 · 봇)",
  settings: "관리자 메뉴",
};

function esc(val) {
  return String(val ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function safeHttpUrl(url) {
  if (!url) return "#";
  const raw = String(url).trim();
  if (!raw) return "#";
  try {
    const parsed = new URL(raw);
    if (parsed.protocol === "http:" || parsed.protocol === "https:") {
      return parsed.href;
    }
  } catch {
    // Reject invalid or non-http(s) URLs
  }
  return "#";
}

const BROWSER_TIMEZONE = (() => {
  try {
    return Intl.DateTimeFormat().resolvedOptions().timeZone || "";
  } catch {
    return "";
  }
})();

function parseUtcDate(iso) {
  if (!iso) return null;
  const raw = String(iso).trim();
  if (!raw) return null;
  // Date-only strings (YYYY-MM-DD) have no time component and should not shift across timezones
  if (/^\d{4}-\d{2}-\d{2}$/.test(raw)) return null;

  let normalized = raw;
  if (/^\d{4}-\d{2}-\d{2} \d{2}:\d{2}/.test(normalized)) {
    normalized = normalized.replace(" ", "T");
  }
  // Treat timezone-less ISO datetimes (e.g. NVD API "2026-12-09T15:56:16.117") as UTC
  if (/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(:\d{2}(\.\d+)?)?$/.test(normalized)) {
    normalized += "Z";
  }
  const d = new Date(normalized);
  return Number.isNaN(d.getTime()) ? null : d;
}

function fmtDate(iso) {
  if (!iso) return "-";
  const raw = String(iso).trim();
  if (/^\d{4}-\d{2}-\d{2}$/.test(raw)) return raw;
  const d = parseUtcDate(raw);
  if (!d) return raw.slice(0, 16).replace("T", " ");

  if (BROWSER_TIMEZONE) {
    try {
      const parts = new Intl.DateTimeFormat("sv-SE", {
        timeZone: BROWSER_TIMEZONE,
        year: "numeric",
        month: "2-digit",
        day: "2-digit",
        hour: "2-digit",
        minute: "2-digit",
        hour12: false,
      }).formatToParts(d);
      const map = Object.fromEntries(parts.map((p) => [p.type, p.value]));
      const hh = map.hour === "24" ? "00" : map.hour;
      return `${map.year}-${map.month}-${map.day} ${hh}:${map.minute}`;
    } catch {
      // Fallback to Date local getters below
    }
  }
  const pad = (n) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

function fmtDateOnly(iso) {
  if (!iso) return "-";
  const raw = String(iso).trim();
  if (/^\d{4}-\d{2}-\d{2}$/.test(raw)) return raw;
  const d = parseUtcDate(raw);
  if (!d) return raw.slice(0, 10);

  if (BROWSER_TIMEZONE) {
    try {
      const parts = new Intl.DateTimeFormat("sv-SE", {
        timeZone: BROWSER_TIMEZONE,
        year: "numeric",
        month: "2-digit",
        day: "2-digit",
      }).formatToParts(d);
      const map = Object.fromEntries(parts.map((p) => [p.type, p.value]));
      return `${map.year}-${map.month}-${map.day}`;
    } catch {
      // Fallback to Date local getters below
    }
  }
  const pad = (n) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`;
}

function isPlainLeftClick(e) {
  return e.button === 0 && !e.metaKey && !e.ctrlKey && !e.shiftKey && !e.altKey;
}

const TRIAGE_STATUS_META = {
  open: { label: "미확인", cls: "badge-triage-open" },
  in_progress: { label: "조치 중", cls: "badge-triage-in_progress" },
  patched: { label: "패치 완료", cls: "badge-triage-patched" },
  backported: { label: "백포트", cls: "badge-triage-backported" },
  accepted_risk: { label: "위험 수용", cls: "badge-triage-accepted_risk" },
  false_positive: { label: "오탐", cls: "badge-triage-false_positive" },
  resolved: { label: "조치 완료", cls: "badge-triage-resolved" },
  partial: { label: "부분 조치", cls: "badge-triage-partial" },
  none: { label: "해당없음", cls: "badge-triage-none" },
};

const TRIAGE_RESOLVED_STATUSES = new Set(["patched", "backported", "accepted_risk", "false_positive"]);

function renderTriageBadge(status, note = "", updatedBy = "") {
  const key = TRIAGE_STATUS_META[status] ? status : "open";
  const meta = TRIAGE_STATUS_META[key];
  const titleParts = [];
  if (note) titleParts.push(`메모: ${note}`);
  if (updatedBy) titleParts.push(`담당: ${updatedBy}`);
  const titleAttr = titleParts.length ? ` title="${esc(titleParts.join(" · "))}"` : "";
  return `<span class="badge ${meta.cls}"${titleAttr}>${esc(meta.label)}</span>`;
}

function renderImpactGroupsHtml(groups, options = {}) {
  if (!groups || !groups.length) return "";
  const { showTriage = false, hideResolved = false } = options;
  const blocks = [];
  for (const g of groups) {
    const entries = (g.entries || []).filter((e) => {
      if (!hideResolved) return true;
      const st = e.triage_status || "open";
      return !TRIAGE_RESOLVED_STATUSES.has(st);
    });
    if (!entries.length) continue;
    const lines = entries.map((e) => {
      const rangePart = e.version_inequality ? ` <span class="muted">(${esc(e.version_inequality)})</span>` : "";
      const triagePart = (showTriage || e.triage_status)
        ? ` ${renderTriageBadge(e.triage_status || "open", e.triage_note || "", e.triage_updated_by || "")}`
        : "";
      const notePart = (showTriage && e.triage_note)
        ? ` <span class="muted small">(${esc(e.triage_note.slice(0, 60))}${e.triage_note.length > 60 ? "…" : ""})</span>`
        : "";
      return `<div class="impact-entry-line"><strong>${esc(e.tag)}</strong>: <code>${esc(e.package)}</code> 사용중${rangePart}${triagePart}${notePart}</div>`;
    }).join("");
    blocks.push(`
      <div class="impact-group">
        ${lines}
        <div class="impact-advice">→ ${esc(g.range_ko)}. ${esc(g.update_advice)}</div>
      </div>
    `);
  }
  return blocks.join("");
}

async function copyTextToClipboard(text) {
  if (navigator.clipboard && window.isSecureContext) {
    await navigator.clipboard.writeText(text);
    return;
  }
  const ta = document.createElement("textarea");
  ta.value = text;
  ta.setAttribute("readonly", "");
  ta.style.position = "fixed";
  ta.style.opacity = "0";
  document.body.appendChild(ta);
  ta.select();
  document.execCommand("copy");
  ta.remove();
}

function showToast(message, type = "info") {
  const container = document.getElementById("toast-container");
  const el = document.createElement("div");
  el.className = `toast ${type}`;
  el.textContent = message;
  container.appendChild(el);
  setTimeout(() => el.remove(), 4200);
}

async function _apiFetch(path, options = {}) {
  const opts = {
    credentials: "same-origin",
    ...options,
    headers: {
      "Content-Type": "application/json",
      "X-Requested-With": "VulnWatch",
      ...(options.headers || {}),
    },
  };
  const res = await fetch(path, opts);
  if (res.status === 401) {
    await checkAuthAndBoot();
    throw new Error("로그인이 필요합니다.");
  }
  const text = await res.text();
  let data = {};
  try { data = text ? JSON.parse(text) : {}; } catch { data = { detail: text }; }
  if (!res.ok) {
    throw new Error(data.detail || `요청 실패 (HTTP ${res.status})`);
  }
  return { data, headers: res.headers, status: res.status };
}

async function apiWithHeaders(path, options = {}) {
  return _apiFetch(path, options);
}

async function api(path, options = {}) {
  const { data } = await _apiFetch(path, options);
  return data;
}

async function apiUpload(path, formData) {
  const res = await fetch(path, {
    method: "POST",
    credentials: "same-origin",
    headers: { "X-Requested-With": "VulnWatch" },
    body: formData,
  });
  if (res.status === 401) {
    await checkAuthAndBoot();
    throw new Error("로그인이 필요합니다.");
  }
  const text = await res.text();
  let data = {};
  try { data = text ? JSON.parse(text) : {}; } catch { data = { detail: text }; }
  if (!res.ok) {
    throw new Error(data.detail || `업로드 실패 (HTTP ${res.status})`);
  }
  return data;
}

// ---------- Theme ----------
function initTheme() {
  const saved = localStorage.getItem("vw_theme") || "dark";
  document.documentElement.setAttribute("data-theme", saved);
}
function toggleTheme() {
  const cur = document.documentElement.getAttribute("data-theme") || "dark";
  const next = cur === "dark" ? "light" : "dark";
  document.documentElement.setAttribute("data-theme", next);
  localStorage.setItem("vw_theme", next);
}

// ---------- Auth ----------
async function checkAuthAndBoot() {
  const res = await fetch("/api/auth/status", { credentials: "same-origin" });
  state.auth = await res.json();
  const overlay = document.getElementById("auth-overlay");
  const shell = document.getElementById("app-shell");

  if (!state.auth.authenticated) {
    shell.classList.add("hidden");
    overlay.classList.remove("hidden");
    const isSetup = Boolean(state.auth.needs_setup);
    document.getElementById("auth-title").textContent = isSetup ? "초기 관리자 계정 설정" : "관리자 로그인";
    document.getElementById("auth-subtitle").textContent = isSetup
      ? "최초 실행입니다. 10자 이상의 비밀번호로 관리자 계정을 생성하세요."
      : "VulnWatch 대시보드에 접근하려면 로그인하세요.";
    document.getElementById("auth-submit").textContent = isSetup ? "계정 생성 및 시작" : "로그인";

    const pwInput = document.getElementById("auth-password");
    const confirmWrap = document.getElementById("auth-password-confirm-wrap");
    const confirmInput = document.getElementById("auth-password-confirm");
    if (pwInput) {
      if (isSetup) {
        pwInput.setAttribute("minlength", "10");
        pwInput.autocomplete = "new-password";
        pwInput.placeholder = "10자 이상 입력";
      } else {
        pwInput.removeAttribute("minlength");
        pwInput.autocomplete = "current-password";
        pwInput.placeholder = "••••••";
      }
    }
    if (confirmWrap) confirmWrap.classList.toggle("hidden", !isSetup);
    if (confirmInput) {
      confirmInput.value = "";
      confirmInput.required = isSetup;
      if (isSetup) {
        confirmInput.setAttribute("minlength", "10");
      } else {
        confirmInput.removeAttribute("minlength");
      }
    }
    return;
  }

  overlay.classList.add("hidden");
  shell.classList.remove("hidden");
  syncSidebarAria();
  document.getElementById("current-username").textContent = state.auth.username || "anonymous";
  document.getElementById("logout-btn").classList.toggle("hidden", !state.auth.auth_enabled);
  document.getElementById("synology-callback-url").textContent = `${window.location.origin}/api/webhooks/synology`;

  await refreshAllCoreData();
  await applyCurrentRoute();
}

async function handleAuthSubmit(e) {
  e.preventDefault();
  const errBox = document.getElementById("auth-error");
  errBox.classList.add("hidden");
  const username = document.getElementById("auth-username").value.trim();
  const password = document.getElementById("auth-password").value;
  if (state.auth.needs_setup) {
    const passwordConfirm = document.getElementById("auth-password-confirm")?.value || "";
    if (password.length < 10) {
      errBox.textContent = "비밀번호는 10자 이상이어야 합니다.";
      errBox.classList.remove("hidden");
      return;
    }
    if (password !== passwordConfirm) {
      errBox.textContent = "비밀번호와 비밀번호 확인이 일치하지 않습니다.";
      errBox.classList.remove("hidden");
      return;
    }
  }
  const endpoint = state.auth.needs_setup ? "/api/auth/setup" : "/api/auth/login";
  try {
    const res = await fetch(endpoint, {
      method: "POST",
      credentials: "same-origin",
      headers: {
        "Content-Type": "application/json",
        "X-Requested-With": "VulnWatch",
      },
      body: JSON.stringify({ username, password }),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.detail || "인증에 실패했습니다.");
    document.getElementById("auth-password").value = "";
    const confirmInput = document.getElementById("auth-password-confirm");
    if (confirmInput) confirmInput.value = "";
    showToast(state.auth.needs_setup ? "관리자 계정이 생성되었습니다." : "로그인되었습니다.", "ok");
    await checkAuthAndBoot();
  } catch (err) {
    errBox.textContent = err.message;
    errBox.classList.remove("hidden");
  }
}

// ---------- Navigation & Deep-link Router ----------
const TAB_PATHS = {
  dashboard: "/",
  cve: "/cve",
  assets: "/assets",
  feeds: "/feeds",
  channels: "/channels",
  logs: "/logs",
  settings: "/admin",
};

function pushRoute(targetUrl, replace = false) {
  const current = window.location.pathname + window.location.search;
  if (current === targetUrl) return;
  if (replace) {
    window.history.replaceState({}, "", targetUrl);
  } else {
    window.history.pushState({}, "", targetUrl);
  }
}

function sanitizeAssetParam(raw) {
  if (!raw) return "";
  return String(raw).replace(/[\u0000-\u001F\u007F]/g, "").trim().slice(0, 120);
}

function setSelectValueSafely(selectEl, value) {
  if (!selectEl) return;
  const cleanVal = sanitizeAssetParam(value);
  if (!cleanVal) {
    selectEl.value = "";
    return;
  }
  const exists = Array.from(selectEl.options).some((opt) => opt.value === cleanVal);
  if (!exists && cleanVal !== "__ANY__") {
    const opt = document.createElement("option");
    opt.value = cleanVal;
    opt.textContent = `🎯 ${cleanVal}`;
    selectEl.appendChild(opt);
  }
  selectEl.value = cleanVal;
}

function parseCurrentRoute() {
  const path = window.location.pathname.replace(/\/+$/, "") || "/";
  const params = new URLSearchParams(window.location.search);

  const cveMatch = path.match(/^\/cve\/(cve-\d{4}-\d{4,7})$/i);
  if (cveMatch) {
    return { tab: "cve", cveId: cveMatch[1].toUpperCase(), assetTag: "" };
  }
  if (path === "/cve") return { tab: "cve", cveId: null, assetTag: sanitizeAssetParam(params.get("asset")) };
  if (path === "/assets") return { tab: "assets" };
  if (path === "/feeds") return { tab: "feeds" };
  if (path === "/channels") return { tab: "channels" };
  if (path === "/logs") return { tab: "logs", logType: params.get("type") || "delivery" };
  if (path === "/settings" || path === "/admin") return { tab: "settings" };
  return { tab: "dashboard", assetTag: sanitizeAssetParam(params.get("asset")) };
}

async function applyCurrentRoute() {
  const route = parseCurrentRoute();
  if (route.tab === "cve" && route.cveId) {
    await openCveDetail(route.cveId, false, { updateUrl: false });
    return;
  }
  if (route.tab === "cve") {
    document.getElementById("cve-detail-container").classList.add("hidden");
    const cveAsset = sanitizeAssetParam(route.assetTag);
    state.cveFilter.asset_impacted_only = cveAsset === "__ANY__";
    state.cveFilter.asset_tag = cveAsset && cveAsset !== "__ANY__" ? cveAsset : "";
    state.cveFilter.page = 1;
    setSelectValueSafely(document.getElementById("cve-asset-tag-filter"), cveAsset);
    switchTab("cve", { updateUrl: false });
    return;
  }
  if (route.tab === "dashboard" && route.assetTag) {
    const cleanTag = sanitizeAssetParam(route.assetTag);
    state.articles.source_group = "";
    state.articles.search = "";
    state.articles.urgent_only = false;
    state.articles.asset_impacted_only = cleanTag === "__ANY__";
    state.articles.asset_tag = cleanTag && cleanTag !== "__ANY__" ? cleanTag : "";
    state.articles.page = 1;
    setSelectValueSafely(document.getElementById("asset-tag-filter"), cleanTag);
  }
  if (route.tab === "logs") {
    const validLogTabs = ["delivery", "sync", "auth", "audit", "bot_commands"];
    state.logTab = validLogTabs.includes(route.logType) ? route.logType : "delivery";
  }
  switchTab(route.tab, { updateUrl: false });
}

function switchTab(tabName, { updateUrl = true } = {}) {
  state.tab = tabName;
  document.querySelectorAll(".nav-item").forEach((el) => {
    el.classList.toggle("active", el.dataset.tab === tabName);
  });
  document.querySelectorAll(".tab-panel").forEach((el) => {
    el.classList.toggle("active", el.id === `tab-${tabName}`);
  });
  const title = TAB_TITLES[tabName] || "VulnWatch";
  document.getElementById("page-title").textContent = title;
  document.title = `${title} — VulnWatch`;

  if (updateUrl) {
    let url = TAB_PATHS[tabName] || "/";
    if (tabName === "dashboard" && state.articles.asset_tag) {
      url = `/?asset=${encodeURIComponent(state.articles.asset_tag)}`;
    } else if (tabName === "cve") {
      if (state.cveFilter.asset_tag) {
        url = `/cve?asset=${encodeURIComponent(state.cveFilter.asset_tag)}`;
      } else if (state.cveFilter.asset_impacted_only) {
        url = `/cve?asset=__ANY__`;
      }
    } else if (tabName === "logs" && state.logTab && state.logTab !== "delivery") {
      url = `/logs?type=${encodeURIComponent(state.logTab)}`;
    }
    pushRoute(url);
  }

  if (tabName === "dashboard") { loadStats(); loadArticles(); }
  if (tabName === "cve") { loadStats(); loadCveList(); pollCveBatchStatus(false); }
  if (tabName === "assets") { loadAssetProfiles(); }
  if (tabName === "feeds") { loadFeeds(); }
  if (tabName === "channels") { loadChannels(); loadBotUsers(); }
  if (tabName === "logs") { selectLogSubTab(state.logTab || "delivery", { updateUrl: false }); }
  if (tabName === "settings") { loadSettings(); loadAdminCvePicker(); pollCveBatchStatus(false); }
}

async function refreshAllCoreData() {
  await Promise.allSettled([
    loadStats(),
    loadAssetProfiles(),
    loadFeeds(),
    loadChannels(),
    loadBotUsers(),
    api("/api/settings").then((s) => {
      if (s?.channel_delivery_defaults) state.deliveryDefaults = s.channel_delivery_defaults;
      if (typeof s?.bot_whitelist_enabled === "boolean") {
        state.botWhitelistEnabled = s.bot_whitelist_enabled;
        const wlEl = document.getElementById("bot-whitelist-enabled");
        if (wlEl) wlEl.checked = s.bot_whitelist_enabled;
      }
    }),
  ]);
}

// ---------- Dashboard Stats & Articles ----------
async function loadStats() {
  try {
    const tzOffset = new Date().getTimezoneOffset();
    const s = await api(`/api/stats?tz_offset=${encodeURIComponent(tzOffset)}`);
    document.getElementById("kpi-total").textContent = s.total_articles;
    document.getElementById("kpi-today").textContent = `오늘 수집: ${s.today_articles}건`;
    document.getElementById("kpi-urgent").textContent = s.urgent_articles;
    document.getElementById("kpi-asset-impact").textContent = s.asset_impacted_articles;
    document.getElementById("kpi-asset-profiles").textContent =
      `활성 자산 태그: ${s.active_asset_profiles}개 · 미조치 CVE ${s.unresolved_impacted_cves ?? 0}건 / 조치완료 ${s.resolved_impacted_cves ?? 0}건`;
    document.getElementById("kpi-channels").textContent = `${s.active_channels}개`;
    document.getElementById("kpi-success-rate").textContent = `성공률 ${s.delivery_success_rate}% (${s.logs_sent}성공/${s.logs_failed}실패)`;
    const tzLabel = BROWSER_TIMEZONE ? ` (${BROWSER_TIMEZONE})` : "";
    document.getElementById("last-sync-label").textContent = s.last_sync_at
      ? `마지막 동기화: ${fmtDate(s.last_sync_at)}${tzLabel}`
      : "마지막 동기화: 아직 수집 전";

    const uBadge = document.getElementById("nav-badge-urgent");
    uBadge.textContent = s.urgent_articles;
    uBadge.classList.toggle("hidden", !s.urgent_articles);

    const aBadge = document.getElementById("nav-badge-assets");
    const assetCount = s.unresolved_impacted_cves ?? s.asset_impacted_cves ?? s.asset_impacted_articles;
    aBadge.textContent = assetCount;
    aBadge.classList.toggle("hidden", !assetCount);

    // Update CVE Analyzer Tab KPIs
    const setText = (id, val) => {
      const el = document.getElementById(id);
      if (el) el.textContent = val;
    };
    const critCount = s.critical_cves ?? 0;
    const highCount = s.high_cves ?? 0;
    setText("cve-kpi-total", s.total_detected_cves ?? 0);
    setText("cve-kpi-total-sub", `내 자산 영향: 총 ${s.asset_impacted_cves ?? 0}건`);
    setText("cve-kpi-high", critCount + highCount);
    setText("cve-kpi-high-sub", `CRITICAL ${critCount}건 · HIGH ${highCount}건`);
    setText("cve-kpi-unresolved", s.unresolved_impacted_cves ?? 0);
    setText("cve-kpi-unresolved-sub", `미조치 자산×CVE 매칭 ${s.unresolved_triage_pairs ?? 0}건`);
    setText("cve-kpi-resolved", s.resolved_impacted_cves ?? 0);
    setText("cve-kpi-resolved-sub", `패치 · 백포트 · 예외 ${s.resolved_triage_pairs ?? 0}건`);
  } catch (err) {
    console.error(err);
  }
}

async function loadArticles() {
  const p = new URLSearchParams({
    page: String(state.articles.page),
    page_size: String(state.articles.page_size),
  });
  if (state.articles.source_group) p.set("source_group", state.articles.source_group);
  if (state.articles.search) p.set("search", state.articles.search);
  if (state.articles.urgent_only) p.set("urgent_only", "true");
  if (state.articles.asset_impacted_only) p.set("asset_impacted_only", "true");
  if (state.articles.asset_tag) p.set("asset_tag", state.articles.asset_tag);

  const data = await api(`/api/articles?${p.toString()}`);
  const wrap = document.getElementById("articles-list");

  if (!data.items.length) {
    wrap.innerHTML = `<div class="empty-state">표시할 보안 공지가 없습니다. 상단의 <strong>⟳ 전체 RSS 수집</strong> 버튼을 눌러 보호나라·KNVD·KISA 최신 공지를 가져오세요.</div>`;
    document.getElementById("articles-pagination").innerHTML = "";
    return;
  }

  wrap.innerHTML = data.items.map((art) => {
    const hasAsset = art.affected_assets && art.affected_assets.length > 0;
    const cardCls = hasAsset ? "has-asset" : (art.is_urgent ? "is-urgent" : "");
    const assetBadges = (art.affected_assets || []).map((a) => {
      const pkgs = (a.matches || []).slice(0, 2).map((m) => `${m.product}${m.version ? " " + m.version : ""}`).join(", ");
      return `<a class="badge badge-asset badge-clickable" href="/?asset=${encodeURIComponent(a.tag)}" data-asset-jump="${esc(a.tag)}" title="${esc(pkgs)}">🎯 ${esc(a.tag)} 영향${pkgs ? ` (${esc(pkgs)})` : ""}</a>`;
    }).join("");
    const impactGroupsBox = (art.asset_impact_groups && art.asset_impact_groups.length)
      ? `<div class="ai-box" style="border-color: var(--accent)"><div class="ai-box-label" style="color: var(--accent)">🎯 영향 받는 내 자산 및 조치 권고</div>${renderImpactGroupsHtml(art.asset_impact_groups)}</div>`
      : "";
    const cveChips = (art.cve_list || []).map((cid) =>
      `<a class="cve-chip" href="/cve/${encodeURIComponent(cid)}" data-cve="${esc(cid)}">${esc(cid)}</a>`
    ).join("");
    const kwBadges = (art.keyword_list || []).slice(0, 4).map((kw) =>
      `<span class="badge badge-muted">#${esc(kw)}</span>`
    ).join("");

    return `
      <article class="article-card ${cardCls}">
        <div class="article-meta">
          <span class="badge badge-source">${esc(art.source_group)} · ${esc(art.feed_name)}</span>
          ${art.is_urgent ? `<span class="badge badge-urgent">🚨 긴급</span>` : ""}
          ${assetBadges}
          <span class="muted small" style="margin-left:auto">${esc(fmtDate(art.published_at))}</span>
        </div>
        <a class="article-title" href="${esc(safeHttpUrl(art.link))}" target="_blank" rel="noopener noreferrer">${esc(art.title)}</a>
        ${art.raw_summary ? `<p class="article-summary">${esc(art.raw_summary.slice(0, 320))}${art.raw_summary.length > 320 ? "…" : ""}</p>` : ""}
        ${impactGroupsBox}
        ${art.ai_summary ? `<div class="ai-box"><div class="ai-box-label">🧠 요약</div>${esc(art.ai_summary)}</div>` : ""}
        <div class="article-footer">
          <div class="chips-row">${cveChips}${kwBadges}</div>
          <div class="inline-actions">
            <button class="btn btn-secondary btn-sm btn-summarize" data-id="${art.id}">🧠 3줄 요약</button>
            <button class="btn btn-secondary btn-sm btn-dispatch" data-id="${art.id}">📤 봇 발송</button>
            <a class="btn btn-ghost btn-sm" href="${esc(safeHttpUrl(art.link))}" target="_blank" rel="noopener noreferrer">원문 ↗</a>
          </div>
        </div>
      </article>
    `;
  }).join("");

  // Bind card events
  wrap.querySelectorAll(".cve-chip").forEach((link) => {
    link.addEventListener("click", (e) => {
      if (!isPlainLeftClick(e)) return;
      e.preventDefault();
      openCveDetail(link.dataset.cve);
    });
  });
  wrap.querySelectorAll("[data-asset-jump]").forEach((link) => {
    link.addEventListener("click", (e) => {
      if (!isPlainLeftClick(e)) return;
      e.preventDefault();
      jumpToAssetDashboard(link.dataset.assetJump);
    });
  });
  wrap.querySelectorAll(".btn-summarize").forEach((btn) => {
    btn.addEventListener("click", async () => {
      btn.disabled = true;
      btn.textContent = "요약 중...";
      try {
        const res = await api(`/api/articles/${btn.dataset.id}/summarize`, { method: "POST" });
        showToast(res.used_ai ? "Ollama AI 3줄 요약이 생성되었습니다." : "구조화 요약이 생성되었습니다 (Ollama 비활성/폴백).", "ok");
        await loadArticles();
      } catch (err) {
        showToast(err.message, "error");
        btn.disabled = false;
        btn.textContent = "🧠 3줄 요약";
      }
    });
  });
  wrap.querySelectorAll(".btn-dispatch").forEach((btn) => {
    btn.addEventListener("click", (ev) => {
      const card = btn.closest(".article-card");
      const titleText = card?.querySelector(".article-title")?.textContent?.trim() || `공지 #${btn.dataset.id}`;
      openDispatchModal(
        { type: "article", id: Number(btn.dataset.id), label: titleText },
        ev.currentTarget,
      );
    });
  });

  // Pagination
  const totalPages = Math.max(1, Math.ceil(data.total / data.page_size));
  const pag = document.getElementById("articles-pagination");
  pag.innerHTML = `
    <button class="btn btn-secondary btn-sm" id="pg-prev" ${data.page <= 1 ? "disabled" : ""}>이전</button>
    <span class="muted small">${data.page} / ${totalPages} 페이지 (총 ${data.total}건)</span>
    <button class="btn btn-secondary btn-sm" id="pg-next" ${data.page >= totalPages ? "disabled" : ""}>다음</button>
  `;
  document.getElementById("pg-prev")?.addEventListener("click", () => { state.articles.page--; loadArticles(); });
  document.getElementById("pg-next")?.addEventListener("click", () => { state.articles.page++; loadArticles(); });
}

// ---------- CVE Analyzer ----------
async function openCveDetail(cveId, refresh = false, { updateUrl = true } = {}) {
  const normalized = cveId.trim().toUpperCase();
  switchTab("cve", { updateUrl: false });
  if (updateUrl) {
    pushRoute(`/cve/${encodeURIComponent(normalized)}`);
  }
  document.title = `${normalized} — VulnWatch`;
  document.getElementById("cve-lookup-input").value = normalized;
  const container = document.getElementById("cve-detail-container");
  container.classList.remove("hidden");
  container.innerHTML = `<div class="card">🔍 <strong>${esc(normalized)}</strong> 정보를 NVD API · 국내 공지 · 자산 태그에서 분석하고 있습니다...</div>`;

  try {
    const d = await api(`/api/cve/${encodeURIComponent(normalized)}?refresh=${refresh ? "true" : "false"}`);
    state.currentCve = d;
    renderCveDetail(d);
    loadCveList();
  } catch (err) {
    container.innerHTML = `<div class="card error-box">⚠️ ${esc(err.message)}</div>`;
  }
}

function renderCveDetailImpactBody(d) {
  const groupsHtml = renderImpactGroupsHtml(d.asset_impact_groups, {
    showTriage: true,
    hideResolved: state.cveDetailHideResolved,
  });
  if (groupsHtml) return groupsHtml;
  return `<div class="muted small" style="padding:4px 0">모든 영향 자산이 조치 완료 상태입니다. ('조치완료 숨김'을 해제하면 전체 내역을 볼 수 있습니다.)</div>`;
}

function renderCveDetail(d) {
  const container = document.getElementById("cve-detail-container");
  const sev = (d.cvss_severity || "UNKNOWN").toUpperCase();
  const scoreTxt = typeof d.cvss_score === "number" ? `${d.cvss_score.toFixed(1)} ${sev}` : sev;
  const impactedCount = (d.affected_assets || []).length;
  const unresCount = d.unresolved_count ?? impactedCount;
  const resCount = d.resolved_count ?? 0;

  const assetHtml = (d.asset_impact_groups && d.asset_impact_groups.length)
    ? `<div class="ai-box" style="border-color: var(--accent)">
        <div class="card-header-row" style="margin-bottom:6px">
          <div class="ai-box-label" style="color: var(--accent); margin-bottom:0">
            🎯 영향 받는 내 자산 및 조치 권고 (${impactedCount}개 태그 · 미조치 ${unresCount} / 조치완료 ${resCount})
          </div>
          <div class="inline-actions">
            <label class="checkbox-inline">
              <input type="checkbox" id="cve-detail-hide-resolved" ${state.cveDetailHideResolved ? "checked" : ""} />
              <span>조치완료 숨김</span>
            </label>
            <button type="button" id="cve-open-triage-btn" class="btn btn-secondary btn-sm">🛠️ 조치 상태 일괄 관리</button>
          </div>
        </div>
        <div id="cve-detail-impact-body">${renderCveDetailImpactBody(d)}</div>
      </div>`
    : `<div class="inline-actions" style="justify-content:space-between">
        <div class="badge badge-ok">✅ 현재 등록된 rpm -qa 자산 태그에서 직접 영향이 감지되지 않았습니다.</div>
        <button type="button" id="cve-open-triage-btn" class="btn btn-secondary btn-sm">🛠️ 조치 상태 일괄 관리</button>
      </div>`;

  const productsHtml = (d.affected_products || []).slice(0, 16).map((p) => {
    const label = p.product_display || `${p.vendor ? p.vendor + "/" : ""}${p.product}`;
    const fixPart = p.fixed_version ? ` → 해결: ${p.fixed_version}` : "";
    return `<span class="badge badge-muted">${esc(label)} ${esc(p.range_label || "")}${esc(fixPart)}</span>`;
  }).join("") || `<span class="muted small">등록된 CPE / 공지 표 정보 없음</span>`;

  const relatedHtml = (d.related_articles || []).length
    ? d.related_articles.map((a) =>
        `<li><span class="badge badge-source">${esc(a.source_group)}</span> <a href="${esc(safeHttpUrl(a.link))}" target="_blank" rel="noopener noreferrer">${esc(a.title)}</a> <span class="muted small">(${esc(fmtDate(a.published_at))})</span></li>`
      ).join("")
    : `<li class="muted small">수집된 보호나라·KNVD·KISA 공지 중 일치 항목 없음</li>`;

  const refsHtml = (d.references || []).slice(0, 6).map((u) => {
    const safeRef = safeHttpUrl(u);
    return `<li><a href="${esc(safeRef)}" target="_blank" rel="noopener noreferrer">${esc(u)}</a></li>`;
  }).join("");

  container.innerHTML = `
    <div class="cve-detail-card">
      <div class="cve-hero">
        <div>
          <div class="inline-actions">
            <h2 style="margin:0">${esc(d.cve_id)}</h2>
            <span class="cvss-badge cvss-${esc(sev)}">CVSS ${esc(scoreTxt)}</span>
            <span class="badge badge-muted">${esc(d.source || "NVD")}</span>
            ${d.from_cache ? `<span class="badge badge-muted">캐시</span>` : ""}
          </div>
          <div class="muted small" style="margin-top:6px">
            ${d.cvss_vector ? `벡터: <code>${esc(d.cvss_vector)}</code> · ` : ""}
            ${d.cwe_ids ? `CWE: <code>${esc(d.cwe_ids)}</code> · ` : ""}
            게시일: ${esc(fmtDate(d.published_at))}
          </div>
        </div>
        <div class="inline-actions">
          <button id="cve-refresh-btn" class="btn btn-secondary btn-sm">⟳ 새로고침 · AI 재요약</button>
          <button id="cve-share-btn" class="btn btn-primary btn-sm">📤 봇 채널로 공유</button>
          <a class="btn btn-ghost btn-sm" href="${esc(safeHttpUrl(d.nvd_url))}" target="_blank" rel="noopener noreferrer">NVD 원문 ↗</a>
        </div>
      </div>

      ${assetHtml}

      <div class="ai-box">
        <div class="ai-box-label">🧠 한국어 요약</div>
        ${esc(d.ai_summary || d.description)}
      </div>

      <div>
        <div class="small muted" style="margin-bottom:6px"><strong>공식 설명 (원문)</strong></div>
        <p style="margin:0; font-size:0.88rem">${esc(d.description || "설명 없음")}</p>
      </div>

      <div>
        <div class="small muted" style="margin-bottom:6px"><strong>영향 제품 (CPE)</strong></div>
        <div class="chips-row">${productsHtml}</div>
      </div>

      <div class="split-grid">
        <div>
          <div class="small muted" style="margin-bottom:6px"><strong>📌 관련 보호나라 · KISA 국내 공지</strong></div>
          <ul style="margin:0; padding-left:18px; font-size:0.86rem">${relatedHtml}</ul>
        </div>
        <div>
          <div class="small muted" style="margin-bottom:6px"><strong>🔗 참고 링크</strong></div>
          <ul style="margin:0; padding-left:18px; font-size:0.84rem; word-break:break-all">${refsHtml || "<li class='muted'>없음</li>"}</ul>
        </div>
      </div>
    </div>
  `;

  document.getElementById("cve-refresh-btn")?.addEventListener("click", () => openCveDetail(d.cve_id, true));
  document.getElementById("cve-detail-hide-resolved")?.addEventListener("change", (ev) => {
    state.cveDetailHideResolved = Boolean(ev.target.checked);
    const bodyEl = document.getElementById("cve-detail-impact-body");
    if (bodyEl) bodyEl.innerHTML = renderCveDetailImpactBody(d);
  });
  document.getElementById("cve-open-triage-btn")?.addEventListener("click", (ev) => {
    openTriageModal([d.cve_id], ev.currentTarget);
  });
  document.getElementById("cve-share-btn")?.addEventListener("click", (ev) => {
    openDispatchModal({ type: "cve", cveId: d.cve_id, label: d.cve_id }, ev.currentTarget);
  });
}

const CVE_COLUMN_DEFS = [
  { key: "cve_id", label: "CVE 번호", defaultOn: true, locked: true },
  { key: "cvss", label: "CVSS", defaultOn: true },
  { key: "packages", label: "영향 패키지", defaultOn: true },
  { key: "assets", label: "영향 자산 태그", defaultOn: true },
  { key: "triage", label: "조치 상태", defaultOn: true },
  { key: "title", label: "최근 공지 제목", defaultOn: true },
  { key: "published", label: "게시일", defaultOn: false },
  { key: "summary", label: "요약 여부", defaultOn: false },
  { key: "articles", label: "국내 공지", defaultOn: false },
  { key: "actions", label: "작업", defaultOn: true },
];

function getVisibleCveColumns() {
  try {
    const saved = JSON.parse(localStorage.getItem("vw_cve_columns") || "null");
    if (Array.isArray(saved) && saved.length) {
      const set = new Set(saved);
      set.add("cve_id");
      return set;
    }
  } catch {}
  return new Set(CVE_COLUMN_DEFS.filter((c) => c.defaultOn).map((c) => c.key));
}

function saveVisibleCveColumns(colSet) {
  localStorage.setItem("vw_cve_columns", JSON.stringify(Array.from(colSet)));
}

function updateBulkTriageButton() {
  const btn = document.getElementById("cve-bulk-triage-btn");
  if (!btn) return;
  const count = state.selectedCveIds.size;
  btn.textContent = count > 0 ? `🛠️ 선택 CVE 일괄 조치 (${count})` : "🛠️ 선택 CVE 일괄 조치";
  btn.classList.toggle("hidden", count === 0);
}

function renderCveColumnPicker() {
  const menu = document.getElementById("cve-col-picker-menu");
  if (!menu) return;
  const visible = getVisibleCveColumns();
  menu.innerHTML = `<div class="col-picker-title">표시할 컬럼 선택</div>` + CVE_COLUMN_DEFS.map((col) => `
    <label class="checkbox-inline">
      <input type="checkbox" data-cve-col="${col.key}" ${visible.has(col.key) ? "checked" : ""} ${col.locked ? "disabled" : ""} />
      <span>${esc(col.label)}</span>
    </label>
  `).join("");
  menu.querySelectorAll("input[data-cve-col]").forEach((cb) => {
    cb.addEventListener("change", () => {
      const next = getVisibleCveColumns();
      if (cb.checked) next.add(cb.dataset.cveCol);
      else next.delete(cb.dataset.cveCol);
      next.add("cve_id");
      saveVisibleCveColumns(next);
      renderCveTable(state.cveItems);
    });
  });
}

function renderCvePagination() {
  const pag = document.getElementById("cve-pagination");
  if (!pag) return;
  const total = state.cveFilter.total || 0;
  const pageSize = state.cveFilter.page_size || 25;
  const totalPages = Math.max(1, Math.ceil(total / pageSize));
  const curPage = Math.min(state.cveFilter.page || 1, totalPages);
  if (!total) {
    pag.innerHTML = "";
    return;
  }
  pag.innerHTML = `
    <button type="button" class="btn btn-secondary btn-sm" id="cve-pg-prev" ${curPage <= 1 ? "disabled" : ""}>이전</button>
    <span class="muted small">${curPage} / ${totalPages} 페이지 (총 ${total}건)</span>
    <button type="button" class="btn btn-secondary btn-sm" id="cve-pg-next" ${curPage >= totalPages ? "disabled" : ""}>다음</button>
  `;
  document.getElementById("cve-pg-prev")?.addEventListener("click", () => {
    if (state.cveFilter.page > 1) {
      state.cveFilter.page -= 1;
      loadCveList();
    }
  });
  document.getElementById("cve-pg-next")?.addEventListener("click", () => {
    if (state.cveFilter.page < totalPages) {
      state.cveFilter.page += 1;
      loadCveList();
    }
  });
}

function renderCveTable(items) {
  const wrap = document.getElementById("cve-table-wrap");
  if (!items.length) {
    const emptyMsg = state.cveFilter.asset_tag
      ? `🎯 <strong>${esc(state.cveFilter.asset_tag)}</strong> 자산에 영향을 주는 CVE가 없습니다.`
      : `조건에 일치하는 CVE가 없습니다. 위 입력창에 특정 CVE 번호(예: <code>CVE-2024-3094</code>)를 직접 입력해 조회해 보세요.`;
    wrap.innerHTML = `<div class="empty-state">${emptyMsg}</div>`;
    updateBulkTriageButton();
    return;
  }

  const visible = getVisibleCveColumns();
  const cols = CVE_COLUMN_DEFS.filter((c) => visible.has(c.key));
  const allOnPageSelected = items.length > 0 && items.every((it) => state.selectedCveIds.has(it.cve_id));

  const renderCell = (it, key) => {
    switch (key) {
      case "cve_id":
        return `<td><a class="cve-chip" href="/cve/${encodeURIComponent(it.cve_id)}" data-cve="${esc(it.cve_id)}">${esc(it.cve_id)}</a></td>`;
      case "cvss": {
        const cls = it.cvss_severity === "CRITICAL" || it.cvss_severity === "HIGH" ? "urgent" : (it.cvss_severity === "MEDIUM" ? "warn" : "muted");
        const txt = `${it.cvss_score != null ? esc(it.cvss_score.toFixed(1)) + " " : ""}${esc(it.cvss_severity)}`;
        return `<td><span class="badge badge-${cls}">${txt}</span></td>`;
      }
      case "packages": {
        const pkgs = it.affected_packages || [];
        return `<td><div class="chips-row">${pkgs.length ? pkgs.map((p) => `<span class="badge badge-source">${esc(p)}</span>`).join("") : `<span class="muted">-</span>`}</div></td>`;
      }
      case "assets": {
        const tags = it.affected_tags || [];
        return `<td><div class="chips-row">${tags.length ? tags.map((t) => `<span class="badge badge-asset">🎯 ${esc(t)}</span>`).join("") : `<span class="muted">-</span>`}</div></td>`;
      }
      case "triage": {
        const totalTags = (it.affected_tags || []).length;
        const badge = renderTriageBadge(it.triage_status || (totalTags ? "open" : "none"));
        const countMeta = totalTags
          ? `<span class="muted small" style="margin-left:4px">${it.unresolved_count ?? 0}/${totalTags} 미조치</span>`
          : "";
        return `<td><div class="inline-actions">${badge}${countMeta}</div></td>`;
      }
      case "title":
        return `<td>${esc(it.latest_title)}</td>`;
      case "published":
        return `<td class="small muted" style="white-space:nowrap">${esc(fmtDate(it.latest_published_at))}</td>`;
      case "summary":
        return `<td><span class="badge ${it.has_summary ? "badge-ok" : "badge-muted"}">${it.has_summary ? "요약됨" : "미요약"}</span></td>`;
      case "articles":
        return `<td style="white-space:nowrap">${it.article_count}건</td>`;
      case "actions":
        return `<td><div class="inline-actions"><a class="btn btn-secondary btn-sm btn-open-cve" href="/cve/${encodeURIComponent(it.cve_id)}" data-cve="${esc(it.cve_id)}">요약 보기</a><button type="button" class="btn btn-secondary btn-sm btn-triage-cve" data-cve="${esc(it.cve_id)}">조치</button></div></td>`;
      default:
        return `<td>-</td>`;
    }
  };

  wrap.innerHTML = `
    <table>
      <thead>
        <tr>
          <th style="width:36px"><input type="checkbox" id="cve-select-all-chk" aria-label="현재 페이지 CVE 전체 선택" ${allOnPageSelected ? "checked" : ""} /></th>
          ${cols.map((c) => `<th>${esc(c.label)}</th>`).join("")}
        </tr>
      </thead>
      <tbody>
        ${items.map((it) => `
          <tr>
            <td><input type="checkbox" class="cve-row-select" data-cve="${esc(it.cve_id)}" aria-label="${esc(it.cve_id)} 선택" ${state.selectedCveIds.has(it.cve_id) ? "checked" : ""} /></td>
            ${cols.map((c) => renderCell(it, c.key)).join("")}
          </tr>
        `).join("")}
      </tbody>
    </table>
  `;
  wrap.querySelectorAll(".cve-chip, .btn-open-cve").forEach((link) => {
    link.addEventListener("click", (e) => {
      if (!isPlainLeftClick(e)) return;
      e.preventDefault();
      openCveDetail(link.dataset.cve);
    });
  });
  wrap.querySelectorAll(".btn-triage-cve").forEach((btn) => {
    btn.addEventListener("click", (ev) => {
      openTriageModal([btn.dataset.cve], ev.currentTarget);
    });
  });
  wrap.querySelector("#cve-select-all-chk")?.addEventListener("change", (ev) => {
    const checked = Boolean(ev.target.checked);
    items.forEach((it) => {
      if (checked) state.selectedCveIds.add(it.cve_id);
      else state.selectedCveIds.delete(it.cve_id);
    });
    wrap.querySelectorAll(".cve-row-select").forEach((cb) => { cb.checked = checked; });
    updateBulkTriageButton();
  });
  wrap.querySelectorAll(".cve-row-select").forEach((cb) => {
    cb.addEventListener("change", () => {
      if (cb.checked) state.selectedCveIds.add(cb.dataset.cve);
      else state.selectedCveIds.delete(cb.dataset.cve);
      const selectAll = wrap.querySelector("#cve-select-all-chk");
      if (selectAll) {
        selectAll.checked = items.length > 0 && items.every((it) => state.selectedCveIds.has(it.cve_id));
      }
      updateBulkTriageButton();
    });
  });
  updateBulkTriageButton();
}

async function loadCveList() {
  const search = document.getElementById("cve-list-search")?.value.trim() || "";
  const pageSize = state.cveFilter.page_size || 25;
  const page = Math.max(1, state.cveFilter.page || 1);
  const offset = (page - 1) * pageSize;

  const p = new URLSearchParams({
    limit: String(pageSize),
    offset: String(offset),
    sort: state.cveFilter.sort || "latest",
  });
  if (search) p.set("search", search);
  if (state.cveFilter.asset_tag) p.set("asset_tag", state.cveFilter.asset_tag);
  if (state.cveFilter.asset_impacted_only) p.set("asset_impacted_only", "true");
  if (state.cveFilter.severity) p.set("severity", state.cveFilter.severity);
  if (state.cveFilter.triage) p.set("triage", state.cveFilter.triage);
  if (state.cveFilter.hide_resolved) p.set("hide_resolved", "true");

  const { data: items, headers } = await apiWithHeaders(`/api/cve?${p.toString()}`);
  const totalHeader = headers.get("X-Total-Count");
  const total = totalHeader !== null ? Number(totalHeader) : items.length;
  state.cveFilter.total = Number.isFinite(total) ? total : items.length;
  state.cveItems = items;
  renderCveTable(items);
  renderCvePagination();
}

let cveBatchPollTimer = null;

async function startCveBatch(mode, options = {}) {
  const endpoint = mode === "cvss" ? "/api/cve/batch/cvss" : "/api/cve/batch/summarize";
  const label = mode === "cvss" ? "CVSS 일괄 조회" : "요약 일괄 생성";
  const payload = {
    force: Boolean(options.force),
    limit: options.limit || 200,
    cve_ids: options.cve_ids || null,
    date_from: options.date_from || "",
    date_to: options.date_to || "",
  };
  try {
    const st = await api(endpoint, { method: "POST", body: JSON.stringify(payload) });
    if (st.total === 0) {
      showToast(`${label}할 대상 CVE가 없습니다 (조건에 맞는 항목 없음 또는 이미 완료됨).`, "ok");
      return;
    }
    showToast(`${label} 시작: 총 ${st.total}건 처리 중...`, "info");
    renderCveBatchBanner(st);
    scheduleCveBatchPoll();
  } catch (err) {
    showToast(err.message, "error");
  }
}

function renderCveBatchBanner(st) {
  const pct = st.total > 0 ? Math.min(100, Math.round((st.processed / st.total) * 100)) : 0;
  const modeLabel = st.mode === "cvss" ? "⚡ CVSS · 영향표 일괄 조회" : "🧠 요약 일괄 새로고침";

  for (const id of ["cve-batch-cvss-btn", "cve-batch-summary-btn", "admin-batch-cvss-btn", "admin-batch-summary-btn"]) {
    const btn = document.getElementById(id);
    if (btn) btn.disabled = Boolean(st.running);
  }

  const pairs = [
    ["cve-batch-banner", "cve-batch-text", "cve-batch-bar", "cve-batch-cancel-btn"],
    ["admin-cve-batch-banner", "admin-cve-batch-text", "admin-cve-batch-bar", "admin-cve-batch-cancel-btn"],
  ];

  for (const [bannerId, textId, barId, cancelId] of pairs) {
    const banner = document.getElementById(bannerId);
    const textEl = document.getElementById(textId);
    const barEl = document.getElementById(barId);
    const cancelBtn = document.getElementById(cancelId);
    if (!banner || !textEl || !barEl || !cancelBtn) continue;

    if (st.running) {
      banner.classList.remove("hidden");
      cancelBtn.classList.remove("hidden");
      textEl.textContent = `${modeLabel} 진행 중: ${st.processed} / ${st.total}건 (${pct}%) · 성공 ${st.succeeded} / 실패 ${st.failed}${st.current_cve ? ` · 현재: ${st.current_cve}` : ""}`;
      barEl.style.width = `${pct}%`;
    } else if (st.total > 0 && st.finished_at) {
      banner.classList.remove("hidden");
      cancelBtn.classList.add("hidden");
      textEl.textContent = `✅ ${modeLabel} 완료: ${st.processed} / ${st.total}건 (성공 ${st.succeeded} · 실패 ${st.failed})${st.last_error ? ` · 참고: ${st.last_error}` : ""}`;
      barEl.style.width = "100%";
    } else {
      banner.classList.add("hidden");
    }
  }
}

let adminPickerCves = [];

async function loadAdminCvePicker() {
  try {
    adminPickerCves = await api("/api/cve?limit=300");
    renderAdminCvePickerList();
  } catch (err) {
    console.error(err);
  }
}

function buildClientSearchMatcher(rawQuery) {
  const q = String(rawQuery || "").trim();
  if (!q) return () => true;
  if (q.length >= 2 && q.startsWith("/") && q.endsWith("/")) {
    try {
      const re = new RegExp(q.slice(1, -1), "i");
      return (tokens = [], texts = []) =>
        tokens.some((t) => t && re.test(String(t))) || texts.some((txt) => txt && re.test(String(txt)));
    } catch {
      return () => false;
    }
  }
  if (q.includes("*") || q.includes("?")) {
    const escaped = q
      .toLowerCase()
      .replace(/[.+^${}()|[\]\\]/g, "\\$&")
      .replace(/\*/g, ".*")
      .replace(/\?/g, ".");
    const re = new RegExp(`^${escaped}$`, "i");
    return (tokens = [], texts = []) => {
      if (tokens.some((t) => t && re.test(String(t)))) return true;
      for (const txt of texts) {
        if (!txt) continue;
        const s = String(txt);
        if (re.test(s)) return true;
        if (s.split(/[\s,;:()[\]<>"'|/]+/).some((w) => w && re.test(w))) return true;
      }
      return false;
    };
  }
  const low = q.toLowerCase();
  return (tokens = [], texts = []) =>
    tokens.some((t) => t && String(t).toLowerCase().includes(low)) ||
    texts.some((txt) => txt && String(txt).toLowerCase().includes(low));
}

function renderAdminCvePickerList() {
  const wrap = document.getElementById("admin-cve-picker-list");
  if (!wrap) return;
  const rawQ = (document.getElementById("admin-cve-picker-search")?.value || "").trim();
  const matcher = buildClientSearchMatcher(rawQ);
  const checkedSet = new Set(
    Array.from(wrap.querySelectorAll('input[name="admin-cve-pick"]:checked')).map((el) => el.value)
  );
  const filtered = adminPickerCves.filter((it) =>
    matcher(
      [it.cve_id, ...(it.affected_tags || []), ...(it.affected_packages || [])],
      [it.latest_title || ""],
    )
  );
  if (!filtered.length) {
    wrap.innerHTML = `<span class="muted small">표시할 CVE가 없습니다.</span>`;
    return;
  }
  wrap.innerHTML = filtered.slice(0, 150).map((it) => {
    const pkgs = (it.affected_packages || []).slice(0, 2).join(", ");
    const dateStr = fmtDateOnly(it.latest_published_at);
    return `
      <label class="checkbox-inline">
        <input type="checkbox" name="admin-cve-pick" value="${esc(it.cve_id)}" ${checkedSet.has(it.cve_id) ? "checked" : ""} />
        <span><code>${esc(it.cve_id)}</code> ${pkgs ? `[${esc(pkgs)}] ` : ""}<span class="muted small">${esc(dateStr)}</span></span>
      </label>
    `;
  }).join("");
}

function runAdminCveBatch(mode) {
  const scope = document.getElementById("admin-cve-scope")?.value || "all";
  const force = document.getElementById("admin-cve-force")?.checked ?? true;
  if (scope === "date_range") {
    const dateFrom = document.getElementById("admin-cve-from")?.value || "";
    const dateTo = document.getElementById("admin-cve-to")?.value || "";
    if (!dateFrom && !dateTo) {
      showToast("시작일 또는 종료일을 하나 이상 선택해 주세요.", "error");
      return;
    }
    startCveBatch(mode, { force, limit: 500, date_from: dateFrom, date_to: dateTo });
    return;
  }
  if (scope === "selected") {
    const picked = Array.from(document.querySelectorAll('input[name="admin-cve-pick"]:checked')).map((el) => el.value);
    const manualRaw = document.getElementById("admin-cve-manual")?.value || "";
    const manual = manualRaw.split(/[\s,;]+/).map((s) => s.trim()).filter(Boolean);
    const unique = Array.from(new Set([...picked, ...manual]));
    if (!unique.length) {
      showToast("재조회할 CVE를 선택하거나 직접 입력해 주세요.", "error");
      return;
    }
    startCveBatch(mode, { force, limit: 500, cve_ids: unique });
    return;
  }
  startCveBatch(mode, { force, limit: 500 });
}

function scheduleCveBatchPoll() {
  if (cveBatchPollTimer) clearTimeout(cveBatchPollTimer);
  cveBatchPollTimer = setTimeout(() => pollCveBatchStatus(true), 1500);
}

async function pollCveBatchStatus(refreshTable = true) {
  try {
    const st = await api("/api/cve/batch/status");
    renderCveBatchBanner(st);
    if (refreshTable && state.tab === "cve") {
      await Promise.all([loadCveList(), loadStats()]);
    }
    if (st.running) {
      scheduleCveBatchPoll();
    } else if (cveBatchPollTimer) {
      clearTimeout(cveBatchPollTimer);
      cveBatchPollTimer = null;
    }
  } catch (err) {
    console.error(err);
  }
}

// ---------- Assets (rpm -qa) ----------
async function loadAssetProfiles() {
  const profiles = await api("/api/assets");
  state.assetProfiles = profiles;

  // Refresh dashboard & CVE asset tag dropdowns
  const sel = document.getElementById("asset-tag-filter");
  const curDashVal = state.articles.asset_impacted_only ? "__ANY__" : (state.articles.asset_tag || sel.value);
  sel.innerHTML = `<option value="">모든 자산 태그</option><option value="__ANY__">🎯 내 자산 영향 공지만</option>` +
    profiles.map((p) => `<option value="${esc(p.tag)}">🎯 ${esc(p.tag)} (${p.impacted_article_count}건)</option>`).join("");
  setSelectValueSafely(sel, curDashVal);

  const cveSel = document.getElementById("cve-asset-tag-filter");
  if (cveSel) {
    const curCveVal = state.cveFilter.asset_impacted_only ? "__ANY__" : (state.cveFilter.asset_tag || cveSel.value);
    cveSel.innerHTML = `<option value="">모든 자산 태그</option><option value="__ANY__">🎯 내 자산 영향 CVE만</option>` +
      profiles.map((p) => `<option value="${esc(p.tag)}">🎯 ${esc(p.tag)} (${p.impacted_cve_count ?? 0}건)</option>`).join("");
    setSelectValueSafely(cveSel, curCveVal);
  }

  const list = document.getElementById("asset-profiles-list");
  if (!profiles.length) {
    list.innerHTML = `<div class="empty-state">등록된 자산 태그가 없습니다. 왼쪽에서 <code>v4.0.1-ccvm</code> 같은 태그와 <code>rpm -qa</code> 결과를 등록해 보세요.</div>`;
    return;
  }

  list.innerHTML = profiles.map((p) => {
    const unres = p.unresolved_cve_count ?? 0;
    const res = p.resolved_cve_count ?? 0;
    return `
    <div class="asset-profile-card">
      <div class="card-header-row" style="margin:0">
        <div class="chips-row">
          <strong style="font-size:1rem">🎯 ${esc(p.tag)}</strong>
          ${p.enabled ? `<span class="badge badge-ok">활성</span>` : `<span class="badge badge-muted">비활성</span>`}
          <a class="badge badge-asset badge-clickable btn-view-impacted-cves" href="/cve?asset=${encodeURIComponent(p.tag)}" data-tag="${esc(p.tag)}" title="${esc(p.tag)} 영향 CVE 목록 바로 보기">영향 CVE ${p.impacted_cve_count ?? 0}건 →</a>
          <span class="badge ${unres > 0 ? "badge-triage-open" : "badge-muted"}">미조치 CVE ${unres}건</span>
          <span class="badge ${res > 0 ? "badge-ok" : "badge-muted"}">조치완료 ${res}건</span>
        </div>
        <div class="inline-actions">
          <button class="btn btn-secondary btn-sm btn-view-pkgs" data-id="${p.id}" data-tag="${esc(p.tag)}">패키지 (${p.package_count})</button>
          <a class="btn btn-secondary btn-sm" href="/api/assets/${p.id}/export?format=txt" download title="rpm -qa 원본 텍스트 내보내기">⬇ TXT</a>
          <a class="btn btn-secondary btn-sm" href="/api/assets/${p.id}/export?format=csv" download title="엑셀용 CSV 내보내기">⬇ CSV</a>
          <button type="button" class="btn btn-secondary btn-sm btn-edit-asset" data-id="${p.id}">수정</button>
          <button class="btn btn-secondary btn-sm btn-toggle-asset" data-id="${p.id}" data-enabled="${p.enabled ? "1" : "0"}">${p.enabled ? "비활성화" : "활성화"}</button>
          <button class="btn btn-danger-ghost btn-sm btn-del-asset" data-id="${p.id}">삭제</button>
        </div>
      </div>
      ${p.description ? `<div class="muted small">${esc(p.description)}</div>` : ""}
      <div class="muted small">업데이트: ${esc(fmtDate(p.updated_at))}</div>
    </div>
  `;
  }).join("");

  list.querySelectorAll(".btn-view-impacted-cves").forEach((link) => {
    link.addEventListener("click", (e) => {
      if (!isPlainLeftClick(e)) return;
      e.preventDefault();
      jumpToAssetCves(link.dataset.tag);
    });
  });
  list.querySelectorAll(".btn-view-pkgs").forEach((b) => {
    b.addEventListener("click", () => openAssetPackages(Number(b.dataset.id), b.dataset.tag));
  });
  list.querySelectorAll(".btn-edit-asset").forEach((b) => {
    b.addEventListener("click", (ev) => {
      const prof = state.assetProfiles.find((x) => x.id === Number(b.dataset.id));
      if (prof) openAssetEditModal(prof, ev.currentTarget);
    });
  });
  list.querySelectorAll(".btn-toggle-asset").forEach((b) => {
    b.addEventListener("click", async () => {
      await api(`/api/assets/${b.dataset.id}`, {
        method: "PUT",
        body: JSON.stringify({ enabled: b.dataset.enabled !== "1" }),
      });
      showToast("자산 태그 상태가 변경되고 공지가 재스캔되었습니다.", "ok");
      await loadAssetProfiles();
      loadStats();
    });
  });
  list.querySelectorAll(".btn-del-asset").forEach((b) => {
    b.addEventListener("click", async () => {
      if (!confirm("이 자산 태그와 패키지 목록을 삭제할까요?")) return;
      await api(`/api/assets/${b.dataset.id}`, { method: "DELETE" });
      showToast("자산 태그가 삭제되었습니다.", "ok");
      document.getElementById("asset-packages-card").classList.add("hidden");
      await loadAssetProfiles();
      loadStats();
    });
  });
}

function openAssetEditModal(prof, triggerEl = null) {
  document.getElementById("asset-edit-id").value = prof.id;
  document.getElementById("asset-edit-tag").value = prof.tag || "";
  document.getElementById("asset-edit-desc").value = prof.description || "";
  document.getElementById("asset-edit-enabled").checked = Boolean(prof.enabled);
  openModal("asset-edit-modal", triggerEl);
}

async function openAssetPackages(profileId, tag) {
  state.selectedAssetProfile = { id: profileId, tag };
  const card = document.getElementById("asset-packages-card");
  card.classList.remove("hidden");
  document.getElementById("asset-packages-title").textContent = `🎯 ${tag} — 등록된 패키지 목록`;
  document.getElementById("asset-export-txt-btn").href = `/api/assets/${profileId}/export?format=txt`;
  document.getElementById("asset-export-csv-btn").href = `/api/assets/${profileId}/export?format=csv`;
  await loadSelectedAssetPackages();
}

async function loadSelectedAssetPackages() {
  if (!state.selectedAssetProfile) return;
  const q = document.getElementById("asset-pkg-search").value.trim();
  const pkgs = await api(`/api/assets/${state.selectedAssetProfile.id}/packages?search=${encodeURIComponent(q)}`);
  document.getElementById("asset-packages-sub").textContent = `표시 중: ${pkgs.length}개 패키지`;
  const wrap = document.getElementById("asset-packages-table");
  if (!pkgs.length) {
    wrap.innerHTML = `<div class="empty-state">일치하는 패키지가 없습니다.</div>`;
    return;
  }
  wrap.innerHTML = `
    <table>
      <thead><tr><th>정규화 제품명</th><th>패키지명</th><th>버전</th><th>매칭 키워드</th><th>원본 라인</th></tr></thead>
      <tbody>
        ${pkgs.map((p) => `
          <tr>
            <td><strong>${esc(p.normalized_product)}</strong></td>
            <td>${esc(p.package_name)}</td>
            <td><code>${esc(p.version || "-")}</code></td>
            <td>${(p.search_terms || []).map((t) => `<span class="badge badge-muted">${esc(t)}</span>`).join(" ") || "<span class='muted small'>제외됨</span>"}</td>
            <td class="muted small"><code>${esc(p.raw_line)}</code></td>
          </tr>
        `).join("")}
      </tbody>
    </table>
  `;
}

// ---------- RSS Feeds ----------
async function loadFeeds() {
  const feeds = await api("/api/feeds");
  state.feeds = feeds;
  const wrap = document.getElementById("feeds-table-wrap");
  wrap.innerHTML = `
    <table>
      <thead>
        <tr>
          <th>상태</th>
          <th>출처 그룹</th>
          <th>피드명</th>
          <th>수집 건수</th>
          <th>최근 동기화</th>
          <th>작업</th>
        </tr>
      </thead>
      <tbody>
        ${feeds.map((f) => `
          <tr>
            <td>
              <span class="badge ${f.enabled ? "badge-ok" : "badge-muted"}">${f.enabled ? "ON" : "OFF"}</span>
              ${f.last_status === "error" ? `<span class="badge badge-urgent" title="${esc(f.last_error)}">오류</span>` : ""}
            </td>
            <td><span class="badge badge-source">${esc(f.source_group)}</span></td>
            <td>
              <div><strong>${esc(f.name)}</strong></div>
              <div class="muted small" style="word-break:break-all">${esc(safeHttpUrl(f.url))}</div>
              ${f.last_error ? `<div class="small" style="color:var(--danger)">${esc(f.last_error.slice(0, 120))}</div>` : ""}
            </td>
            <td>${f.article_count}건</td>
            <td class="small muted">${esc(fmtDate(f.last_fetched_at))}</td>
            <td>
              <div class="inline-actions">
                <button class="btn btn-secondary btn-sm btn-sync-feed" data-id="${f.id}">수집</button>
                <button type="button" class="btn btn-secondary btn-sm btn-edit-feed" data-id="${f.id}">수정</button>
                <button class="btn btn-secondary btn-sm btn-toggle-feed" data-id="${f.id}" data-enabled="${f.enabled ? "1" : "0"}">${f.enabled ? "끄기" : "켜기"}</button>
                <button class="btn btn-danger-ghost btn-sm btn-del-feed" data-id="${f.id}">삭제</button>
              </div>
            </td>
          </tr>
        `).join("")}
      </tbody>
    </table>
  `;
  wrap.querySelectorAll(".btn-sync-feed").forEach((b) => {
    b.addEventListener("click", async () => {
      b.disabled = true;
      b.textContent = "수집 중...";
      try {
        const res = await api(`/api/feeds/${b.dataset.id}/sync`, { method: "POST" });
        if (res.status === "ok") {
          showToast(`${res.feed_name}: 신규 ${res.new_articles}건 수집 (발송 ${res.dispatched}건)`, "ok");
        } else {
          showToast(`${res.feed_name} 오류: ${res.error}`, "error");
        }
        await loadFeeds();
        loadStats();
      } catch (err) {
        showToast(err.message, "error");
      } finally {
        b.disabled = false;
        b.textContent = "수집";
      }
    });
  });
  wrap.querySelectorAll(".btn-edit-feed").forEach((b) => {
    b.addEventListener("click", (ev) => {
      const feed = state.feeds.find((x) => x.id === Number(b.dataset.id));
      if (feed) openFeedModal(feed, ev.currentTarget);
    });
  });
  wrap.querySelectorAll(".btn-toggle-feed").forEach((b) => {
    b.addEventListener("click", async () => {
      await api(`/api/feeds/${b.dataset.id}`, {
        method: "PUT",
        body: JSON.stringify({ enabled: b.dataset.enabled !== "1" }),
      });
      await loadFeeds();
      loadStats();
    });
  });
  wrap.querySelectorAll(".btn-del-feed").forEach((b) => {
    b.addEventListener("click", async () => {
      if (!confirm("이 RSS 피드와 수집된 항목을 삭제할까요?")) return;
      await api(`/api/feeds/${b.dataset.id}`, { method: "DELETE" });
      showToast("피드가 삭제되었습니다.", "ok");
      await loadFeeds();
      loadStats();
    });
  });
}

function openFeedModal(feed = null, triggerEl = null) {
  document.getElementById("feed-modal-title").textContent = feed ? "📡 RSS 피드 수정" : "📡 사용자 정의 RSS 피드 추가";
  document.getElementById("feed-id").value = feed ? feed.id : "";
  document.getElementById("feed-name").value = feed ? feed.name : "";
  document.getElementById("feed-group").value = feed ? (feed.source_group || "사용자 정의") : "사용자 정의";
  document.getElementById("feed-url").value = feed ? (feed.url || "") : "";
  document.getElementById("feed-enabled").checked = feed ? Boolean(feed.enabled) : true;
  document.getElementById("feed-submit-btn").textContent = feed ? "피드 수정" : "피드 추가";
  openModal("feed-modal", triggerEl);
}

// ---------- Channels ----------
const PLATFORM_LABELS = { telegram: "✈️ Telegram", discord: "🎮 Discord", synology: "💬 Synology Chat" };

async function loadChannels() {
  const channels = await api("/api/channels");
  state.channels = channels;
  const grid = document.getElementById("channels-grid");
  if (!channels.length) {
    grid.innerHTML = `<div class="empty-state" style="grid-column:1/-1">등록된 봇 알림 채널이 없습니다. <strong>+ 알림 채널 추가</strong> 버튼을 눌러 Telegram, Discord, Synology Chat 채널을 설정하세요.</div>`;
    return;
  }
  grid.innerHTML = channels.map((c) => {
    const eff = c.effective_delivery_policy || state.deliveryDefaults[c.platform] || {};
    const delaySummary = `간격 ${eff.send_interval_sec ?? "-"}초 · 재발송 ${eff.retry_delay_sec ?? "-"}초×${eff.max_retries ?? 0}회`;
    return `
    <div class="channel-card">
      <div class="card-header-row" style="margin:0">
        <div>
          <span class="badge badge-source">${PLATFORM_LABELS[c.platform] || esc(c.platform)}</span>
          <strong style="margin-left:6px">${esc(c.name)}</strong>
        </div>
        <span class="badge ${c.enabled ? "badge-ok" : "badge-muted"}">${c.enabled ? "활성" : "비활성"}</span>
      </div>
      <div class="small muted">
        ${c.platform === "telegram" ? `Chat ID: <code>${esc(c.config.chat_id || "-")}</code> · 폴링: ${c.config.enable_polling ? "ON" : "OFF"}` : ""}
        ${c.platform === "discord" ? `Webhook: <code>${esc(c.config.webhook_url || "미설정")}</code> · 양방향 봇: ${c.config.enable_bot ? "ON" : "OFF"}` : ""}
        ${c.platform === "synology" ? `Webhook: <code>${esc(c.config.webhook_url || "미설정")}</code> · SSL검증: ${c.config.verify_ssl ? "ON" : "OFF"}` : ""}
      </div>
      <div class="chips-row">
        <span class="badge ${eff.uses_override ? "badge-accent" : "badge-muted"}">⏳ ${esc(delaySummary)}${eff.uses_override ? " (개별)" : ""}</span>
        ${c.notify_urgent_only ? `<span class="badge badge-urgent">긴급만</span>` : ""}
        ${c.notify_asset_only ? `<span class="badge badge-asset">내 자산 영향만</span>` : ""}
        ${(c.asset_tags || []).map((t) => `<span class="badge badge-asset">🎯 ${esc(t)}</span>`).join("")}
        ${c.include_keywords ? `<span class="badge badge-muted">포함: ${esc(c.include_keywords)}</span>` : ""}
        ${c.exclude_keywords ? `<span class="badge badge-muted">제외: ${esc(c.exclude_keywords)}</span>` : ""}
      </div>
      <div class="inline-actions">
        <button class="btn btn-primary btn-sm btn-test-ch" data-id="${c.id}">테스트 발송</button>
        <button class="btn btn-secondary btn-sm btn-edit-ch" data-id="${c.id}">수정</button>
        <button class="btn btn-danger-ghost btn-sm btn-del-ch" data-id="${c.id}">삭제</button>
      </div>
    </div>
  `;
  }).join("");
  if (state.tab === "settings") {
    renderAdminChannelDeliveryTable();
  }

  grid.querySelectorAll(".btn-test-ch").forEach((b) => {
    b.addEventListener("click", async () => {
      b.disabled = true;
      b.textContent = "발송 중...";
      try {
        const res = await api(`/api/channels/${b.dataset.id}/test`, { method: "POST" });
        if (res.status === "sent") {
          showToast(`${res.channel_name} 테스트 메시지 발송 성공!`, "ok");
        } else {
          showToast(`테스트 실패: ${res.error}`, "error");
        }
        loadStats();
      } catch (err) {
        showToast(err.message, "error");
      } finally {
        b.disabled = false;
        b.textContent = "테스트 발송";
      }
    });
  });
  grid.querySelectorAll(".btn-edit-ch").forEach((b) => {
    b.addEventListener("click", (ev) => {
      const ch = state.channels.find((x) => x.id === Number(b.dataset.id));
      if (ch) openChannelModal(ch, ev.currentTarget);
    });
  });
  grid.querySelectorAll(".btn-del-ch").forEach((b) => {
    b.addEventListener("click", async () => {
      if (!confirm("이 알림 채널을 삭제할까요?")) return;
      await api(`/api/channels/${b.dataset.id}`, { method: "DELETE" });
      showToast("채널이 삭제되었습니다.", "ok");
      await loadChannels();
      loadStats();
    });
  });
}

function updateChannelModalDelayPlaceholders(platform) {
  const def = state.deliveryDefaults[platform] || { send_interval_sec: 1.0, retry_delay_sec: 2.0, max_retries: 2 };
  const intEl = document.getElementById("ch-send-interval");
  const retEl = document.getElementById("ch-retry-delay");
  const maxEl = document.getElementById("ch-max-retries");
  if (intEl) intEl.placeholder = `기본 ${def.send_interval_sec}초`;
  if (retEl) retEl.placeholder = `기본 ${def.retry_delay_sec}초`;
  if (maxEl) maxEl.placeholder = `기본 ${def.max_retries}회`;
}

function togglePlatformFields(platform) {
  document.querySelectorAll(".platform-fields").forEach((el) => el.classList.add("hidden"));
  document.getElementById(`ch-fields-${platform}`)?.classList.remove("hidden");
  updateChannelModalDelayPlaceholders(platform);
}

function openChannelModal(ch = null, triggerEl = null) {
  document.getElementById("channel-modal-title").textContent = ch ? "🤖 알림 채널 수정" : "🤖 알림 채널 추가";
  document.getElementById("ch-id").value = ch ? ch.id : "";
  document.getElementById("ch-platform").value = ch ? ch.platform : "telegram";
  document.getElementById("ch-name").value = ch ? ch.name : "";
  document.getElementById("ch-enabled").checked = ch ? ch.enabled : true;
  document.getElementById("ch-urgent-only").checked = ch ? ch.notify_urgent_only : false;
  document.getElementById("ch-asset-only").checked = ch ? ch.notify_asset_only : false;
  document.getElementById("ch-include").value = ch ? ch.include_keywords : "";
  document.getElementById("ch-exclude").value = ch ? ch.exclude_keywords : "";

  const cfg = ch?.config || {};
  document.getElementById("ch-tg-token").value = ch?.platform === "telegram" ? (cfg.bot_token || "") : "";
  document.getElementById("ch-tg-chatid").value = ch?.platform === "telegram" ? (cfg.chat_id || "") : "";
  document.getElementById("ch-tg-polling").checked = ch?.platform === "telegram" ? (cfg.enable_polling !== false) : true;

  document.getElementById("ch-dc-webhook").value = ch?.platform === "discord" ? (cfg.webhook_url || "") : "";
  document.getElementById("ch-dc-bottoken").value = ch?.platform === "discord" ? (cfg.bot_token || "") : "";
  document.getElementById("ch-dc-enablebot").checked = ch?.platform === "discord" ? Boolean(cfg.enable_bot) : false;

  document.getElementById("ch-syno-webhook").value = ch?.platform === "synology" ? (cfg.webhook_url || "") : "";
  document.getElementById("ch-syno-outtoken").value = ch?.platform === "synology" ? (cfg.outgoing_token || "") : "";
  document.getElementById("ch-syno-verifyssl").checked = ch?.platform === "synology" ? Boolean(cfg.verify_ssl) : false;

  const dp = ch?.delivery_policy || {};
  document.getElementById("ch-send-interval").value = dp.send_interval_sec ?? "";
  document.getElementById("ch-retry-delay").value = dp.retry_delay_sec ?? "";
  document.getElementById("ch-max-retries").value = dp.max_retries ?? "";

  // Populate asset tags & feeds pickers
  const selTags = new Set(ch?.asset_tags || []);
  const tagPicker = document.getElementById("ch-asset-tags-picker");
  tagPicker.innerHTML = state.assetProfiles.length
    ? state.assetProfiles.map((p) => `<label class="checkbox-inline"><input type="checkbox" name="ch-asset-tag" value="${esc(p.tag)}" ${selTags.has(p.tag) ? "checked" : ""}/><span>${esc(p.tag)}</span></label>`).join("")
    : `<span class="muted small">등록된 자산 태그 없음</span>`;

  const selFeeds = new Set(ch?.feed_ids || []);
  const feedPicker = document.getElementById("ch-feeds-picker");
  feedPicker.innerHTML = state.feeds.map((f) =>
    `<label class="checkbox-inline"><input type="checkbox" name="ch-feed-id" value="${f.id}" ${selFeeds.has(f.id) ? "checked" : ""}/><span>${esc(f.name)}</span></label>`
  ).join("");

  togglePlatformFields(document.getElementById("ch-platform").value);
  openModal("channel-modal", triggerEl);
}

// ---------- Bot Users Whitelist & Approval Queue ----------
const BOT_STATUS_META = {
  pending: { label: "승인 대기", cls: "badge-warn" },
  approved: { label: "승인됨", cls: "badge-ok" },
  blocked: { label: "차단됨", cls: "badge-urgent" },
};

function updateBotUserNavBadge(pendingCount) {
  const badge = document.getElementById("nav-badge-bot-users");
  if (!badge) return;
  const count = Number(pendingCount || 0);
  badge.textContent = String(count);
  badge.classList.toggle("hidden", count <= 0);
}

function updateBotUserCountsUI(counts) {
  const c = counts || { pending: 0, approved: 0, blocked: 0, total: 0 };
  const setTxt = (id, val) => {
    const el = document.getElementById(id);
    if (el) el.textContent = `(${val})`;
  };
  setTxt("bot-cnt-all", c.total ?? 0);
  setTxt("bot-cnt-pending", c.pending ?? 0);
  setTxt("bot-cnt-approved", c.approved ?? 0);
  setTxt("bot-cnt-blocked", c.blocked ?? 0);
  updateBotUserNavBadge(c.pending ?? 0);
}

function renderBotUsersTable() {
  const wrap = document.getElementById("bot-users-table-wrap");
  if (!wrap) return;
  const items = state.botUsers.items || [];
  if (!items.length) {
    wrap.innerHTML = `<div class="empty-state" style="padding:20px 14px">조건에 해당하는 봇 명령어 사용자가 없습니다. 미등록 사용자가 봇에 명령어를 보내면 자동으로 <strong>승인 대기</strong> 목록에 등록됩니다.</div>`;
    return;
  }

  wrap.innerHTML = `
    <table>
      <thead>
        <tr>
          <th>플랫폼</th>
          <th>사용자 ID</th>
          <th>사용자명 / 표시 이름</th>
          <th>최근 명령어 · 채널</th>
          <th>시도 · 최근 접속</th>
          <th>상태</th>
          <th>메모</th>
          <th>작업</th>
        </tr>
      </thead>
      <tbody>
        ${items.map((u) => {
          const st = BOT_STATUS_META[u.status] || { label: u.status, cls: "badge-muted" };
          const nameParts = [u.username ? `@${u.username}` : "", u.display_name || ""].filter(Boolean).join(" / ");
          return `
            <tr data-bot-user-id="${u.id}">
              <td><span class="badge badge-source">${PLATFORM_LABELS[u.platform] || esc(u.platform)}</span></td>
              <td><code>${esc(u.user_id)}</code></td>
              <td class="small">${nameParts ? esc(nameParts) : `<span class="muted">-</span>`}</td>
              <td class="small">
                ${u.last_command ? `<code>${esc(u.last_command)}</code>` : `<span class="muted">-</span>`}
                ${u.last_channel_ref ? `<div class="muted small">${esc(u.last_channel_ref)}</div>` : ""}
              </td>
              <td class="small muted">
                <div>${u.attempt_count ?? 0}회</div>
                <div>${esc(fmtDate(u.last_seen_at))}</div>
              </td>
              <td><span class="badge ${st.cls}">${esc(st.label)}</span></td>
              <td class="small">${u.note ? esc(u.note) : `<span class="muted">-</span>`}</td>
              <td>
                <div class="inline-actions">
                  ${u.status !== "approved" ? `<button type="button" class="btn btn-primary btn-sm btn-bot-approve" data-id="${u.id}">승인</button>` : ""}
                  ${u.status !== "blocked" ? `<button type="button" class="btn btn-secondary btn-sm btn-bot-block" data-id="${u.id}">차단</button>` : ""}
                  <button type="button" class="btn btn-secondary btn-sm btn-bot-note" data-id="${u.id}" data-note="${esc(u.note || "")}">메모</button>
                  <button type="button" class="btn btn-danger-ghost btn-sm btn-bot-del" data-id="${u.id}" data-uid="${esc(u.user_id)}">삭제</button>
                </div>
              </td>
            </tr>
          `;
        }).join("")}
      </tbody>
    </table>
  `;

  wrap.querySelectorAll(".btn-bot-approve").forEach((btn) => {
    btn.addEventListener("click", async () => {
      btn.disabled = true;
      try {
        await api(`/api/bot-users/${btn.dataset.id}`, {
          method: "PATCH",
          body: JSON.stringify({ status: "approved" }),
        });
        showToast("봇 사용자를 승인했습니다. 즉시 명령어 실행이 허용됩니다.", "ok");
        await loadBotUsers();
      } catch (err) {
        showToast(err.message, "error");
        btn.disabled = false;
      }
    });
  });

  wrap.querySelectorAll(".btn-bot-block").forEach((btn) => {
    btn.addEventListener("click", async () => {
      btn.disabled = true;
      try {
        await api(`/api/bot-users/${btn.dataset.id}`, {
          method: "PATCH",
          body: JSON.stringify({ status: "blocked" }),
        });
        showToast("봇 사용자를 차단했습니다.", "ok");
        await loadBotUsers();
      } catch (err) {
        showToast(err.message, "error");
        btn.disabled = false;
      }
    });
  });

  wrap.querySelectorAll(".btn-bot-note").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const nextNote = prompt("관리자 메모를 입력하세요:", btn.dataset.note || "");
      if (nextNote === null) return;
      try {
        await api(`/api/bot-users/${btn.dataset.id}`, {
          method: "PATCH",
          body: JSON.stringify({ note: nextNote }),
        });
        showToast("메모가 저장되었습니다.", "ok");
        await loadBotUsers();
      } catch (err) {
        showToast(err.message, "error");
      }
    });
  });

  wrap.querySelectorAll(".btn-bot-del").forEach((btn) => {
    btn.addEventListener("click", async () => {
      if (!confirm(`봇 사용자 '${btn.dataset.uid || btn.dataset.id}'를 목록에서 삭제할까요?`)) return;
      try {
        await api(`/api/bot-users/${btn.dataset.id}`, { method: "DELETE" });
        showToast("봇 사용자가 삭제되었습니다.", "ok");
        await loadBotUsers();
      } catch (err) {
        showToast(err.message, "error");
      }
    });
  });
}

async function loadBotUsers() {
  try {
    const p = new URLSearchParams();
    if (state.botUsers.statusFilter) p.set("status", state.botUsers.statusFilter);
    if (state.botUsers.platformFilter) p.set("platform", state.botUsers.platformFilter);
    const qs = p.toString();
    const res = await api(`/api/bot-users${qs ? `?${qs}` : ""}`);
    state.botUsers.items = res.items || [];
    state.botUsers.counts = res.counts || { pending: 0, approved: 0, blocked: 0, total: 0 };
    updateBotUserCountsUI(state.botUsers.counts);
    renderBotUsersTable();
  } catch (err) {
    console.error("loadBotUsers error:", err);
  }
}

// ---------- Unified Logs Center ----------
const LOG_TAB_META = {
  delivery: {
    title: "📨 알림 발송 이력 & 오류 로그",
    desc: "각 메신저 채널로 전송된 성공/실패 기록을 확인하고 실패 항목을 재전송합니다.",
    endpoint: "/api/logs",
    clearLabel: "모든 발송 이력 로그",
    statusOptions: [
      { value: "", label: "전체 상태" },
      { value: "sent", label: "성공" },
      { value: "failed", label: "실패" },
    ],
    secondaryParam: "platform",
    secondaryOptions: [
      { value: "", label: "전체 플랫폼" },
      { value: "telegram", label: "Telegram" },
      { value: "discord", label: "Discord" },
      { value: "synology", label: "Synology Chat" },
    ],
    searchPlaceholder: "채널명, 공지 제목, 오류 검색...",
  },
  sync: {
    title: "🔄 RSS 동기화 · 수집 로그",
    desc: "자동 스케줄러 및 수동 RSS 수집의 피드별 실행 결과, 신규 공지 수, 소요 시간을 추적합니다.",
    endpoint: "/api/logs/sync",
    clearLabel: "모든 동기화·수집 로그",
    statusOptions: [
      { value: "", label: "전체 상태" },
      { value: "ok", label: "성공" },
      { value: "error", label: "오류" },
    ],
    secondaryParam: "trigger_type",
    secondaryOptions: [
      { value: "", label: "전체 실행 유형" },
      { value: "scheduled", label: "자동 스케줄" },
      { value: "manual_all", label: "수동 전체 수집" },
      { value: "manual_single", label: "수동 개별 수집" },
    ],
    searchPlaceholder: "피드명, 출처, 실행자, 오류 검색...",
  },
  auth: {
    title: "🔐 로그인 · 인증 보안 로그",
    desc: "관리자 로그인 성공/실패, 최초 설정, 로그아웃, 비밀번호 변경 시 접속 IP와 User-Agent를 기록합니다.",
    endpoint: "/api/logs/auth",
    clearLabel: "모든 로그인·인증 로그",
    statusOptions: [
      { value: "", label: "전체 상태" },
      { value: "success", label: "성공" },
      { value: "failed", label: "실패" },
    ],
    secondaryParam: "event_type",
    secondaryOptions: [
      { value: "", label: "전체 이벤트" },
      { value: "login", label: "로그인" },
      { value: "logout", label: "로그아웃" },
      { value: "logout_all", label: "모든 기기 로그아웃" },
      { value: "setup", label: "초기 계정 설정" },
      { value: "change_password", label: "비밀번호 변경" },
    ],
    searchPlaceholder: "계정명, IP, 상세 사유 검색...",
  },
  audit: {
    title: "🧾 감사 로그 (Audit Trail)",
    desc: "피드, 자산 태그, 봇 채널, 시스템·AI 설정, DB 백업/복원 등 주요 변경 이력을 추적합니다.",
    endpoint: "/api/logs/audit",
    clearLabel: "모든 감사(Audit) 로그",
    statusOptions: [
      { value: "", label: "전체 결과" },
      { value: "success", label: "성공" },
      { value: "failed", label: "실패" },
    ],
    secondaryParam: "resource_type",
    secondaryOptions: [
      { value: "", label: "전체 리소스" },
      { value: "feed", label: "RSS 피드" },
      { value: "asset", label: "자산 태그" },
      { value: "channel", label: "봇 채널" },
      { value: "settings", label: "시스템 설정" },
      { value: "article", label: "공지" },
      { value: "cve", label: "CVE" },
      { value: "database", label: "데이터베이스" },
      { value: "logs", label: "로그" },
    ],
    searchPlaceholder: "수행자, 액션, 대상명, IP 검색...",
  },
  bot_commands: {
    title: "🤖 봇 명령어 · 웹훅 수신 로그",
    desc: "Synology Chat(!명령어), Telegram(/명령어), Discord(!명령어)로 수신된 명령어와 토큰 거부 이력을 확인합니다.",
    endpoint: "/api/logs/bot-commands",
    clearLabel: "모든 봇 명령어 로그",
    statusOptions: [
      { value: "", label: "전체 상태" },
      { value: "ok", label: "정상 응답" },
      { value: "rejected", label: "인증 거부" },
      { value: "error", label: "오류" },
    ],
    secondaryParam: "platform",
    secondaryOptions: [
      { value: "", label: "전체 플랫폼" },
      { value: "synology", label: "Synology Chat" },
      { value: "telegram", label: "Telegram" },
      { value: "discord", label: "Discord" },
    ],
    searchPlaceholder: "명령어, 입력 텍스트, 사용자, 채널 검색...",
  },
};

function populateLogFilters(tabKey) {
  const meta = LOG_TAB_META[tabKey] || LOG_TAB_META.delivery;
  const statusEl = document.getElementById("log-status-filter");
  const secEl = document.getElementById("log-secondary-filter");
  const searchEl = document.getElementById("log-search-input");
  if (statusEl) {
    statusEl.innerHTML = meta.statusOptions.map((o) => `<option value="${esc(o.value)}">${esc(o.label)}</option>`).join("");
  }
  if (secEl) {
    secEl.innerHTML = meta.secondaryOptions.map((o) => `<option value="${esc(o.value)}">${esc(o.label)}</option>`).join("");
  }
  if (searchEl) {
    searchEl.value = "";
    searchEl.placeholder = meta.searchPlaceholder;
  }
  const titleEl = document.getElementById("log-section-title");
  const descEl = document.getElementById("log-section-desc");
  if (titleEl) titleEl.textContent = meta.title;
  if (descEl) descEl.textContent = meta.desc;

  const csvBtn = document.getElementById("export-logs-csv-btn");
  const jsonBtn = document.getElementById("export-logs-json-btn");
  if (csvBtn) csvBtn.href = `/api/logs/export?category=${encodeURIComponent(tabKey)}&format=csv`;
  if (jsonBtn) jsonBtn.href = `/api/logs/export?category=${encodeURIComponent(tabKey)}&format=json`;
}

function selectLogSubTab(tabKey, { updateUrl = true } = {}) {
  const key = LOG_TAB_META[tabKey] ? tabKey : "delivery";
  state.logTab = key;
  document.querySelectorAll("#log-subtab-pills .pill, #log-summary-grid .log-kpi-card").forEach((el) => {
    el.classList.toggle("active", el.dataset.logTab === key);
  });
  populateLogFilters(key);
  if (updateUrl && state.tab === "logs") {
    pushRoute(key === "delivery" ? "/logs" : `/logs?type=${encodeURIComponent(key)}`, true);
  }
  loadLogs();
}

async function loadLogSummary() {
  try {
    const s = await api("/api/logs/summary");
    const setText = (id, text) => {
      const el = document.getElementById(id);
      if (el) el.textContent = text;
    };
    setText("log-kpi-delivery", s.delivery.total);
    setText("log-kpi-delivery-sub", `실패 ${s.delivery.issues}건`);
    setText("log-kpi-sync", s.sync.total);
    setText("log-kpi-sync-sub", `오류 ${s.sync.issues}건`);
    setText("log-kpi-auth", s.auth.total);
    setText("log-kpi-auth-sub", `실패 ${s.auth.issues}건`);
    setText("log-kpi-audit", s.audit.total);
    setText("log-kpi-audit-sub", `실패 ${s.audit.issues}건`);
    setText("log-kpi-bot", s.bot_commands.total);
    setText("log-kpi-bot-sub", `거부/오류 ${s.bot_commands.issues}건`);
  } catch {
    // Non-fatal summary failure
  }
}

function formatTriggerLabel(t) {
  if (t === "scheduled") return "자동 스케줄";
  if (t === "manual_all") return "수동 전체";
  if (t === "manual_single") return "수동 개별";
  return t || "-";
}

function formatAuthEventLabel(ev) {
  if (ev === "login") return "로그인";
  if (ev === "logout") return "로그아웃";
  if (ev === "logout_all") return "모든 기기 로그아웃";
  if (ev === "setup") return "초기 설정";
  if (ev === "change_password") return "비밀번호 변경";
  return ev || "-";
}

function formatAuditDetails(details) {
  if (!details || typeof details !== "object" || !Object.keys(details).length) return "-";
  const raw = JSON.stringify(details);
  const clipped = raw.length > 220 ? raw.slice(0, 219) + "…" : raw;
  return `<code class="log-detail-code">${esc(clipped)}</code>`;
}

async function loadLogs() {
  const key = state.logTab || "delivery";
  const meta = LOG_TAB_META[key] || LOG_TAB_META.delivery;
  const statusF = document.getElementById("log-status-filter")?.value || "";
  const secF = document.getElementById("log-secondary-filter")?.value || "";
  const searchF = (document.getElementById("log-search-input")?.value || "").trim();

  const p = new URLSearchParams();
  if (statusF) p.set("status", statusF);
  if (secF) p.set(meta.secondaryParam, secF);
  if (searchF) p.set("search", searchF);

  const [logs] = await Promise.all([api(`${meta.endpoint}?${p.toString()}`), loadLogSummary()]);
  const wrap = document.getElementById("logs-table-wrap");
  if (!logs.length) {
    wrap.innerHTML = `<div class="empty-state">조건에 해당하는 로그가 없습니다.</div>`;
    return;
  }

  if (key === "delivery") {
    wrap.innerHTML = `
      <table>
        <thead><tr><th>시각</th><th>상태</th><th>플랫폼 · 채널</th><th>대상 공지</th><th>오류 메시지</th><th>작업</th></tr></thead>
        <tbody>
          ${logs.map((l) => `
            <tr>
              <td class="small muted">${esc(fmtDate(l.sent_at))}</td>
              <td><span class="badge ${l.status === "sent" ? "badge-ok" : "badge-urgent"}">${l.status === "sent" ? "성공" : "실패"}</span></td>
              <td>${esc(l.platform)} · <strong>${esc(l.channel_name)}</strong></td>
              <td>${esc(l.target_title)}</td>
              <td class="small" style="color:var(--danger)">${esc(l.error_message || "-")}</td>
              <td>${l.status === "failed" && l.article_id ? `<button class="btn btn-secondary btn-sm btn-retry-log" data-id="${l.id}">재전송</button>` : "-"}</td>
            </tr>
          `).join("")}
        </tbody>
      </table>
    `;
    wrap.querySelectorAll(".btn-retry-log").forEach((b) => {
      b.addEventListener("click", async () => {
        b.disabled = true;
        try {
          const res = await api(`/api/logs/${b.dataset.id}/retry`, { method: "POST" });
          showToast(res.status === "sent" ? "재전송 성공!" : `재전송 실패: ${res.error}`, res.status === "sent" ? "ok" : "error");
          await loadLogs();
          loadStats();
        } catch (err) {
          showToast(err.message, "error");
        }
      });
    });
    return;
  }

  if (key === "sync") {
    wrap.innerHTML = `
      <table>
        <thead><tr><th>시각</th><th>유형</th><th>상태</th><th>피드</th><th>수집 · 신규 · 발송</th><th>소요</th><th>실행자</th><th>오류</th></tr></thead>
        <tbody>
          ${logs.map((l) => `
            <tr>
              <td class="small muted">${esc(fmtDate(l.created_at))}</td>
              <td><span class="badge badge-info">${esc(formatTriggerLabel(l.trigger_type))}</span></td>
              <td><span class="badge ${l.status === "ok" ? "badge-ok" : "badge-urgent"}">${l.status === "ok" ? "성공" : "오류"}</span></td>
              <td><span class="muted small">[${esc(l.source_group || "-")}]</span> <strong>${esc(l.feed_name)}</strong></td>
              <td class="small">조회 ${l.fetched_entries} · 신규 <strong>${l.new_articles}</strong> · CVE ${l.enriched_cves} · 발송 ${l.dispatched}${l.initial_sync_skipped ? ` <span class="muted">(초기 알림생략)</span>` : ""}</td>
              <td class="small muted">${l.duration_ms}ms</td>
              <td class="small">${esc(l.actor)}</td>
              <td class="small" style="color:var(--danger)">${esc(l.error_message || "-")}</td>
            </tr>
          `).join("")}
        </tbody>
      </table>
    `;
    return;
  }

  if (key === "auth") {
    wrap.innerHTML = `
      <table>
        <thead><tr><th>시각</th><th>이벤트</th><th>결과</th><th>계정</th><th>클라이언트 IP</th><th>상세</th><th>User-Agent</th></tr></thead>
        <tbody>
          ${logs.map((l) => `
            <tr>
              <td class="small muted">${esc(fmtDate(l.created_at))}</td>
              <td><span class="badge badge-info">${esc(formatAuthEventLabel(l.event_type))}</span></td>
              <td><span class="badge ${l.status === "success" ? "badge-ok" : "badge-urgent"}">${l.status === "success" ? "성공" : "실패"}</span></td>
              <td><strong>${esc(l.username || "-")}</strong></td>
              <td class="small"><code>${esc(l.client_ip || "-")}</code></td>
              <td class="small">${esc(l.detail || "-")}</td>
              <td class="small muted" title="${esc(l.user_agent || "")}">${esc((l.user_agent || "-").slice(0, 52))}${(l.user_agent || "").length > 52 ? "…" : ""}</td>
            </tr>
          `).join("")}
        </tbody>
      </table>
    `;
    return;
  }

  if (key === "audit") {
    wrap.innerHTML = `
      <table>
        <thead><tr><th>시각</th><th>수행자</th><th>액션</th><th>대상</th><th>결과</th><th>IP</th><th>변경 상세</th></tr></thead>
        <tbody>
          ${logs.map((l) => `
            <tr>
              <td class="small muted">${esc(fmtDate(l.created_at))}</td>
              <td><strong>${esc(l.actor)}</strong></td>
              <td><code>${esc(l.action)}</code></td>
              <td class="small"><span class="badge badge-info">${esc(l.resource_type)}</span> ${esc(l.resource_name || l.resource_id || "-")}</td>
              <td><span class="badge ${l.status === "success" ? "badge-ok" : "badge-urgent"}">${l.status === "success" ? "성공" : "실패"}</span></td>
              <td class="small"><code>${esc(l.client_ip || "-")}</code></td>
              <td>${formatAuditDetails(l.details)}</td>
            </tr>
          `).join("")}
        </tbody>
      </table>
    `;
    return;
  }

  // bot_commands
  wrap.innerHTML = `
    <table>
      <thead><tr><th>시각</th><th>플랫폼 · 채널</th><th>상태</th><th>사용자</th><th>명령어 / 입력</th><th>소요 · IP</th><th>응답 / 오류</th></tr></thead>
      <tbody>
        ${logs.map((l) => {
          const stCls = l.status === "ok" ? "badge-ok" : (l.status === "rejected" ? "badge-warn" : "badge-urgent");
          const stLabel = l.status === "ok" ? "정상" : (l.status === "rejected" ? "거부" : "오류");
          return `
            <tr>
              <td class="small muted">${esc(fmtDate(l.created_at))}</td>
              <td class="small"><strong>${esc(l.platform)}</strong>${l.channel_ref ? ` · ${esc(l.channel_ref)}` : ""}</td>
              <td><span class="badge ${stCls}">${stLabel}</span></td>
              <td class="small">${esc(l.sender || "-")}</td>
              <td class="small"><code>${esc(l.command || "-")}</code> <span class="muted">${esc(l.raw_text || "")}</span></td>
              <td class="small muted">${l.duration_ms}ms${l.client_ip ? `<br/><code>${esc(l.client_ip)}</code>` : ""}</td>
              <td class="small">${l.error_message ? `<span style="color:var(--danger)">${esc(l.error_message)}</span>` : `<span class="muted">${esc((l.response_preview || "-").slice(0, 90))}${(l.response_preview || "").length > 90 ? "…" : ""}</span>`}</td>
            </tr>
          `;
        }).join("")}
      </tbody>
    </table>
  `;
}

// ---------- Settings ----------
function parseOptionalNumber(raw, isInt = false) {
  const s = String(raw ?? "").trim();
  if (!s) return null;
  const n = isInt ? parseInt(s, 10) : parseFloat(s);
  return Number.isFinite(n) ? n : null;
}

function populatePlatformDeliveryInputs(defaultsMap) {
  const defs = defaultsMap || state.deliveryDefaults;
  for (const plat of ["synology", "telegram", "discord"]) {
    const p = defs[plat];
    if (!p) continue;
    const iEl = document.getElementById(`deliv-def-${plat}-interval`);
    const rEl = document.getElementById(`deliv-def-${plat}-retry`);
    const mEl = document.getElementById(`deliv-def-${plat}-max`);
    if (iEl) iEl.value = p.send_interval_sec;
    if (rEl) rEl.value = p.retry_delay_sec;
    if (mEl) mEl.value = p.max_retries;
  }
}

function renderAdminChannelDeliveryTable() {
  const wrap = document.getElementById("admin-channel-delivery-wrap");
  if (!wrap) return;
  const channels = state.channels || [];
  if (!channels.length) {
    wrap.innerHTML = `<div class="empty-state" style="padding:20px 14px">등록된 알림 채널이 없습니다. <strong>🤖 봇 채널 설정</strong> 탭에서 채널을 먼저 추가해 주세요.</div>`;
    return;
  }
  wrap.innerHTML = `
    <table class="delivery-table">
      <thead>
        <tr>
          <th>채널</th>
          <th>적용 상태</th>
          <th>발송 간격 (초)</th>
          <th>재발송 지연 (초)</th>
          <th>최대 재시도 (회)</th>
          <th>작업</th>
        </tr>
      </thead>
      <tbody>
        ${channels.map((c) => {
          const def = state.deliveryDefaults[c.platform] || { send_interval_sec: 1.0, retry_delay_sec: 2.0, max_retries: 2 };
          const ov = c.delivery_policy || {};
          const eff = c.effective_delivery_policy || { ...def, uses_override: false };
          return `
            <tr data-channel-id="${c.id}">
              <td>
                <div>
                  <span class="badge badge-source">${PLATFORM_LABELS[c.platform] || esc(c.platform)}</span>
                  <strong style="margin-left:6px">${esc(c.name)}</strong>
                </div>
                <div class="muted small" style="margin-top:3px">현재 적용: 간격 ${eff.send_interval_sec}초 · 재발송 ${eff.retry_delay_sec}초 × ${eff.max_retries}회</div>
              </td>
              <td>
                <span class="badge ${eff.uses_override ? "badge-accent" : "badge-muted"}">${eff.uses_override ? "개별 설정" : "플랫폼 기본값"}</span>
              </td>
              <td>
                <input
                  type="number"
                  class="delivery-num-input ch-deliv-interval"
                  min="0" max="120" step="0.1"
                  placeholder="기본 ${def.send_interval_sec}"
                  value="${ov.send_interval_sec ?? ""}"
                />
              </td>
              <td>
                <input
                  type="number"
                  class="delivery-num-input ch-deliv-retry"
                  min="0.5" max="300" step="0.5"
                  placeholder="기본 ${def.retry_delay_sec}"
                  value="${ov.retry_delay_sec ?? ""}"
                />
              </td>
              <td>
                <input
                  type="number"
                  class="delivery-num-input ch-deliv-max"
                  min="0" max="10" step="1"
                  placeholder="기본 ${def.max_retries}"
                  value="${ov.max_retries ?? ""}"
                />
              </td>
              <td>
                <div class="inline-actions">
                  <button type="button" class="btn btn-primary btn-sm btn-save-ch-deliv" data-id="${c.id}">저장</button>
                  <button type="button" class="btn btn-ghost btn-sm btn-reset-ch-deliv" data-id="${c.id}" ${eff.uses_override ? "" : "disabled"}>기본값</button>
                </div>
              </td>
            </tr>
          `;
        }).join("")}
      </tbody>
    </table>
  `;

  wrap.querySelectorAll(".btn-save-ch-deliv").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const chId = Number(btn.dataset.id);
      const row = wrap.querySelector(`tr[data-channel-id="${chId}"]`);
      if (!row) return;
      const payload = {
        send_interval_sec: parseOptionalNumber(row.querySelector(".ch-deliv-interval")?.value, false),
        retry_delay_sec: parseOptionalNumber(row.querySelector(".ch-deliv-retry")?.value, false),
        max_retries: parseOptionalNumber(row.querySelector(".ch-deliv-max")?.value, true),
      };
      btn.disabled = true;
      try {
        await api(`/api/channels/${chId}/delivery-policy`, {
          method: "PATCH",
          body: JSON.stringify(payload),
        });
        showToast("채널별 발송 지연 설정이 저장되었습니다.", "ok");
        await loadChannels();
      } catch (err) {
        showToast(err.message, "error");
      } finally {
        btn.disabled = false;
      }
    });
  });

  wrap.querySelectorAll(".btn-reset-ch-deliv").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const chId = Number(btn.dataset.id);
      btn.disabled = true;
      try {
        await api(`/api/channels/${chId}/delivery-policy`, {
          method: "PATCH",
          body: JSON.stringify({ send_interval_sec: null, retry_delay_sec: null, max_retries: null }),
        });
        showToast("플랫폼 기본값으로 복원되었습니다.", "ok");
        await loadChannels();
      } catch (err) {
        showToast(err.message, "error");
      } finally {
        btn.disabled = false;
      }
    });
  });
}

async function loadSettings() {
  const [s] = await Promise.all([api("/api/settings"), loadChannels()]);
  document.getElementById("set-poll-interval").value = s.poll_interval_minutes;
  document.getElementById("set-urgent-keywords").value = s.urgent_keywords;
  const urgentReqEl = document.getElementById("set-urgent-require-asset");
  if (urgentReqEl) urgentReqEl.checked = s.urgent_require_asset_match !== false;
  document.getElementById("set-nvd-key").value = s.nvd_api_key || "";
  document.getElementById("set-skip-initial").checked = s.skip_initial_sync_notifications;
  document.getElementById("set-auto-cve-enrich").checked = s.auto_cve_enrich !== false;
  document.getElementById("set-auto-cve-max").value = s.auto_cve_max_per_article || 5;
  document.getElementById("set-ollama-enabled").checked = s.ollama_enabled;
  document.getElementById("set-ollama-url").value = s.ollama_base_url;
  document.getElementById("set-ollama-model").value = s.ollama_model;
  document.getElementById("set-ollama-auto-mode").value = s.ollama_auto_mode;
  document.getElementById("set-ollama-prompt").value = s.ollama_prompt;
  document.getElementById("set-auth-enabled").checked = s.auth_enabled;
  const wlEl = document.getElementById("bot-whitelist-enabled");
  if (wlEl) wlEl.checked = s.bot_whitelist_enabled !== false;
  state.botWhitelistEnabled = s.bot_whitelist_enabled !== false;

  const setVal = (id, val) => {
    const el = document.getElementById(id);
    if (el) el.value = val ?? "";
  };
  setVal("set-public-base-url", s.public_base_url || "");
  setVal("set-retention-ops", s.log_retention_days_ops ?? 90);
  setVal("set-retention-security", s.log_retention_days_security ?? 365);
  setVal("net-outbound-blocked", s.outbound_blocked_cidrs || "");
  setVal("net-outbound-allowed", s.outbound_allowed_cidrs || "");
  setVal("net-inbound-blocked", s.inbound_blocked_cidrs || "");
  setVal("net-trusted-proxies", s.trusted_proxy_cidrs || "");

  if (s.channel_delivery_defaults) {
    state.deliveryDefaults = s.channel_delivery_defaults;
    populatePlatformDeliveryInputs(s.channel_delivery_defaults);
  }
  renderAdminChannelDeliveryTable();
}

function jumpToAssetCves(tag) {
  state.cveFilter.asset_impacted_only = false;
  state.cveFilter.asset_tag = tag;
  state.cveFilter.page = 1;
  document.getElementById("cve-list-search").value = "";
  setSelectValueSafely(document.getElementById("cve-asset-tag-filter"), tag);
  document.getElementById("cve-detail-container").classList.add("hidden");
  switchTab("cve");
}

function jumpToAssetDashboard(tag) {
  state.articles.source_group = "";
  state.articles.search = "";
  state.articles.urgent_only = false;
  state.articles.asset_impacted_only = false;
  state.articles.asset_tag = tag;
  state.articles.page = 1;

  document.querySelectorAll("#source-filter-pills .pill").forEach((x) => {
    x.classList.toggle("active", x.dataset.source === "");
  });
  document.getElementById("urgent-only-toggle").checked = false;
  document.getElementById("article-search-input").value = "";
  setSelectValueSafely(document.getElementById("asset-tag-filter"), tag);

  switchTab("dashboard");
}

// ---------- Modal Focus Trap & Mobile Drawer ----------
function getModalFocusableElements(modalEl) {
  const selector = [
    'a[href]',
    'button:not([disabled])',
    'input:not([disabled]):not([type="hidden"])',
    'select:not([disabled])',
    'textarea:not([disabled])',
    '[tabindex]:not([tabindex="-1"])',
  ].join(",");
  return Array.from(modalEl.querySelectorAll(selector)).filter(
    (el) => !el.closest(".hidden") && el.offsetParent !== null,
  );
}

function openModal(modalId, openerEl = null) {
  const modalEl = document.getElementById(modalId);
  if (!modalEl) return;
  const opener = openerEl instanceof HTMLElement ? openerEl : (document.activeElement instanceof HTMLElement ? document.activeElement : null);
  state.modalStack = state.modalStack.filter((entry) => entry.modalId !== modalId);
  state.modalStack.push({ modalId, opener });
  modalEl.classList.remove("hidden");
  const focusables = getModalFocusableElements(modalEl);
  const firstInput = focusables.find((el) => !el.classList.contains("modal-close")) || focusables[0];
  if (firstInput) {
    requestAnimationFrame(() => firstInput.focus());
  }
}

function closeModal(modalId) {
  const modalEl = document.getElementById(modalId);
  if (!modalEl) return;
  modalEl.classList.add("hidden");
  const idx = state.modalStack.findIndex((entry) => entry.modalId === modalId);
  let opener = null;
  if (idx !== -1) {
    opener = state.modalStack[idx].opener;
    state.modalStack.splice(idx, 1);
  }
  if (opener && document.body.contains(opener) && opener.offsetParent !== null) {
    requestAnimationFrame(() => opener.focus());
  }
}

function closeTopModal() {
  if (state.modalStack.length > 0) {
    const top = state.modalStack[state.modalStack.length - 1];
    closeModal(top.modalId);
    return true;
  }
  const openModals = Array.from(document.querySelectorAll(".modal:not(.hidden)"));
  if (openModals.length > 0) {
    closeModal(openModals[openModals.length - 1].id);
    return true;
  }
  return false;
}

function isMobileViewport() {
  return window.matchMedia("(max-width: 900px)").matches;
}

function syncSidebarAria() {
  const shell = document.getElementById("app-shell");
  const sidebar = document.getElementById("app-sidebar");
  const backdrop = document.getElementById("sidebar-backdrop");
  const menuBtn = document.getElementById("mobile-menu-btn");
  if (!shell || !sidebar || !backdrop || !menuBtn) return;
  if (isMobileViewport()) {
    const open = sidebar.classList.contains("open");
    backdrop.classList.toggle("hidden", !open);
    menuBtn.setAttribute("aria-expanded", open ? "true" : "false");
  } else {
    backdrop.classList.add("hidden");
    const collapsed = shell.classList.contains("sidebar-collapsed");
    menuBtn.setAttribute("aria-expanded", collapsed ? "false" : "true");
  }
}

function setMobileDrawerOpen(open) {
  const sidebar = document.getElementById("app-sidebar");
  const backdrop = document.getElementById("sidebar-backdrop");
  const menuBtn = document.getElementById("mobile-menu-btn");
  if (!sidebar || !backdrop || !menuBtn) return;
  sidebar.classList.toggle("open", Boolean(open));
  backdrop.classList.toggle("hidden", !open);
  menuBtn.setAttribute("aria-expanded", open ? "true" : "false");
}

function toggleSidebarSlide() {
  if (isMobileViewport()) {
    const sidebar = document.getElementById("app-sidebar");
    const isOpen = sidebar?.classList.contains("open");
    setMobileDrawerOpen(!isOpen);
    return;
  }
  const shell = document.getElementById("app-shell");
  if (!shell) return;
  shell.classList.toggle("sidebar-collapsed");
  syncSidebarAria();
}

// ---------- Bulk Triage Modal ----------
const TRIAGE_MODE_LABELS = {
  auto: "자동",
  wildcard: "와일드카드",
  regex: "정규식",
  contains: "부분 포함",
};

function renderTriageTagList() {
  const wrap = document.getElementById("triage-tag-list");
  const metaEl = document.getElementById("triage-preview-meta");
  if (!wrap || !metaEl) return;

  const { cveIds, candidates, matchedTags, selectedTags, resolvedMode, error } = state.triageModal;
  if (error) {
    metaEl.textContent = `⚠️ ${error}`;
    metaEl.style.color = "var(--danger)";
  } else {
    metaEl.style.color = "";
    const modeTxt = TRIAGE_MODE_LABELS[resolvedMode] || resolvedMode;
    metaEl.textContent = `후보 ${candidates.length}개 중 일치 ${matchedTags.length}개 (${modeTxt}) · 선택 ${selectedTags.size}개`;
  }

  if (!candidates.length) {
    wrap.innerHTML = `<div class="muted small" style="padding:6px 4px">범위에 해당하는 자산 태그가 없습니다. '등록된 모든 자산 태그'로 전환해 확인해 보세요.</div>`;
    return;
  }

  const matchedSet = new Set(matchedTags);
  const singleCveTriage = cveIds.length === 1 && state.currentCve?.cve_id === cveIds[0]
    ? (state.currentCve.triage_by_tag || {})
    : (cveIds.length === 1
      ? (state.cveItems.find((it) => it.cve_id === cveIds[0])?.triage_by_tag || {})
      : {});

  wrap.innerHTML = candidates.map((tag) => {
    const isMatched = matchedSet.has(tag);
    const isChecked = selectedTags.has(tag);
    const curTriage = singleCveTriage[tag];
    const badgeHtml = curTriage ? renderTriageBadge(curTriage.status || "open", curTriage.note || "", curTriage.updated_by || "") : "";
    return `
      <div class="triage-tag-row">
        <label class="checkbox-inline" style="flex:1">
          <input type="checkbox" class="triage-tag-chk" value="${esc(tag)}" ${isChecked ? "checked" : ""} />
          <span><strong>${esc(tag)}</strong>${isMatched && state.triageModal.pattern ? ` <span class="badge badge-source">일치</span>` : ""}</span>
        </label>
        ${badgeHtml}
      </div>
    `;
  }).join("");

  wrap.querySelectorAll(".triage-tag-chk").forEach((cb) => {
    cb.addEventListener("change", () => {
      if (cb.checked) state.triageModal.selectedTags.add(cb.value);
      else state.triageModal.selectedTags.delete(cb.value);
      const countTxt = `후보 ${state.triageModal.candidates.length}개 중 일치 ${state.triageModal.matchedTags.length}개 (${TRIAGE_MODE_LABELS[state.triageModal.resolvedMode] || state.triageModal.resolvedMode}) · 선택 ${state.triageModal.selectedTags.size}개`;
      if (!state.triageModal.error) metaEl.textContent = countTxt;
    });
  });
}

async function previewTriageTags(selectMatched = true) {
  const scope = document.getElementById("triage-scope")?.value || "impacted_only";
  const mode = document.getElementById("triage-pattern-mode")?.value || "auto";
  const pattern = document.getElementById("triage-pattern-input")?.value || "";
  state.triageModal.scope = scope;
  state.triageModal.mode = mode;
  state.triageModal.pattern = pattern;

  try {
    const res = await api("/api/triage/preview-tags", {
      method: "POST",
      body: JSON.stringify({
        cve_ids: state.triageModal.cveIds,
        scope,
        mode,
        pattern,
      }),
    });
    state.triageModal.candidates = res.candidates || [];
    state.triageModal.matchedTags = res.matched_tags || [];
    state.triageModal.resolvedMode = res.resolved_mode || mode;
    state.triageModal.error = "";
    if (selectMatched) {
      state.triageModal.selectedTags = new Set(state.triageModal.matchedTags);
    }
  } catch (err) {
    state.triageModal.matchedTags = [];
    state.triageModal.error = err.message;
  }
  renderTriageTagList();
}

async function openTriageModal(cveIds, triggerEl = null) {
  const normalized = Array.from(new Set((cveIds || []).map((c) => String(c).trim().toUpperCase()).filter(Boolean)));
  if (!normalized.length) {
    showToast("조치 상태를 관리할 CVE를 선택해 주세요.", "error");
    return;
  }
  state.triageModal = {
    cveIds: normalized,
    scope: "impacted_only",
    mode: "auto",
    pattern: "",
    candidates: [],
    matchedTags: [],
    selectedTags: new Set(),
    resolvedMode: "auto",
    error: "",
  };
  const summaryEl = document.getElementById("triage-cve-summary");
  if (summaryEl) {
    const previewCves = normalized.slice(0, 5).join(", ") + (normalized.length > 5 ? ` 외 ${normalized.length - 5}건` : "");
    summaryEl.textContent = `대상 CVE (${normalized.length}건): ${previewCves}`;
  }
  document.getElementById("triage-scope").value = "impacted_only";
  document.getElementById("triage-pattern-mode").value = "auto";
  document.getElementById("triage-pattern-input").value = "";
  document.getElementById("triage-status-select").value = "patched";
  document.getElementById("triage-note-input").value = "";
  openModal("triage-modal", triggerEl);
  await previewTriageTags(true);
}

// ---------- Manual Dispatch Channel Picker Modal ----------
async function openDispatchModal(target, triggerEl = null) {
  state.dispatchModal = {
    type: target.type,
    id: target.id ?? null,
    cveId: target.cveId || "",
    label: target.label || "",
  };
  const summaryEl = document.getElementById("dispatch-target-summary");
  if (summaryEl) {
    summaryEl.textContent = target.type === "cve"
      ? `발송 대상 CVE 리포트: ${target.cveId}`
      : `발송 대상 보안 공지: ${target.label}`;
  }
  const listEl = document.getElementById("dispatch-channel-list");
  listEl.innerHTML = `<span class="muted small">채널 목록을 불러오는 중...</span>`;
  openModal("dispatch-modal", triggerEl);

  try {
    const channels = await api("/api/channels");
    state.channels = channels;
    if (!channels.length) {
      listEl.innerHTML = `<div class="muted small" style="padding:6px 4px">등록된 알림 채널이 없습니다. '봇 채널 설정' 탭에서 채널을 먼저 추가하세요.</div>`;
      return;
    }
    listEl.innerHTML = channels.map((c) => {
      const plat = PLATFORM_LABELS[c.platform] || esc(c.platform);
      const disabledAttr = c.enabled ? "" : "disabled";
      const checkedAttr = c.enabled ? "checked" : "";
      const rowCls = c.enabled ? "dispatch-channel-row" : "dispatch-channel-row is-disabled";
      const badge = c.enabled ? `<span class="badge badge-ok">활성</span>` : `<span class="badge badge-muted">(비활성)</span>`;
      return `
        <div class="${rowCls}">
          <label class="checkbox-inline" style="flex:1">
            <input type="checkbox" name="dispatch-channel-id" value="${c.id}" ${checkedAttr} ${disabledAttr} />
            <span><strong>${esc(c.name)}</strong> <span class="muted small">(${plat})</span></span>
          </label>
          ${badge}
        </div>
      `;
    }).join("");
  } catch (err) {
    listEl.innerHTML = `<div class="error-box">${esc(err.message)}</div>`;
  }
}

function on(id, event, handler) {
  document.getElementById(id)?.addEventListener(event, handler);
}

// ---------- Event Listeners ----------
function bindEvents() {
  on("theme-toggle", "click", toggleTheme);
  on("auth-form", "submit", handleAuthSubmit);
  on("logout-btn", "click", async () => {
    await fetch("/api/auth/logout", {
      method: "POST",
      credentials: "same-origin",
      headers: { "X-Requested-With": "VulnWatch" },
    });
    await checkAuthAndBoot();
  });

  document.querySelectorAll(".nav-item").forEach((el) => {
    el.addEventListener("click", (e) => {
      if (!isPlainLeftClick(e)) return;
      e.preventDefault();
      setMobileDrawerOpen(false);
      switchTab(el.dataset.tab);
    });
  });

  on("mobile-menu-btn", "click", toggleSidebarSlide);
  on("sidebar-backdrop", "click", () => setMobileDrawerOpen(false));
  window.addEventListener("resize", syncSidebarAria);

  // Topbar quick CVE & Sync all
  on("quick-cve-form", "submit", (e) => {
    e.preventDefault();
    const val = document.getElementById("quick-cve-input").value.trim();
    if (val) openCveDetail(val);
  });
  on("sync-all-btn", "click", async (e) => {
    const btn = e.currentTarget;
    btn.disabled = true;
    btn.textContent = "⟳ 수집 중...";
    try {
      const res = await api("/api/feeds/sync", { method: "POST" });
      showToast(`동기화 완료: ${res.synced_feeds}개 피드, 신규 ${res.new_articles}건 (알림 ${res.dispatched}건)`, "ok");
      await refreshAllCoreData();
      if (state.tab === "dashboard") await loadArticles();
      if (state.tab === "cve") await loadCveList();
      if (state.tab === "logs") await loadLogs();
    } catch (err) {
      showToast(err.message, "error");
    } finally {
      btn.disabled = false;
      btn.textContent = "⟳ 전체 RSS 수집";
    }
  });

  // Dashboard filters
  document.querySelectorAll("#source-filter-pills .pill").forEach((p) => {
    p.addEventListener("click", () => {
      document.querySelectorAll("#source-filter-pills .pill").forEach((x) => x.classList.remove("active"));
      p.classList.add("active");
      state.articles.source_group = p.dataset.source;
      state.articles.page = 1;
      loadArticles();
    });
  });
  on("asset-tag-filter", "change", (e) => {
    const v = e.target.value;
    state.articles.asset_impacted_only = v === "__ANY__";
    state.articles.asset_tag = v && v !== "__ANY__" ? v : "";
    state.articles.page = 1;
    pushRoute(state.articles.asset_tag ? `/?asset=${encodeURIComponent(state.articles.asset_tag)}` : "/", true);
    loadArticles();
  });
  on("urgent-only-toggle", "change", (e) => {
    state.articles.urgent_only = e.target.checked;
    state.articles.page = 1;
    loadArticles();
  });
  let searchTimer = null;
  on("article-search-input", "input", (e) => {
    clearTimeout(searchTimer);
    searchTimer = setTimeout(() => {
      state.articles.search = e.target.value.trim();
      state.articles.page = 1;
      loadArticles();
    }, 260);
  });

  // CVE tab
  on("cve-lookup-form", "submit", (e) => {
    e.preventDefault();
    const val = document.getElementById("cve-lookup-input").value.trim();
    if (val) openCveDetail(val);
  });
  let cveSearchTimer = null;
  on("cve-list-search", "input", () => {
    clearTimeout(cveSearchTimer);
    cveSearchTimer = setTimeout(() => {
      state.cveFilter.page = 1;
      loadCveList();
    }, 250);
  });
  on("cve-asset-tag-filter", "change", (e) => {
    const v = e.target.value;
    state.cveFilter.asset_impacted_only = v === "__ANY__";
    state.cveFilter.asset_tag = v && v !== "__ANY__" ? v : "";
    state.cveFilter.page = 1;
    const url = state.cveFilter.asset_tag
      ? `/cve?asset=${encodeURIComponent(state.cveFilter.asset_tag)}`
      : (state.cveFilter.asset_impacted_only ? "/cve?asset=__ANY__" : "/cve");
    pushRoute(url, true);
    loadCveList();
  });
  on("cve-severity-filter", "change", (e) => {
    state.cveFilter.severity = e.target.value || "";
    state.cveFilter.page = 1;
    loadCveList();
  });
  on("cve-triage-filter", "change", (e) => {
    state.cveFilter.triage = e.target.value || "";
    state.cveFilter.page = 1;
    loadCveList();
  });
  on("cve-sort-select", "change", (e) => {
    state.cveFilter.sort = e.target.value || "latest";
    state.cveFilter.page = 1;
    loadCveList();
  });
  on("cve-hide-resolved-toggle", "change", (e) => {
    state.cveFilter.hide_resolved = Boolean(e.target.checked);
    state.cveFilter.page = 1;
    loadCveList();
  });
  on("cve-bulk-triage-btn", "click", (e) => {
    openTriageModal(Array.from(state.selectedCveIds), e.currentTarget);
  });
  document.querySelectorAll("#cve-kpi-grid [data-cve-kpi]").forEach((cardBtn) => {
    cardBtn.addEventListener("click", () => {
      const kind = cardBtn.dataset.cveKpi;
      document.querySelectorAll("#cve-kpi-grid [data-cve-kpi]").forEach((b) => {
        b.classList.toggle("active", b === cardBtn && kind !== "all");
      });
      if (kind === "all") {
        state.cveFilter.asset_tag = "";
        state.cveFilter.asset_impacted_only = false;
        state.cveFilter.severity = "";
        state.cveFilter.triage = "";
        state.cveFilter.hide_resolved = false;
      } else if (kind === "critical") {
        state.cveFilter.severity = "CRITICAL";
        state.cveFilter.triage = "";
      } else if (kind === "unresolved") {
        state.cveFilter.asset_tag = "";
        state.cveFilter.asset_impacted_only = true;
        state.cveFilter.severity = "";
        state.cveFilter.triage = "unresolved";
        state.cveFilter.hide_resolved = false;
      } else if (kind === "resolved") {
        state.cveFilter.asset_tag = "";
        state.cveFilter.asset_impacted_only = true;
        state.cveFilter.severity = "";
        state.cveFilter.triage = "resolved";
        state.cveFilter.hide_resolved = false;
      }
      state.cveFilter.page = 1;
      setSelectValueSafely(
        document.getElementById("cve-asset-tag-filter"),
        state.cveFilter.asset_impacted_only ? "__ANY__" : state.cveFilter.asset_tag,
      );
      const sevSel = document.getElementById("cve-severity-filter");
      if (sevSel) sevSel.value = state.cveFilter.severity;
      const triSel = document.getElementById("cve-triage-filter");
      if (triSel) triSel.value = state.cveFilter.triage;
      const hideChk = document.getElementById("cve-hide-resolved-toggle");
      if (hideChk) hideChk.checked = state.cveFilter.hide_resolved;
      loadCveList();
    });
  });
  on("cve-batch-cvss-btn", "click", () => startCveBatch("cvss"));
  on("cve-batch-summary-btn", "click", () => startCveBatch("summarize"));
  on("cve-col-picker-btn", "click", (e) => {
    e.stopPropagation();
    const menu = document.getElementById("cve-col-picker-menu");
    if (!menu) return;
    renderCveColumnPicker();
    menu.classList.toggle("hidden");
  });
  document.addEventListener("click", (e) => {
    const menu = document.getElementById("cve-col-picker-menu");
    if (menu && !menu.classList.contains("hidden") && !e.target.closest(".col-picker-wrap")) {
      menu.classList.add("hidden");
    }
  });
  on("cve-batch-cancel-btn", "click", async () => {
    await api("/api/cve/batch/cancel", { method: "POST" });
    showToast("일괄 작업 중지를 요청했습니다.", "info");
    pollCveBatchStatus(true);
  });

  // Assets tab
  on("asset-rpm-file", "change", async (e) => {
    const file = e.target.files?.[0];
    if (!file) return;
    document.getElementById("asset-rpm-text").value = await file.text();
    showToast(`${file.name} 파일을 불러왔습니다.`, "ok");
  });
  on("preview-rpm-btn", "click", async () => {
    const txt = document.getElementById("asset-rpm-text").value;
    if (!txt.trim()) {
      showToast("먼저 rpm -qa 패키지 목록을 붙여넣어 주세요.", "error");
      return;
    }
    try {
      const res = await api("/api/assets/preview-rpm", { method: "POST", body: JSON.stringify({ rpm_text: txt }) });
      const box = document.getElementById("rpm-preview-box");
      box.classList.remove("hidden");
      box.innerHTML = `
        <div><strong>파싱 결과:</strong> 총 ${res.total_packages}개 패키지 중 추적 가능 제품 <strong>${res.trackable_products_count}개</strong></div>
        <div class="chips-row" style="margin-top:6px">
          ${res.sample_products.map((p) => `<span class="badge badge-source">${esc(p)}</span>`).join("")}
        </div>
      `;
    } catch (err) {
      showToast(err.message, "error");
    }
  });
  on("asset-create-form", "submit", async (e) => {
    e.preventDefault();
    try {
      const payload = {
        tag: document.getElementById("asset-tag-input").value.trim(),
        description: document.getElementById("asset-desc-input").value.trim(),
        rpm_text: document.getElementById("asset-rpm-text").value,
      };
      const res = await api("/api/assets", { method: "POST", body: JSON.stringify(payload) });
      showToast(`자산 태그 '${res.tag}' 저장 완료 (패키지 ${res.package_count}개)`, "ok");
      document.getElementById("asset-create-form").reset();
      document.getElementById("rpm-preview-box").classList.add("hidden");
      await loadAssetProfiles();
      loadStats();
    } catch (err) {
      showToast(err.message, "error");
    }
  });
  on("rescan-assets-btn", "click", async () => {
    const res = await api("/api/assets/rescan", { method: "POST" });
    showToast(`재스캔 완료: 전체 ${res.total_scanned}건 중 ${res.matched_articles}건에 자산 영향 매칭`, "ok");
    await loadAssetProfiles();
    loadStats();
  });
  on("open-asset-import-btn", "click", (e) => {
    document.getElementById("asset-import-form")?.reset();
    openModal("asset-import-modal", e.currentTarget);
  });
  on("asset-import-form", "submit", async (e) => {
    e.preventDefault();
    const fileInput = document.getElementById("asset-import-file");
    const file = fileInput?.files?.[0];
    if (!file) {
      showToast("자산 JSON 파일을 선택해 주세요.", "error");
      return;
    }
    const mode = document.getElementById("asset-import-mode")?.value || "merge";
    if (mode === "replace" && !confirm("기존 자산 태그를 모두 삭제하고 업로드한 JSON 파일로 교체할까요?")) {
      return;
    }
    const fd = new FormData();
    fd.append("file", file);
    fd.append("mode", mode);
    try {
      const res = await apiUpload("/api/assets/import/all", fd);
      closeModal("asset-import-modal");
      showToast(`자산 가져오기 완료: 태그 ${res.imported_profiles}개, 패키지 ${res.imported_packages}개 복원`, "ok");
      await loadAssetProfiles();
      loadStats();
    } catch (err) {
      showToast(err.message, "error");
    }
  });
  let assetPkgSearchTimer = null;
  on("asset-pkg-search", "input", () => {
    clearTimeout(assetPkgSearchTimer);
    assetPkgSearchTimer = setTimeout(() => loadSelectedAssetPackages(), 250);
  });
  on("asset-close-pkg-btn", "click", () => {
    document.getElementById("asset-packages-card").classList.add("hidden");
  });
  on("asset-reimport-btn", "click", (e) => {
    if (!state.selectedAssetProfile) return;
    document.getElementById("reimport-profile-id").value = state.selectedAssetProfile.id;
    document.getElementById("reimport-modal-title").textContent = `🎯 ${state.selectedAssetProfile.tag} — rpm -qa 목록 갱신`;
    document.getElementById("reimport-rpm-text").value = "";
    openModal("reimport-modal", e.currentTarget);
  });
  on("reimport-form", "submit", async (e) => {
    e.preventDefault();
    const pid = document.getElementById("reimport-profile-id").value;
    try {
      const res = await api(`/api/assets/${pid}/import-rpm`, {
        method: "POST",
        body: JSON.stringify({
          rpm_text: document.getElementById("reimport-rpm-text").value,
          replace_existing: document.getElementById("reimport-replace").checked,
        }),
      });
      showToast(`${res.tag} 갱신 완료 (${res.package_count}개 패키지)`, "ok");
      closeModal("reimport-modal");
      await loadAssetProfiles();
      await loadSelectedAssetPackages();
      loadStats();
    } catch (err) {
      showToast(err.message, "error");
    }
  });

  on("asset-edit-form", "submit", async (e) => {
    e.preventDefault();
    const pid = document.getElementById("asset-edit-id").value;
    const tag = document.getElementById("asset-edit-tag").value.trim();
    const description = document.getElementById("asset-edit-desc").value.trim();
    const enabled = document.getElementById("asset-edit-enabled").checked;
    if (!tag) {
      showToast("자산 태그명을 입력해 주세요.", "error");
      return;
    }
    try {
      const updated = await api(`/api/assets/${pid}`, {
        method: "PUT",
        body: JSON.stringify({ tag, description, enabled }),
      });
      closeModal("asset-edit-modal");
      showToast(`자산 태그 '${updated.tag}' 수정 및 공지 재스캔 완료`, "ok");
      if (state.selectedAssetProfile && state.selectedAssetProfile.id === Number(pid)) {
        state.selectedAssetProfile.tag = updated.tag;
        document.getElementById("asset-packages-title").textContent = `🎯 ${updated.tag} — 등록된 패키지 목록`;
      }
      await Promise.all([loadAssetProfiles(), loadChannels()]);
      loadStats();
      if (state.tab === "cve") loadCveList();
    } catch (err) {
      showToast(err.message, "error");
    }
  });

  // Feeds modal
  on("open-add-feed-btn", "click", (e) => {
    openFeedModal(null, e.currentTarget);
  });
  on("feed-form", "submit", async (e) => {
    e.preventDefault();
    const feedId = document.getElementById("feed-id").value.trim();
    const payload = {
      name: document.getElementById("feed-name").value.trim(),
      source_group: document.getElementById("feed-group").value.trim() || "사용자 정의",
      url: document.getElementById("feed-url").value.trim(),
      enabled: document.getElementById("feed-enabled").checked,
    };
    try {
      await api(feedId ? `/api/feeds/${feedId}` : "/api/feeds", {
        method: feedId ? "PUT" : "POST",
        body: JSON.stringify(payload),
      });
      closeModal("feed-modal");
      showToast(feedId ? "RSS 피드가 수정되었습니다." : "새 RSS 피드가 추가되었습니다.", "ok");
      await loadFeeds();
      loadStats();
    } catch (err) {
      showToast(err.message, "error");
    }
  });

  // Triage bulk modal
  let triagePatternTimer = null;
  on("triage-scope", "change", () => previewTriageTags(true));
  on("triage-pattern-mode", "change", () => previewTriageTags(true));
  on("triage-pattern-input", "input", () => {
    clearTimeout(triagePatternTimer);
    triagePatternTimer = setTimeout(() => previewTriageTags(true), 200);
  });
  on("triage-select-matched-btn", "click", () => {
    state.triageModal.selectedTags = new Set(state.triageModal.matchedTags || []);
    renderTriageTagList();
  });
  on("triage-select-none-btn", "click", () => {
    state.triageModal.selectedTags.clear();
    renderTriageTagList();
  });
  on("triage-form", "submit", async (e) => {
    e.preventDefault();
    const selectedTags = Array.from(state.triageModal.selectedTags);
    if (!selectedTags.length) {
      showToast("조치 상태를 변경할 자산 태그를 하나 이상 선택해 주세요.", "error");
      return;
    }
    const status = document.getElementById("triage-status-select").value;
    const rawNote = document.getElementById("triage-note-input").value;
    const note = rawNote.trim() ? rawNote.trim() : null;
    const btn = document.getElementById("triage-submit-btn");
    if (btn) btn.disabled = true;
    try {
      const res = await api("/api/triage/bulk", {
        method: "POST",
        body: JSON.stringify({
          cve_ids: state.triageModal.cveIds,
          asset_tags: selectedTags,
          pattern: state.triageModal.pattern || "",
          mode: state.triageModal.mode || "auto",
          scope: state.triageModal.scope || "impacted_only",
          status,
          note,
        }),
      });
      const updatedCves = [...state.triageModal.cveIds];
      closeModal("triage-modal");
      if (updatedCves.length > 1) {
        state.selectedCveIds.clear();
      }
      showToast(`조치 상태 저장 완료 (${res.updated_count}건 업데이트)`, "ok");
      await Promise.all([loadStats(), loadAssetProfiles()]);
      if (state.tab === "cve") {
        await loadCveList();
      }
      if (state.currentCve && updatedCves.includes(state.currentCve.cve_id)) {
        const refreshed = await api(`/api/cve/${encodeURIComponent(state.currentCve.cve_id)}?refresh=false`);
        state.currentCve = refreshed;
        renderCveDetail(refreshed);
      }
    } catch (err) {
      showToast(err.message, "error");
    } finally {
      if (btn) btn.disabled = false;
    }
  });

  // Manual Dispatch Channel Picker modal
  on("dispatch-select-active-btn", "click", () => {
    document.querySelectorAll('#dispatch-channel-list input[name="dispatch-channel-id"]:not(:disabled)').forEach((cb) => {
      cb.checked = true;
    });
  });
  on("dispatch-select-none-btn", "click", () => {
    document.querySelectorAll('#dispatch-channel-list input[name="dispatch-channel-id"]').forEach((cb) => {
      cb.checked = false;
    });
  });
  on("dispatch-form", "submit", async (e) => {
    e.preventDefault();
    const channelIds = Array.from(
      document.querySelectorAll('#dispatch-channel-list input[name="dispatch-channel-id"]:checked:not(:disabled)'),
    ).map((el) => Number(el.value));
    if (!channelIds.length) {
      showToast("발송할 활성 채널을 하나 이상 선택해 주세요.", "error");
      return;
    }
    const btn = document.getElementById("dispatch-confirm-btn");
    if (btn) btn.disabled = true;
    try {
      const target = state.dispatchModal;
      const endpoint = target.type === "cve"
        ? `/api/cve/${encodeURIComponent(target.cveId)}/dispatch`
        : `/api/articles/${target.id}/dispatch`;
      const res = await api(endpoint, {
        method: "POST",
        body: JSON.stringify({ channel_ids: channelIds }),
      });
      closeModal("dispatch-modal");
      const sent = (res.results || []).filter((r) => r.status === "sent").length;
      const failed = (res.results || []).filter((r) => r.status === "failed").length;
      if (!res.results || !res.results.length) {
        showToast("발송 가능한 활성 채널이 없습니다.", "error");
      } else {
        showToast(`수동 발송 완료: 성공 ${sent}건, 실패 ${failed}건`, failed ? "error" : "ok");
      }
      loadStats();
    } catch (err) {
      showToast(err.message, "error");
    } finally {
      if (btn) btn.disabled = false;
    }
  });

  // Bot Users Whitelist & Approval Queue
  on("bot-whitelist-enabled", "change", async (e) => {
    const el = e.currentTarget;
    const enabled = Boolean(el.checked);
    el.disabled = true;
    try {
      const updated = await api("/api/settings", {
        method: "PUT",
        body: JSON.stringify({ bot_whitelist_enabled: enabled }),
      });
      state.botWhitelistEnabled = updated.bot_whitelist_enabled !== false;
      el.checked = state.botWhitelistEnabled;
      showToast(
        state.botWhitelistEnabled
          ? "봇 명령어 사용자 화이트리스트가 활성화되었습니다."
          : "봇 명령어 사용자 화이트리스트 제한이 비활성화되었습니다.",
        "ok",
      );
    } catch (err) {
      el.checked = !enabled;
      showToast(err.message, "error");
    } finally {
      el.disabled = false;
    }
  });
  document.querySelectorAll("#bot-user-status-pills .pill").forEach((pill) => {
    pill.addEventListener("click", () => {
      document.querySelectorAll("#bot-user-status-pills .pill").forEach((x) => x.classList.remove("active"));
      pill.classList.add("active");
      state.botUsers.statusFilter = pill.dataset.status || "";
      loadBotUsers();
    });
  });
  on("bot-user-platform-filter", "change", (e) => {
    state.botUsers.platformFilter = e.target.value || "";
    loadBotUsers();
  });
  on("refresh-bot-users-btn", "click", loadBotUsers);
  on("bot-user-add-form", "submit", async (e) => {
    e.preventDefault();
    const payload = {
      platform: document.getElementById("bot-add-platform").value,
      user_id: document.getElementById("bot-add-user-id").value.trim(),
      username: document.getElementById("bot-add-username").value.trim(),
      status: document.getElementById("bot-add-status").value,
      note: document.getElementById("bot-add-note").value.trim(),
    };
    if (!payload.user_id) {
      showToast("사용자 ID를 입력해 주세요.", "error");
      return;
    }
    try {
      await api("/api/bot-users", {
        method: "POST",
        body: JSON.stringify(payload),
      });
      document.getElementById("bot-user-add-form").reset();
      document.getElementById("bot-add-status").value = "approved";
      showToast("봇 사용자가 등록되었습니다.", "ok");
      await loadBotUsers();
    } catch (err) {
      showToast(err.message, "error");
    }
  });

  // Channels modal
  on("open-add-channel-btn", "click", () => openChannelModal(null));
  on("ch-platform", "change", (e) => togglePlatformFields(e.target.value));
  on("copy-synology-url-btn", "click", async () => {
    const txt = document.getElementById("synology-callback-url").textContent;
    try { await navigator.clipboard.writeText(txt); showToast("콜백 URL이 복사되었습니다.", "ok"); } catch { showToast(txt, "info"); }
  });
  on("channel-form", "submit", async (e) => {
    e.preventDefault();
    const id = document.getElementById("ch-id").value;
    const platform = document.getElementById("ch-platform").value;
    let config = {};
    if (platform === "telegram") {
      config = {
        bot_token: document.getElementById("ch-tg-token").value.trim(),
        chat_id: document.getElementById("ch-tg-chatid").value.trim(),
        enable_polling: document.getElementById("ch-tg-polling").checked,
      };
    } else if (platform === "discord") {
      config = {
        webhook_url: document.getElementById("ch-dc-webhook").value.trim(),
        bot_token: document.getElementById("ch-dc-bottoken").value.trim(),
        enable_bot: document.getElementById("ch-dc-enablebot").checked,
      };
    } else if (platform === "synology") {
      config = {
        webhook_url: document.getElementById("ch-syno-webhook").value.trim(),
        outgoing_token: document.getElementById("ch-syno-outtoken").value.trim(),
        verify_ssl: document.getElementById("ch-syno-verifyssl").checked,
      };
    }
    config.send_interval_sec = parseOptionalNumber(document.getElementById("ch-send-interval").value, false);
    config.retry_delay_sec = parseOptionalNumber(document.getElementById("ch-retry-delay").value, false);
    config.max_retries = parseOptionalNumber(document.getElementById("ch-max-retries").value, true);
    const feed_ids = Array.from(document.querySelectorAll('input[name="ch-feed-id"]:checked')).map((el) => Number(el.value));
    const asset_tags = Array.from(document.querySelectorAll('input[name="ch-asset-tag"]:checked')).map((el) => el.value);

    const body = {
      platform,
      name: document.getElementById("ch-name").value.trim(),
      enabled: document.getElementById("ch-enabled").checked,
      config,
      include_keywords: document.getElementById("ch-include").value.trim(),
      exclude_keywords: document.getElementById("ch-exclude").value.trim(),
      feed_ids,
      asset_tags,
      notify_urgent_only: document.getElementById("ch-urgent-only").checked,
      notify_asset_only: document.getElementById("ch-asset-only").checked,
    };
    try {
      await api(id ? `/api/channels/${id}` : "/api/channels", {
        method: id ? "PUT" : "POST",
        body: JSON.stringify(body),
      });
      closeModal("channel-modal");
      showToast("알림 채널이 저장되었습니다.", "ok");
      await loadChannels();
      loadStats();
    } catch (err) {
      showToast(err.message, "error");
    }
  });

  // Unified Logs Center
  document.querySelectorAll("#log-subtab-pills .pill, #log-summary-grid .log-kpi-card").forEach((el) => {
    el.addEventListener("click", () => selectLogSubTab(el.dataset.logTab));
  });
  on("log-status-filter", "change", loadLogs);
  on("log-secondary-filter", "change", loadLogs);
  let logSearchTimer = null;
  on("log-search-input", "input", () => {
    clearTimeout(logSearchTimer);
    logSearchTimer = setTimeout(loadLogs, 220);
  });
  on("refresh-logs-btn", "click", loadLogs);
  on("clear-logs-btn", "click", async () => {
    const key = state.logTab || "delivery";
    const meta = LOG_TAB_META[key] || LOG_TAB_META.delivery;
    if (!confirm(`${meta.clearLabel}를 삭제할까요?`)) return;
    await api(meta.endpoint, { method: "DELETE" });
    showToast("로그가 초기화되었습니다.", "ok");
    await loadLogs();
    if (key === "delivery") loadStats();
  });

  // Admin CVE batch refresh controls
  on("admin-cve-scope", "change", (e) => {
    const scope = e.target.value;
    document.getElementById("admin-cve-date-box")?.classList.toggle("hidden", scope !== "date_range");
    document.getElementById("admin-cve-select-box")?.classList.toggle("hidden", scope !== "selected");
    if (scope === "selected" && !adminPickerCves.length) {
      loadAdminCvePicker();
    }
  });
  on("admin-cve-picker-search", "input", () => renderAdminCvePickerList());
  on("admin-cve-select-all", "click", () => {
    document.querySelectorAll('input[name="admin-cve-pick"]').forEach((el) => { el.checked = true; });
  });
  on("admin-cve-select-none", "click", () => {
    document.querySelectorAll('input[name="admin-cve-pick"]').forEach((el) => { el.checked = false; });
  });
  on("admin-batch-cvss-btn", "click", () => runAdminCveBatch("cvss"));
  on("admin-batch-summary-btn", "click", () => runAdminCveBatch("summarize"));
  on("admin-cve-batch-cancel-btn", "click", async () => {
    await api("/api/cve/batch/cancel", { method: "POST" });
    showToast("일괄 작업 중지를 요청했습니다.", "info");
    pollCveBatchStatus(true);
  });

  // Settings
  on("platform-delivery-form", "submit", async (e) => {
    e.preventDefault();
    const payload = {};
    for (const plat of ["synology", "telegram", "discord"]) {
      payload[plat] = {
        send_interval_sec: Number(document.getElementById(`deliv-def-${plat}-interval`).value),
        retry_delay_sec: Number(document.getElementById(`deliv-def-${plat}-retry`).value),
        max_retries: Number(document.getElementById(`deliv-def-${plat}-max`).value),
      };
    }
    try {
      const updated = await api("/api/settings", {
        method: "PUT",
        body: JSON.stringify({ channel_delivery_defaults: payload }),
      });
      if (updated.channel_delivery_defaults) {
        state.deliveryDefaults = updated.channel_delivery_defaults;
        populatePlatformDeliveryInputs(updated.channel_delivery_defaults);
      }
      await loadChannels();
      renderAdminChannelDeliveryTable();
      showToast("플랫폼별 발송 지연 기본값이 저장되었습니다.", "ok");
    } catch (err) {
      showToast(err.message, "error");
    }
  });
  on("general-settings-form", "submit", async (e) => {
    e.preventDefault();
    try {
      const updated = await api("/api/settings", {
        method: "PUT",
        body: JSON.stringify({
          poll_interval_minutes: Number(document.getElementById("set-poll-interval").value),
          urgent_keywords: document.getElementById("set-urgent-keywords").value,
          urgent_require_asset_match: document.getElementById("set-urgent-require-asset")?.checked !== false,
          nvd_api_key: document.getElementById("set-nvd-key").value,
          skip_initial_sync_notifications: document.getElementById("set-skip-initial").checked,
          auto_cve_enrich: document.getElementById("set-auto-cve-enrich").checked,
          auto_cve_max_per_article: Number(document.getElementById("set-auto-cve-max").value || 5),
          public_base_url: document.getElementById("set-public-base-url")?.value.trim() || "",
          log_retention_days_ops: Number(document.getElementById("set-retention-ops")?.value ?? 90),
          log_retention_days_security: Number(document.getElementById("set-retention-security")?.value ?? 365),
          ollama_enabled: document.getElementById("set-ollama-enabled").checked,
          ollama_base_url: document.getElementById("set-ollama-url").value,
          ollama_model: document.getElementById("set-ollama-model").value,
          ollama_auto_mode: document.getElementById("set-ollama-auto-mode").value,
          ollama_prompt: document.getElementById("set-ollama-prompt").value,
        }),
      });
      const baseUrlEl = document.getElementById("set-public-base-url");
      if (baseUrlEl) baseUrlEl.value = updated.public_base_url || "";
      const opsEl = document.getElementById("set-retention-ops");
      if (opsEl) opsEl.value = updated.log_retention_days_ops ?? 90;
      const secEl = document.getElementById("set-retention-security");
      if (secEl) secEl.value = updated.log_retention_days_security ?? 365;
      const urgentReqEl = document.getElementById("set-urgent-require-asset");
      if (urgentReqEl) urgentReqEl.checked = updated.urgent_require_asset_match !== false;
      await loadStats();
      showToast("시스템 및 AI 설정이 저장되었습니다.", "ok");
    } catch (err) {
      showToast(err.message, "error");
    }
  });
  on("run-log-cleanup-btn", "click", async (e) => {
    const btn = e.currentTarget;
    btn.disabled = true;
    try {
      const res = await api("/api/logs/cleanup", { method: "POST" });
      showToast(`로그 보존 주기 정리 완료: 총 ${res.total_deleted ?? 0}건 삭제`, "ok");
      if (state.tab === "logs") await loadLogs();
    } catch (err) {
      showToast(err.message, "error");
    } finally {
      btn.disabled = false;
    }
  });
  on("test-ollama-btn", "click", async () => {
    const url = document.getElementById("set-ollama-url").value.trim();
    const out = document.getElementById("ollama-models-result");
    out.textContent = "Ollama 연결 확인 중...";
    const res = await api(`/api/settings/ollama/models?base_url=${encodeURIComponent(url)}`);
    if (res.ok) {
      out.innerHTML = `✅ 연결 성공! 설치된 모델: ${res.models.length ? res.models.map((m) => `<button type="button" class="cve-chip ollama-pick" data-m="${esc(m)}">${esc(m)}</button>`).join(" ") : "없음"}`;
      out.querySelectorAll(".ollama-pick").forEach((b) => {
        b.addEventListener("click", () => { document.getElementById("set-ollama-model").value = b.dataset.m; });
      });
    } else {
      out.textContent = `⚠️ 연결 실패: ${res.error}`;
    }
  });
  on("save-auth-toggle-btn", "click", async () => {
    const authCheckbox = document.getElementById("set-auth-enabled");
    const nextEnabled = Boolean(authCheckbox?.checked);
    if (!nextEnabled) {
      const ok = confirm(
        "대시보드 로그인 인증을 비활성화하면 네트워크 접근이 가능한 누구나 관리자 설정과 봇 자격 증명에 접근할 수 있습니다. 정말 비활성화할까요?",
      );
      if (!ok) {
        if (authCheckbox) authCheckbox.checked = Boolean(state.auth.auth_enabled);
        return;
      }
    }
    try {
      await api("/api/settings", {
        method: "PUT",
        body: JSON.stringify({ auth_enabled: nextEnabled }),
      });
      showToast("대시보드 인증 설정이 적용되었습니다.", "ok");
      await checkAuthAndBoot();
    } catch (err) {
      showToast(err.message, "error");
    }
  });
  on("change-password-form", "submit", async (e) => {
    e.preventDefault();
    const currentPassword = document.getElementById("pw-current").value;
    const newPassword = document.getElementById("pw-new").value;
    const confirmPassword = document.getElementById("pw-new-confirm")?.value || "";
    if (newPassword.length < 10) {
      showToast("새 비밀번호는 10자 이상이어야 합니다.", "error");
      return;
    }
    if (newPassword !== confirmPassword) {
      showToast("새 비밀번호와 비밀번호 확인이 일치하지 않습니다.", "error");
      return;
    }
    try {
      await api("/api/auth/change-password", {
        method: "POST",
        body: JSON.stringify({
          current_password: currentPassword,
          new_password: newPassword,
        }),
      });
      document.getElementById("change-password-form").reset();
      showToast("비밀번호가 변경되었습니다.", "ok");
    } catch (err) {
      showToast(err.message, "error");
    }
  });
  on("logout-all-btn", "click", async () => {
    try {
      await api("/api/auth/logout-all", { method: "POST" });
      showToast("모든 기기에서 로그아웃되었습니다.", "ok");
      await checkAuthAndBoot();
    } catch (err) {
      showToast(err.message, "error");
    }
  });
  on("network-policy-form", "submit", async (e) => {
    e.preventDefault();
    const payload = {
      outbound_blocked_cidrs: document.getElementById("net-outbound-blocked").value,
      outbound_allowed_cidrs: document.getElementById("net-outbound-allowed").value,
      inbound_blocked_cidrs: document.getElementById("net-inbound-blocked").value,
      trusted_proxy_cidrs: document.getElementById("net-trusted-proxies").value,
    };
    try {
      const updated = await api("/api/settings", {
        method: "PUT",
        body: JSON.stringify(payload),
      });
      document.getElementById("net-outbound-blocked").value = updated.outbound_blocked_cidrs || "";
      document.getElementById("net-outbound-allowed").value = updated.outbound_allowed_cidrs || "";
      document.getElementById("net-inbound-blocked").value = updated.inbound_blocked_cidrs || "";
      document.getElementById("net-trusted-proxies").value = updated.trusted_proxy_cidrs || "";
      showToast("네트워크 IP / CIDR 차단 정책이 저장되었습니다.", "ok");
    } catch (err) {
      showToast(err.message, "error");
    }
  });
  on("db-import-form", "submit", async (e) => {
    e.preventDefault();
    const fileInput = document.getElementById("db-import-file");
    const file = fileInput?.files?.[0];
    if (!file) {
      showToast("복원할 SQLite(.db) 파일을 선택해 주세요.", "error");
      return;
    }
    if (!confirm("현재 데이터베이스를 선택한 백업 파일로 덮어씌웁니다. (기존 DB는 .db.bak으로 자동 백업됩니다.) 계속할까요?")) {
      return;
    }
    const fd = new FormData();
    fd.append("file", file);
    try {
      const res = await apiUpload("/api/settings/db/import", fd);
      document.getElementById("db-import-form").reset();
      const s = res.summary || {};
      showToast(`DB 복원 완료! (피드 ${s.feeds} · 공지 ${s.articles} · 자산 ${s.asset_profiles} · CVE ${s.cve_cache})`, "ok");
      await checkAuthAndBoot();
    } catch (err) {
      showToast(err.message, "error");
    }
  });

  on("open-asset-help-btn", "click", (e) => {
    openModal("asset-help-modal", e.currentTarget);
  });

  document.querySelectorAll("[data-copy-cmd]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const cmd = btn.getAttribute("data-copy-cmd") || "";
      if (!cmd) return;
      try {
        await copyTextToClipboard(cmd);
        showToast(`명령어를 복사했습니다: ${cmd}`, "ok");
      } catch {
        showToast("복사에 실패했습니다. 명령어를 직접 선택해 복사해 주세요.", "error");
      }
    });
  });

  // Modal close buttons
  document.querySelectorAll("[data-close]").forEach((btn) => {
    btn.addEventListener("click", () => {
      closeModal(btn.dataset.close);
    });
  });

  // Close modal on backdrop click or Escape key, plus Tab focus trap
  document.querySelectorAll(".modal").forEach((modalEl) => {
    modalEl.addEventListener("click", (e) => {
      if (e.target === modalEl) {
        closeModal(modalEl.id);
      }
    });
  });
  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape") {
      if (!closeTopModal()) {
        const sidebar = document.getElementById("app-sidebar");
        if (sidebar?.classList.contains("open")) {
          setMobileDrawerOpen(false);
          document.getElementById("mobile-menu-btn")?.focus();
        }
      }
      return;
    }
    if (e.key === "Tab") {
      const openModals = Array.from(document.querySelectorAll(".modal:not(.hidden)"));
      if (!openModals.length) return;
      const topModal = openModals[openModals.length - 1];
      const focusables = getModalFocusableElements(topModal);
      if (!focusables.length) return;
      const first = focusables[0];
      const last = focusables[focusables.length - 1];
      if (e.shiftKey) {
        if (document.activeElement === first || !topModal.contains(document.activeElement)) {
          e.preventDefault();
          last.focus();
        }
      } else if (document.activeElement === last || !topModal.contains(document.activeElement)) {
        e.preventDefault();
        first.focus();
      }
    }
  });

  // Browser back/forward deep-link support
  window.addEventListener("popstate", () => {
    if (state.auth.authenticated) {
      applyCurrentRoute();
    }
  });
}

document.addEventListener("DOMContentLoaded", () => {
  initTheme();
  try {
    bindEvents();
  } catch (err) {
    console.error("bindEvents error:", err);
  }
  checkAuthAndBoot().catch((err) => {
    console.error("boot error:", err);
    showToast(`초기화 오류: ${err.message}`, "error");
  });
});
