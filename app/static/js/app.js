/* VulnWatch SOC Dashboard Frontend (Vanilla ES) */
const DEFAULT_BRANDING = {
  brand_name: "VulnWatch",
  brand_subtitle: "KISA · 보호나라 · CVE",
  brand_login_subtitle: "보호나라 · KNVD · KISA 보안 취약점 관제 & 알림 봇",
  brand_icon: "🛡️",
  brand_bot_name: "",
  effective_bot_name: "VulnWatch 보안봇",
};

const state = {
  auth: { auth_enabled: true, needs_setup: false, authenticated: false, username: null },
  branding: { ...DEFAULT_BRANDING },
  tab: "dashboard",
  subtabs: {
    delivery: "delay",
    "admin-policy": "feeds",
    "admin-security": "auth",
    "admin-maintenance": "cve-batch",
  },
  aiProfiles: [],
  defaultAiPrompt: "",
  articles: {
    page: 1,
    page_size: 15,
    source_group: "",
    search: "",
    urgent_only: false,
    asset_tag: "",
    asset_impacted_only: false,
    focus_id: null,
    view_mode: localStorage.getItem("vw_article_view_mode") === "compact" ? "compact" : "card",
  },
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
  cveModalReturnUrl: null,
  assetFilter: {
    mode: "all",
    search: "",
  },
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
  templateEditor: {
    kind: "article",
    previewPlat: "telegram",
    defaults: { article: "", cve: "" },
    variables: { article: [], cve: [] },
    lastPreview: null,
  },
  assetProfiles: [],
  selectedAssetProfile: null,
  currentCve: null,
  logTab: "delivery",
  logsPagination: {
    page: 1,
    page_size: 30,
    total: 0,
  },
  botWhitelistEnabled: true,
  botUsers: {
    items: [],
    counts: { pending: 0, approved: 0, blocked: 0, total: 0, by_platform: {} },
    statusFilter: "",
    platformFilter: "",
    channelFilter: "",
  },
};

const TAB_TITLES = {
  dashboard: "보안 피드 대시보드",
  cve: "CVE 분석 · 조회",
  assets: "자산 / 기술스택 관리",
  channels: "알림 채널 관리",
  "bot-users": "봇 명령어 사용자 관리",
  "delivery-policy": "발송 정책 · 메시지 템플릿",
  logs: "통합 로그 센터",
  "admin-policy": "관리자 설정 — 수집 · AI · 일반",
  "admin-security": "관리자 설정 — 보안 · 접근 제어",
  "admin-maintenance": "관리자 설정 — 유지보수 · 데이터",
};

const TAB_PATHS = {
  dashboard: "/",
  cve: "/cve",
  assets: "/assets",
  channels: "/channels",
  "bot-users": "/channels/users",
  "delivery-policy": "/channels/delivery",
  logs: "/logs",
  "admin-policy": "/admin/policy",
  "admin-security": "/admin/security",
  "admin-maintenance": "/admin/maintenance",
};

const TAB_TO_SIDEBAR_GROUP = {
  channels: "bot",
  "bot-users": "bot",
  "delivery-policy": "bot",
  "admin-policy": "admin",
  "admin-security": "admin",
  "admin-maintenance": "admin",
};

const TAB_TO_SUBTAB_GROUP = {
  "delivery-policy": "delivery",
  "admin-policy": "admin-policy",
  "admin-security": "admin-security",
  "admin-maintenance": "admin-maintenance",
};

const VALID_SUBTABS = {
  delivery: ["delay", "templates"],
  "admin-policy": ["feeds", "collection", "cve", "ai", "branding"],
  "admin-security": ["auth", "network"],
  "admin-maintenance": ["cve-batch", "retention", "database"],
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

function isSafeImageDataUrl(val) {
  return /^data:image\/(png|jpeg|jpg|gif|webp);base64,[A-Za-z0-9+/=]+$/i.test(String(val || "").trim());
}

function renderBrandIconElement(el, iconVal) {
  if (!el) return;
  const raw = String(iconVal || "🛡️").trim() || "🛡️";
  if (isSafeImageDataUrl(raw)) {
    el.innerHTML = `<img class="brand-logo-img" src="${esc(raw)}" alt="로고" />`;
  } else {
    el.textContent = raw;
  }
}

function applyBrandingToDOM(brandingInput) {
  if (brandingInput && typeof brandingInput === "object") {
    const bName = String(brandingInput.brand_name || "").trim() || DEFAULT_BRANDING.brand_name;
    const bSub = brandingInput.brand_subtitle !== undefined
      ? String(brandingInput.brand_subtitle)
      : DEFAULT_BRANDING.brand_subtitle;
    const lSub = brandingInput.brand_login_subtitle !== undefined
      ? String(brandingInput.brand_login_subtitle)
      : DEFAULT_BRANDING.brand_login_subtitle;
    const bIcon = String(brandingInput.brand_icon || "").trim() || DEFAULT_BRANDING.brand_icon;
    const rawBot = String(brandingInput.brand_bot_name || "").trim();
    state.branding = {
      brand_name: bName,
      brand_subtitle: bSub,
      brand_login_subtitle: lSub,
      brand_icon: bIcon,
      brand_bot_name: rawBot,
      effective_bot_name: brandingInput.effective_bot_name || rawBot || `${bName} 보안봇`,
    };
  }

  const b = state.branding;
  renderBrandIconElement(document.getElementById("auth-brand-icon"), b.brand_icon);
  renderBrandIconElement(document.getElementById("sidebar-brand-icon"), b.brand_icon);

  const setTxt = (id, txt) => {
    const el = document.getElementById(id);
    if (el) el.textContent = txt;
  };
  setTxt("auth-brand-name", b.brand_name);
  setTxt("auth-brand-sub", b.brand_login_subtitle);
  setTxt("sidebar-brand-name", b.brand_name);
  setTxt("sidebar-brand-sub", b.brand_subtitle);

  const fav = document.getElementById("app-favicon");
  if (fav) {
    if (isSafeImageDataUrl(b.brand_icon)) {
      fav.href = b.brand_icon;
      fav.removeAttribute("type");
    } else {
      fav.href = "/static/favicon.svg";
      fav.type = "image/svg+xml";
    }
  }

  const curTitle = TAB_TITLES[state.tab] || b.brand_name;
  document.title = `${curTitle} — ${b.brand_name}`;
}

function updateBrandingLivePreview() {
  const bName = (document.getElementById("brand-name-input")?.value || "").trim() || DEFAULT_BRANDING.brand_name;
  const bSub = (document.getElementById("brand-subtitle-input")?.value ?? DEFAULT_BRANDING.brand_subtitle).trim();
  const lSub = (document.getElementById("brand-login-sub-input")?.value ?? DEFAULT_BRANDING.brand_login_subtitle).trim();
  const rawBot = (document.getElementById("brand-bot-name-input")?.value || "").trim();
  const iconVal = (document.getElementById("brand-icon-hidden")?.value || "").trim() || "🛡️";

  renderBrandIconElement(document.getElementById("preview-brand-icon"), iconVal);
  const setTxt = (id, val) => {
    const el = document.getElementById(id);
    if (el) el.textContent = val;
  };
  setTxt("preview-brand-name", bName);
  setTxt("preview-brand-sub", bSub);
  setTxt("preview-brand-login-sub", lSub);
  setTxt("preview-bot-sender", rawBot || `${bName} 보안봇`);
  setTxt("preview-bot-feed-label", `${bName} 보안 피드에서 보기`);
  setTxt("preview-bot-status-label", `${bName} 시스템 현황`);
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
  if (/^\d{4}-\d{2}-\d{2}$/.test(raw)) return null;

  let normalized = raw;
  if (/^\d{4}-\d{2}-\d{2} \d{2}:\d{2}/.test(normalized)) {
    normalized = normalized.replace(" ", "T");
  }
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
      // Fallback below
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
      // Fallback below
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
  const { showTriage = false, hideResolved = false, collapsibleLimit = 0 } = options;
  const blocks = [];
  for (const g of groups) {
    const entries = (g.entries || []).filter((e) => {
      if (!hideResolved) return true;
      const st = e.triage_status || "open";
      return !TRIAGE_RESOLVED_STATUSES.has(st);
    });
    if (!entries.length) continue;
    const renderLine = (e) => {
      const rangePart = e.version_inequality ? ` <span class="muted">(${esc(e.version_inequality)})</span>` : "";
      const triagePart = (showTriage || e.triage_status)
        ? ` ${renderTriageBadge(e.triage_status || "open", e.triage_note || "", e.triage_updated_by || "")}`
        : "";
      const notePart = (showTriage && e.triage_note)
        ? ` <span class="muted small">(${esc(e.triage_note.slice(0, 60))}${e.triage_note.length > 60 ? "…" : ""})</span>`
        : "";
      return `<div class="impact-entry-line"><strong>${esc(e.tag)}</strong>: <code>${esc(e.package)}</code> 사용중${rangePart}${triagePart}${notePart}</div>`;
    };

    let linesHtml = "";
    if (collapsibleLimit > 0 && entries.length > collapsibleLimit) {
      const headHtml = entries.slice(0, collapsibleLimit).map(renderLine).join("");
      const restHtml = entries.slice(collapsibleLimit).map(renderLine).join("");
      linesHtml = `${headHtml}<details class="impact-collapse"><summary>외 ${entries.length - collapsibleLimit}개 자산 매칭 더보기</summary>${restHtml}</details>`;
    } else {
      linesHtml = entries.map(renderLine).join("");
    }

    blocks.push(`
      <div class="impact-group">
        ${linesHtml}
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
  if (!container) return;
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
  if (state.auth.branding) {
    applyBrandingToDOM(state.auth.branding);
  } else {
    applyBrandingToDOM();
  }

  const overlay = document.getElementById("auth-overlay");
  const shell = document.getElementById("app-shell");

  if (!state.auth.authenticated) {
    shell.classList.add("hidden");
    overlay.classList.remove("hidden");
    const isSetup = Boolean(state.auth.needs_setup);
    document.getElementById("auth-title").textContent = isSetup ? "초기 관리자 계정 설정" : "관리자 로그인";
    document.getElementById("auth-subtitle").textContent = isSetup
      ? "최초 실행입니다. 10자 이상의 비밀번호로 관리자 계정을 생성하세요."
      : `${state.branding.brand_name} 대시보드에 접근하려면 로그인하세요.`;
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
  syncArticleViewModeUI();
  document.getElementById("current-username").textContent = state.auth.username || "anonymous";
  document.getElementById("logout-btn").classList.toggle("hidden", !state.auth.auth_enabled);
  const synoUrlEl = document.getElementById("synology-callback-url");
  if (synoUrlEl) synoUrlEl.textContent = `${window.location.origin}/api/webhooks/synology`;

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

// ---------- Sidebar Submenus, Subtabs & Deep-link Router ----------
function setSidebarGroupExpanded(groupName, expanded) {
  const toggleBtn = document.querySelector(`.nav-group-toggle[data-group-toggle="${groupName}"]`);
  const menuEl = document.querySelector(`.nav-submenu[data-group-menu="${groupName}"]`);
  if (!toggleBtn || !menuEl) return;
  toggleBtn.setAttribute("aria-expanded", expanded ? "true" : "false");
  menuEl.classList.toggle("hidden", !expanded);
}

function selectSubtab(groupName, subtabKey, { updateUrl = true } = {}) {
  const validList = VALID_SUBTABS[groupName] || [];
  const normalizedKey = groupName === "admin-policy" && subtabKey === "ollama" ? "ai" : subtabKey;
  const resolved = validList.includes(normalizedKey) ? normalizedKey : (validList[0] || "");
  if (!resolved) return;
  state.subtabs[groupName] = resolved;

  document.querySelectorAll(`.subtab-bar[data-subtab-group="${groupName}"] .subtab-btn`).forEach((btn) => {
    btn.classList.toggle("active", btn.dataset.subtab === resolved);
  });
  document.querySelectorAll(`.subtab-panel[data-subpanel-group="${groupName}"]`).forEach((panel) => {
    panel.classList.toggle("active", panel.dataset.subpanel === resolved);
  });

  if (groupName === "delivery" && resolved === "templates") {
    refreshTemplatePreview();
  }
  if (groupName === "admin-policy" && resolved === "feeds") {
    loadFeeds();
  }
  if (groupName === "admin-policy" && resolved === "ai") {
    loadAiProfiles();
  }
  if (groupName === "admin-maintenance" && resolved === "cve-batch") {
    loadAdminCvePicker();
    pollCveBatchStatus(false);
  }

  if (updateUrl) {
    const tabForGroup = Object.entries(TAB_TO_SUBTAB_GROUP).find(([, g]) => g === groupName)?.[0];
    if (tabForGroup && state.tab === tabForGroup) {
      const basePath = TAB_PATHS[tabForGroup];
      const defaultKey = validList[0];
      pushRoute(resolved === defaultKey ? basePath : `${basePath}?tab=${encodeURIComponent(resolved)}`, true);
    }
  }
}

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
  if (path === "/cve") {
    return { tab: "cve", cveId: null, assetTag: sanitizeAssetParam(params.get("asset")) };
  }
  if (path === "/assets") return { tab: "assets" };
  if (path === "/feeds") return { tab: "admin-policy", subtab: "feeds" };
  if (path === "/channels") return { tab: "channels" };
  if (path === "/channels/users") {
    return { tab: "bot-users", platform: (params.get("platform") || "").toLowerCase() };
  }
  if (path === "/channels/delivery") {
    return { tab: "delivery-policy", subtab: params.get("tab") || "delay" };
  }
  if (path === "/logs") return { tab: "logs", logType: params.get("type") || "delivery" };
  if (path === "/admin/policy" || path === "/admin" || path === "/settings") {
    const rawSub = params.get("tab") || "feeds";
    return { tab: "admin-policy", subtab: rawSub === "ollama" ? "ai" : rawSub };
  }
  if (path === "/admin/security") {
    return { tab: "admin-security", subtab: params.get("tab") || "auth" };
  }
  if (path === "/admin/maintenance") {
    return { tab: "admin-maintenance", subtab: params.get("tab") || "cve-batch" };
  }

  const rawArtId = params.get("article");
  const focusId = rawArtId && /^\d+$/.test(rawArtId.trim()) ? Number(rawArtId.trim()) : null;
  return {
    tab: "dashboard",
    assetTag: sanitizeAssetParam(params.get("asset")),
    articleId: focusId,
  };
}

async function applyCurrentRoute() {
  const route = parseCurrentRoute();

  // Close CVE modal if user navigated back from /cve/CVE-... to another URL
  if (!route.cveId) {
    const cveModal = document.getElementById("cve-detail-modal");
    if (cveModal && !cveModal.classList.contains("hidden")) {
      closeModal("cve-detail-modal", { restoreRoute: false });
    }
  }

  if (route.tab === "cve" && route.cveId) {
    switchTab("cve", { updateUrl: false });
    state.cveModalReturnUrl = "/cve";
    await openCveDetail(route.cveId, false, { updateUrl: false });
    return;
  }

  if (route.tab === "cve") {
    const cveAsset = sanitizeAssetParam(route.assetTag);
    state.cveFilter.asset_impacted_only = cveAsset === "__ANY__";
    state.cveFilter.asset_tag = cveAsset && cveAsset !== "__ANY__" ? cveAsset : "";
    state.cveFilter.page = 1;
    setSelectValueSafely(document.getElementById("cve-asset-tag-filter"), cveAsset);
    switchTab("cve", { updateUrl: false });
    return;
  }

  if (route.tab === "dashboard") {
    state.articles.focus_id = route.articleId || null;
    if (route.assetTag) {
      const cleanTag = sanitizeAssetParam(route.assetTag);
      state.articles.source_group = "";
      state.articles.search = "";
      state.articles.urgent_only = false;
      state.articles.asset_impacted_only = cleanTag === "__ANY__";
      state.articles.asset_tag = cleanTag && cleanTag !== "__ANY__" ? cleanTag : "";
      state.articles.page = 1;
      setSelectValueSafely(document.getElementById("asset-tag-filter"), cleanTag);
    }
    switchTab("dashboard", { updateUrl: false });
    return;
  }

  if (route.tab === "bot-users") {
    const validPlats = ["", "telegram", "discord", "synology"];
    state.botUsers.platformFilter = validPlats.includes(route.platform) ? route.platform : "";
  }

  if (route.tab === "logs") {
    const validLogTabs = ["delivery", "sync", "auth", "audit", "bot_commands"];
    state.logTab = validLogTabs.includes(route.logType) ? route.logType : "delivery";
  }

  const subGroup = TAB_TO_SUBTAB_GROUP[route.tab];
  if (subGroup && route.subtab) {
    selectSubtab(subGroup, route.subtab, { updateUrl: false });
  }

  switchTab(route.tab, { updateUrl: false });
}

function switchTab(tabName, { updateUrl = true } = {}) {
  state.tab = tabName;

  document.querySelectorAll(".nav-item, .nav-subitem").forEach((el) => {
    el.classList.toggle("active", el.dataset.tab === tabName);
  });

  const activeGroup = TAB_TO_SIDEBAR_GROUP[tabName] || null;
  document.querySelectorAll(".nav-group").forEach((grp) => {
    const gKey = grp.dataset.group;
    const isMatch = gKey === activeGroup;
    grp.classList.toggle("has-active", isMatch);
    if (isMatch) {
      setSidebarGroupExpanded(gKey, true);
    }
  });

  document.querySelectorAll(".tab-panel").forEach((el) => {
    el.classList.toggle("active", el.id === `tab-${tabName}`);
  });

  const title = TAB_TITLES[tabName] || state.branding.brand_name;
  document.getElementById("page-title").textContent = title;
  document.title = `${title} — ${state.branding.brand_name}`;

  if (updateUrl) {
    let url = TAB_PATHS[tabName] || "/";
    if (tabName === "dashboard") {
      if (state.articles.focus_id) {
        url = `/?article=${encodeURIComponent(state.articles.focus_id)}`;
      } else if (state.articles.asset_tag) {
        url = `/?asset=${encodeURIComponent(state.articles.asset_tag)}`;
      }
    } else if (tabName === "cve") {
      if (state.cveFilter.asset_tag) {
        url = `/cve?asset=${encodeURIComponent(state.cveFilter.asset_tag)}`;
      } else if (state.cveFilter.asset_impacted_only) {
        url = `/cve?asset=__ANY__`;
      }
    } else if (tabName === "logs" && state.logTab && state.logTab !== "delivery") {
      url = `/logs?type=${encodeURIComponent(state.logTab)}`;
    } else if (TAB_TO_SUBTAB_GROUP[tabName]) {
      const grp = TAB_TO_SUBTAB_GROUP[tabName];
      const curSub = state.subtabs[grp];
      const defSub = VALID_SUBTABS[grp]?.[0];
      if (curSub && curSub !== defSub) {
        url = `${url}?tab=${encodeURIComponent(curSub)}`;
      }
    }
    pushRoute(url);
  }

  if (tabName === "dashboard") { loadStats(); loadArticles(); loadFocusedArticle(); }
  if (tabName === "cve") { loadStats(); loadCveList(); pollCveBatchStatus(false); }
  if (tabName === "assets") { loadAssetProfiles(); }
  if (tabName === "channels") { loadChannels(); }
  if (tabName === "bot-users") { loadChannels().then(() => { syncBotUserPlatformSubtabsUI(); loadBotUsers(); }); }
  if (tabName === "delivery-policy") {
    loadSettings();
    selectSubtab("delivery", state.subtabs.delivery || "delay", { updateUrl: false });
  }
  if (tabName === "logs") { selectLogSubTab(state.logTab || "delivery", { updateUrl: false }); }
  if (tabName === "admin-policy") {
    loadSettings();
    loadFeeds();
    loadAiProfiles();
    selectSubtab("admin-policy", state.subtabs["admin-policy"] || "feeds", { updateUrl: false });
  }
  if (tabName === "admin-security") {
    loadSettings();
    selectSubtab("admin-security", state.subtabs["admin-security"] || "auth", { updateUrl: false });
  }
  if (tabName === "admin-maintenance") {
    loadSettings();
    loadAdminCvePicker();
    pollCveBatchStatus(false);
    selectSubtab("admin-maintenance", state.subtabs["admin-maintenance"] || "cve-batch", { updateUrl: false });
  }
}

async function refreshAllCoreData() {
  await Promise.allSettled([
    loadStats(),
    loadAssetProfiles(),
    loadFeeds(),
    loadChannels(),
    loadBotUsers(),
    loadAiProfiles(),
    loadSettings(),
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

function syncArticleViewModeUI() {
  document.querySelectorAll("#article-view-mode-group .view-mode-btn").forEach((btn) => {
    btn.classList.toggle("active", btn.dataset.viewMode === state.articles.view_mode);
  });
}

function renderSingleArticleCardHtml(art, { compact = false } = {}) {
  const hasAsset = art.affected_assets && art.affected_assets.length > 0;
  const cardCls = hasAsset ? "has-asset" : (art.is_urgent ? "is-urgent" : "");
  const assetBadges = (art.affected_assets || []).map((a) => {
    const pkgs = (a.matches || []).slice(0, 2).map((m) => `${m.product}${m.version ? " " + m.version : ""}`).join(", ");
    return `<a class="badge badge-asset badge-clickable" href="/?asset=${encodeURIComponent(a.tag)}" data-asset-jump="${esc(a.tag)}" title="${esc(pkgs)}">🎯 ${esc(a.tag)}${!compact && pkgs ? ` (${esc(pkgs)})` : ""}</a>`;
  }).join("");

  const cveChips = (art.cve_list || []).slice(0, compact ? 3 : 8).map((cid) =>
    `<a class="cve-chip" href="/cve/${encodeURIComponent(cid)}" data-cve="${esc(cid)}">${esc(cid)}</a>`
  ).join("");

  if (compact) {
    const moreCves = (art.cve_list || []).length > 3 ? `<span class="badge badge-muted">+${art.cve_list.length - 3}</span>` : "";
    return `
      <article class="article-compact-row ${cardCls}" data-article-id="${art.id}">
        <div class="article-compact-main">
          <span class="badge badge-source">${esc(art.source_group)}</span>
          ${art.is_urgent ? `<span class="badge badge-urgent">🚨 긴급</span>` : ""}
          <a class="article-compact-title" href="${esc(safeHttpUrl(art.link))}" target="_blank" rel="noopener noreferrer">${esc(art.title)}</a>
          ${assetBadges}
          ${cveChips}${moreCves}
        </div>
        <div class="inline-actions">
          <span class="muted small" style="white-space:nowrap">${esc(fmtDate(art.published_at))}</span>
          <button class="btn btn-secondary btn-sm btn-focus-article" data-id="${art.id}" title="상세 카드로 펼쳐보기">상세</button>
          <button class="btn btn-secondary btn-sm btn-summarize" data-id="${art.id}">🧠 요약</button>
          <button class="btn btn-secondary btn-sm btn-dispatch" data-id="${art.id}" data-title="${esc(art.title)}">📤 발송</button>
        </div>
      </article>
    `;
  }

  const impactGroupsBox = (art.asset_impact_groups && art.asset_impact_groups.length)
    ? `<div class="ai-box" style="border-color: var(--accent)"><div class="ai-box-label" style="color: var(--accent)">🎯 영향 받는 내 자산 및 조치 권고</div>${renderImpactGroupsHtml(art.asset_impact_groups, { collapsibleLimit: 4 })}</div>`
    : "";
  const kwBadges = (art.keyword_list || []).slice(0, 4).map((kw) =>
    `<span class="badge badge-muted">#${esc(kw)}</span>`
  ).join("");

  return `
    <article class="article-card ${cardCls}" data-article-id="${art.id}">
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
          <button class="btn btn-secondary btn-sm btn-dispatch" data-id="${art.id}" data-title="${esc(art.title)}">📤 봇 발송</button>
          <a class="btn btn-ghost btn-sm" href="${esc(safeHttpUrl(art.link))}" target="_blank" rel="noopener noreferrer">원문 ↗</a>
        </div>
      </div>
    </article>
  `;
}

function bindArticleCardEvents(containerEl) {
  if (!containerEl) return;
  containerEl.querySelectorAll(".cve-chip").forEach((link) => {
    link.addEventListener("click", (e) => {
      if (!isPlainLeftClick(e)) return;
      e.preventDefault();
      openCveDetail(link.dataset.cve, false, { triggerEl: link });
    });
  });
  containerEl.querySelectorAll("[data-asset-jump]").forEach((link) => {
    link.addEventListener("click", (e) => {
      if (!isPlainLeftClick(e)) return;
      e.preventDefault();
      jumpToAssetDashboard(link.dataset.assetJump);
    });
  });
  containerEl.querySelectorAll(".btn-focus-article").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.articles.focus_id = Number(btn.dataset.id);
      pushRoute(`/?article=${encodeURIComponent(state.articles.focus_id)}`);
      loadFocusedArticle();
      window.scrollTo({ top: 0, behavior: "smooth" });
    });
  });
  containerEl.querySelectorAll(".btn-summarize").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const origTxt = btn.textContent;
      btn.disabled = true;
      btn.textContent = "요약 중...";
      try {
        const res = await api(`/api/articles/${btn.dataset.id}/summarize`, { method: "POST" });
        showToast(res.used_ai ? "AI 3줄 요약이 생성되었습니다." : "구조화 요약이 생성되었습니다 (AI 비활성/폴백).", "ok");
        await Promise.all([loadArticles(), loadFocusedArticle()]);
      } catch (err) {
        showToast(err.message, "error");
        btn.disabled = false;
        btn.textContent = origTxt;
      }
    });
  });
  containerEl.querySelectorAll(".btn-dispatch").forEach((btn) => {
    btn.addEventListener("click", (ev) => {
      const titleText = btn.dataset.title || `공지 #${btn.dataset.id}`;
      openDispatchModal(
        { type: "article", id: Number(btn.dataset.id), label: titleText },
        ev.currentTarget,
      );
    });
  });
}

async function loadFocusedArticle() {
  const banner = document.getElementById("focused-article-banner");
  if (!banner) return;
  const focusId = state.articles.focus_id;
  if (!focusId) {
    banner.classList.add("hidden");
    banner.innerHTML = "";
    return;
  }
  try {
    const art = await api(`/api/articles/${encodeURIComponent(focusId)}`);
    banner.classList.remove("hidden");
    banner.innerHTML = `
      <div class="focused-banner-head">
        <span>📌 선택한 보안 피드 공지 바로가기 (#${art.id})</span>
        <button type="button" id="clear-focused-article-btn" class="btn btn-secondary btn-sm">✕ 포커스 해제</button>
      </div>
      ${renderSingleArticleCardHtml(art, { compact: false })}
    `;
    bindArticleCardEvents(banner);
    document.getElementById("clear-focused-article-btn")?.addEventListener("click", () => {
      state.articles.focus_id = null;
      banner.classList.add("hidden");
      banner.innerHTML = "";
      pushRoute(state.articles.asset_tag ? `/?asset=${encodeURIComponent(state.articles.asset_tag)}` : "/", true);
    });
  } catch (err) {
    banner.classList.remove("hidden");
    banner.innerHTML = `<div class="card error-box">⚠️ 요청한 보안 공지(#${esc(focusId)})를 찾을 수 없습니다. <button type="button" id="clear-focused-article-btn" class="btn btn-ghost btn-sm">닫기</button></div>`;
    document.getElementById("clear-focused-article-btn")?.addEventListener("click", () => {
      state.articles.focus_id = null;
      banner.classList.add("hidden");
      pushRoute("/", true);
    });
  }
}

async function loadArticles() {
  const p = new URLSearchParams({
    page: String(state.articles.page),
    page_size: String(state.articles.view_mode === "compact" ? 30 : state.articles.page_size),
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

  const isCompact = state.articles.view_mode === "compact";
  wrap.innerHTML = data.items.map((art) => renderSingleArticleCardHtml(art, { compact: isCompact })).join("");
  bindArticleCardEvents(wrap);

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

// ---------- CVE Analyzer (Central Modal + Deep-Link) ----------
async function openCveDetail(cveId, refresh = false, { updateUrl = true, triggerEl = null } = {}) {
  const normalized = cveId.trim().toUpperCase();
  if (!normalized) return;

  if (updateUrl) {
    const curFull = window.location.pathname + window.location.search;
    if (!window.location.pathname.toLowerCase().startsWith("/cve/")) {
      state.cveModalReturnUrl = curFull;
    }
    pushRoute(`/cve/${encodeURIComponent(normalized)}`);
  }

  document.title = `${normalized} — ${state.branding.brand_name}`;
  const lookupInput = document.getElementById("cve-lookup-input");
  if (lookupInput) lookupInput.value = normalized;

  const modalTitle = document.getElementById("cve-detail-modal-title");
  if (modalTitle) modalTitle.textContent = `🔍 ${normalized} 상세 분석 리포트`;

  const container = document.getElementById("cve-detail-container");
  container.innerHTML = `<div class="preview-box">🔍 <strong>${esc(normalized)}</strong> 정보를 NVD API · 국내 공지 · 자산 태그에서 분석하고 있습니다...</div>`;

  const modalEl = document.getElementById("cve-detail-modal");
  if (modalEl && modalEl.classList.contains("hidden")) {
    openModal("cve-detail-modal", triggerEl);
  }

  try {
    const d = await api(`/api/cve/${encodeURIComponent(normalized)}?refresh=${refresh ? "true" : "false"}`);
    state.currentCve = d;
    renderCveDetail(d);
    if (state.tab === "cve") {
      loadCveList();
    }
  } catch (err) {
    container.innerHTML = `<div class="error-box">⚠️ ${esc(err.message)}</div>`;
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
        <div class="badge badge-ok">✅ 현재 등록된 자산 태그에서 직접 영향이 감지되지 않았습니다.</div>
        <button type="button" id="cve-open-triage-btn" class="btn btn-secondary btn-sm">🛠️ 조치 상태 일괄 관리</button>
      </div>`;

  const productsHtml = (d.affected_products || []).slice(0, 18).map((p) => {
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
    <div class="form-stack">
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
          <button type="button" id="cve-copy-link-btn" class="btn btn-secondary btn-sm">🔗 딥링크 복사</button>
          <button type="button" id="cve-refresh-btn" class="btn btn-secondary btn-sm">⟳ 새로고침 · AI 재요약</button>
          <button type="button" id="cve-share-btn" class="btn btn-primary btn-sm">📤 봇 채널로 공유</button>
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
        <div class="small muted" style="margin-bottom:6px"><strong>영향 제품 (CPE · 공지 표)</strong></div>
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

  document.getElementById("cve-copy-link-btn")?.addEventListener("click", async () => {
    const deepLink = `${window.location.origin}/cve/${encodeURIComponent(d.cve_id)}`;
    try {
      await copyTextToClipboard(deepLink);
      showToast(`딥링크가 복사되었습니다: ${deepLink}`, "ok");
    } catch {
      showToast(deepLink, "info");
    }
  });
  document.getElementById("cve-refresh-btn")?.addEventListener("click", () => openCveDetail(d.cve_id, true, { updateUrl: false }));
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
      : `조건에 일치하는 CVE가 없습니다. 툴바의 직접 조회 칸에 CVE 번호(예: <code>CVE-2024-3094</code>)를 입력해 분석해 보세요.`;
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
        return `<td><div class="inline-actions"><a class="btn btn-secondary btn-sm btn-open-cve" href="/cve/${encodeURIComponent(it.cve_id)}" data-cve="${esc(it.cve_id)}">상세 모달</a><button type="button" class="btn btn-secondary btn-sm btn-triage-cve" data-cve="${esc(it.cve_id)}">조치</button></div></td>`;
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
      openCveDetail(link.dataset.cve, false, { triggerEl: link });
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

// ---------- Assets (Full-Width Grid + Modals) ----------
async function loadAssetProfiles() {
  const profiles = await api("/api/assets");
  state.assetProfiles = profiles;

  const sel = document.getElementById("asset-tag-filter");
  if (sel) {
    const curDashVal = state.articles.asset_impacted_only ? "__ANY__" : (state.articles.asset_tag || sel.value);
    sel.innerHTML = `<option value="">모든 자산 태그</option><option value="__ANY__">🎯 내 자산 영향 공지만</option>` +
      profiles.map((p) => `<option value="${esc(p.tag)}">🎯 ${esc(p.tag)} (${p.impacted_article_count}건)</option>`).join("");
    setSelectValueSafely(sel, curDashVal);
  }

  const cveSel = document.getElementById("cve-asset-tag-filter");
  if (cveSel) {
    const curCveVal = state.cveFilter.asset_impacted_only ? "__ANY__" : (state.cveFilter.asset_tag || cveSel.value);
    cveSel.innerHTML = `<option value="">모든 자산 태그</option><option value="__ANY__">🎯 내 자산 영향 CVE만</option>` +
      profiles.map((p) => `<option value="${esc(p.tag)}">🎯 ${esc(p.tag)} (${p.impacted_cve_count ?? 0}건)</option>`).join("");
    setSelectValueSafely(cveSel, curCveVal);
  }

  renderAssetProfilesGrid();
}

function renderAssetProfilesGrid() {
  const list = document.getElementById("asset-profiles-list");
  if (!list) return;
  const profiles = state.assetProfiles || [];
  if (!profiles.length) {
    list.innerHTML = `<div class="empty-state" style="grid-column:1/-1">등록된 자산 태그가 없습니다. 우측 상단의 <strong>+ 새 자산 태그 등록</strong> 버튼을 눌러 <code>v4.0.1-ccvm</code> 같은 태그와 패키지 목록을 추가해 보세요.</div>`;
    return;
  }

  const matcher = buildClientSearchMatcher(state.assetFilter.search);
  const filtered = profiles.filter((p) => {
    if (state.assetFilter.mode === "enabled" && !p.enabled) return false;
    if (state.assetFilter.mode === "unresolved" && (p.unresolved_cve_count ?? 0) <= 0) return false;
    return matcher([p.tag], [p.description || ""]);
  });

  if (!filtered.length) {
    list.innerHTML = `<div class="empty-state" style="grid-column:1/-1">검색 · 필터 조건에 일치하는 자산 태그가 없습니다.</div>`;
    return;
  }

  list.innerHTML = filtered.map((p) => {
    const unres = p.unresolved_cve_count ?? 0;
    const res = p.resolved_cve_count ?? 0;
    return `
      <div class="asset-profile-card">
        <div class="card-header-row" style="margin:0">
          <div class="chips-row">
            <strong style="font-size:1.02rem">🎯 ${esc(p.tag)}</strong>
            ${p.enabled ? `<span class="badge badge-ok">활성</span>` : `<span class="badge badge-muted">비활성</span>`}
          </div>
          <span class="muted small">${esc(fmtDateOnly(p.updated_at))}</span>
        </div>

        ${p.description ? `<div class="muted small">${esc(p.description)}</div>` : `<div class="muted small">설명 없음</div>`}

        <div class="chips-row">
          <a class="badge badge-asset badge-clickable btn-view-impacted-cves" href="/cve?asset=${encodeURIComponent(p.tag)}" data-tag="${esc(p.tag)}">영향 CVE ${p.impacted_cve_count ?? 0}건 →</a>
          <span class="badge ${unres > 0 ? "badge-triage-open" : "badge-muted"}">미조치 ${unres}건</span>
          <span class="badge ${res > 0 ? "badge-ok" : "badge-muted"}">조치완료 ${res}건</span>
          <span class="badge badge-muted">패키지 ${p.package_count}개</span>
        </div>

        <div class="inline-actions" style="justify-content:space-between; margin-top:auto; padding-top:4px">
          <div class="inline-actions">
            <button type="button" class="btn btn-primary btn-sm btn-view-pkgs" data-id="${p.id}" data-tag="${esc(p.tag)}">📦 패키지 상세 · 갱신</button>
            <a class="btn btn-secondary btn-sm" href="/api/assets/${p.id}/export?format=txt" download title="원본 텍스트 내보내기">⬇ TXT</a>
            <a class="btn btn-secondary btn-sm" href="/api/assets/${p.id}/export?format=csv" download title="CSV 내보내기">⬇ CSV</a>
          </div>
          <div class="inline-actions">
            <button type="button" class="btn btn-secondary btn-sm btn-edit-asset" data-id="${p.id}">수정</button>
            <button type="button" class="btn btn-secondary btn-sm btn-toggle-asset" data-id="${p.id}" data-enabled="${p.enabled ? "1" : "0"}">${p.enabled ? "끄기" : "켜기"}</button>
            <button type="button" class="btn btn-danger-ghost btn-sm btn-del-asset" data-id="${p.id}">삭제</button>
          </div>
        </div>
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
    b.addEventListener("click", (ev) => openAssetPackages(Number(b.dataset.id), b.dataset.tag, ev.currentTarget));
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
      closeModal("asset-packages-modal");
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

async function openAssetPackages(profileId, tag, triggerEl = null) {
  state.selectedAssetProfile = { id: profileId, tag };
  document.getElementById("asset-packages-title").textContent = `🎯 ${tag} — 설치 패키지 목록`;
  document.getElementById("asset-export-txt-btn").href = `/api/assets/${profileId}/export?format=txt`;
  document.getElementById("asset-export-csv-btn").href = `/api/assets/${profileId}/export?format=csv`;
  document.getElementById("asset-pkg-search").value = "";
  openModal("asset-packages-modal", triggerEl);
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

// ---------- RSS Feeds (inside /admin/policy?tab=feeds) ----------
async function loadFeeds() {
  const feeds = await api("/api/feeds");
  state.feeds = feeds;
  const wrap = document.getElementById("feeds-table-wrap");
  if (!wrap) return;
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

// ---------- Channels (/channels) ----------
const PLATFORM_LABELS = { telegram: "✈️ Telegram", discord: "🎮 Discord", synology: "💬 Synology Chat" };

async function loadChannels() {
  const channels = await api("/api/channels");
  state.channels = channels;
  renderChannelPolicySummaryStrip();
  populateBotUserChannelSelects();

  const grid = document.getElementById("channels-grid");
  if (grid) {
    if (!channels.length) {
      grid.innerHTML = `<div class="empty-state" style="grid-column:1/-1">등록된 봇 알림 채널이 없습니다. <strong>+ 알림 채널 추가</strong> 버튼을 눌러 Telegram, Discord, Synology Chat 채널을 설정하세요.</div>`;
    } else {
      grid.innerHTML = channels.map((c) => {
        const eff = c.effective_delivery_policy || state.deliveryDefaults[c.platform] || {};
        const delaySummary = `간격 ${eff.send_interval_sec ?? "-"}초 · 재발송 ${eff.retry_delay_sec ?? "-"}초×${eff.max_retries ?? 0}회`;
        const wlMode = c.bot_whitelist_mode || "inherit";
        const effWl = Boolean(c.effective_bot_whitelist_enabled);
        const hasCustomTpl = Boolean((c.custom_article_template || "").trim() || (c.custom_cve_template || "").trim());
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
            <span class="badge ${effWl ? "badge-info" : "badge-warn"}">${effWl ? "🔐 승인 사용자만" : "🔓 누구나 명령어 허용"}${wlMode !== "inherit" ? " (개별)" : ""}</span>
            <span class="badge ${eff.uses_override ? "badge-accent" : "badge-muted"}">⏳ ${esc(delaySummary)}${eff.uses_override ? " (개별)" : ""}</span>
            ${hasCustomTpl ? `<span class="badge badge-source">📝 전용 템플릿</span>` : ""}
            ${c.notify_urgent_only ? `<span class="badge badge-urgent">긴급만</span>` : ""}
            ${c.notify_asset_only ? `<span class="badge badge-asset">내 자산 영향만</span>` : ""}
            ${(c.asset_tags || []).map((t) => `<span class="badge badge-asset">🎯 ${esc(t)}</span>`).join("")}
            ${c.include_keywords ? `<span class="badge badge-muted">포함: ${esc(c.include_keywords)}</span>` : ""}
            ${c.exclude_keywords ? `<span class="badge badge-muted">제외: ${esc(c.exclude_keywords)}</span>` : ""}
          </div>
          <div class="inline-actions" style="justify-content:space-between; margin-top:auto; padding-top:4px">
            <select class="select-input ch-quick-wl-select" data-id="${c.id}" aria-label="${esc(c.name)} 명령어 접근 정책" style="font-size:0.8rem; padding:4px 8px">
              <option value="inherit" ${wlMode === "inherit" ? "selected" : ""}>명령어 정책: 전역 따름</option>
              <option value="enabled" ${wlMode === "enabled" ? "selected" : ""}>명령어 정책: 승인 필수 (ON)</option>
              <option value="disabled" ${wlMode === "disabled" ? "selected" : ""}>명령어 정책: 누구나 허용 (OFF)</option>
            </select>
            <div class="inline-actions">
              <button class="btn btn-primary btn-sm btn-test-ch" data-id="${c.id}">테스트</button>
              <button class="btn btn-secondary btn-sm btn-edit-ch" data-id="${c.id}">수정</button>
              <button class="btn btn-danger-ghost btn-sm btn-del-ch" data-id="${c.id}">삭제</button>
            </div>
          </div>
        </div>
      `;
      }).join("");

      grid.querySelectorAll(".ch-quick-wl-select").forEach((sel) => {
        sel.addEventListener("change", async () => {
          sel.disabled = true;
          try {
            await api(`/api/channels/${sel.dataset.id}/bot-policy`, {
              method: "PATCH",
              body: JSON.stringify({ bot_whitelist_mode: sel.value }),
            });
            showToast("채널 명령어 화이트리스트 정책이 변경되었습니다.", "ok");
            await loadChannels();
          } catch (err) {
            showToast(err.message, "error");
            sel.disabled = false;
          }
        });
      });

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
            b.textContent = "테스트";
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
  }

  if (state.tab === "delivery-policy") {
    renderAdminChannelDeliveryTable();
  }
}

function renderChannelPolicySummaryStrip() {
  const wrap = document.getElementById("bot-channel-policy-summary");
  if (!wrap) return;
  if (!state.channels.length) {
    wrap.innerHTML = `<span class="muted small">등록된 알림 채널이 없습니다.</span>`;
    return;
  }
  wrap.innerHTML = state.channels.map((c) => {
    const eff = Boolean(c.effective_bot_whitelist_enabled);
    const mode = c.bot_whitelist_mode || "inherit";
    const suffix = mode === "inherit" ? "전역" : "개별";
    return `<span class="badge ${eff ? "badge-info" : "badge-warn"}">${PLATFORM_LABELS[c.platform] || esc(c.platform)} · ${esc(c.name)}: ${eff ? "승인 필수" : "누구나 허용"} (${suffix})</span>`;
  }).join("");
}

function populateBotUserChannelSelects() {
  const filterSel = document.getElementById("bot-user-channel-filter");
  if (filterSel) {
    const prev = state.botUsers.channelFilter;
    const platFilter = state.botUsers.platformFilter;
    const matchingChs = state.channels.filter((c) => !platFilter || c.platform === platFilter);
    filterSel.innerHTML =
      `<option value="">모든 채널 범위 (채널별 + 공통)</option>` +
      `<option value="0">🌐 플랫폼 공통 규칙만</option>` +
      matchingChs.map((c) => `<option value="${c.id}">${PLATFORM_LABELS[c.platform] || esc(c.platform)} · ${esc(c.name)}</option>`).join("");
    const hasPrev = Array.from(filterSel.options).some((o) => o.value === String(prev));
    state.botUsers.channelFilter = hasPrev ? String(prev) : "";
    filterSel.value = state.botUsers.channelFilter;
  }

  syncBotAddChannelDropdown();
}

function syncBotAddChannelDropdown() {
  const addPlat = document.getElementById("bot-add-platform")?.value || "telegram";
  const addChSel = document.getElementById("bot-add-channel");
  if (!addChSel) return;
  const prevVal = addChSel.value;
  const matching = state.channels.filter((c) => c.platform === addPlat);
  addChSel.innerHTML =
    `<option value="0">🌐 ${addPlat} 전체 채널 공통</option>` +
    matching.map((c) => `<option value="${c.id}"># ${esc(c.name)} 전용</option>`).join("");
  if (Array.from(addChSel.options).some((o) => o.value === prevVal)) {
    addChSel.value = prevVal;
  }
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
  document.getElementById("ch-whitelist-mode").value = ch?.bot_whitelist_mode || "inherit";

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

  document.getElementById("ch-custom-article-tpl").value = ch?.custom_article_template || "";
  document.getElementById("ch-custom-cve-tpl").value = ch?.custom_cve_template || "";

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

// ---------- Bot Users Whitelist & Per-Channel Approval Queue ----------
const BOT_STATUS_META = {
  pending: { label: "승인 대기", cls: "badge-warn" },
  approved: { label: "승인됨", cls: "badge-ok" },
  blocked: { label: "차단됨", cls: "badge-urgent" },
};

function updateBotUserNavBadge(pendingCount) {
  const count = Number(pendingCount || 0);
  for (const id of ["nav-badge-bot-users", "nav-subbadge-bot-users"]) {
    const badge = document.getElementById(id);
    if (!badge) continue;
    badge.textContent = String(count);
    badge.classList.toggle("hidden", count <= 0);
  }
}

function syncBotUserPlatformSubtabsUI() {
  document.querySelectorAll("#bot-platform-subtabs .subtab-btn").forEach((btn) => {
    btn.classList.toggle("active", (btn.dataset.botPlat || "") === (state.botUsers.platformFilter || ""));
  });
  if (state.botUsers.platformFilter) {
    const addPlat = document.getElementById("bot-add-platform");
    if (addPlat) {
      addPlat.value = state.botUsers.platformFilter;
      syncBotAddChannelDropdown();
    }
  }
  populateBotUserChannelSelects();
}

function updateBotUserCountsUI(counts) {
  const c = counts || { pending: 0, approved: 0, blocked: 0, total: 0, by_platform: {} };
  const setTxt = (id, val) => {
    const el = document.getElementById(id);
    if (el) el.textContent = val;
  };
  setTxt("bot-cnt-all", `(${c.total ?? 0})`);
  setTxt("bot-cnt-pending", `(${c.pending ?? 0})`);
  setTxt("bot-cnt-approved", `(${c.approved ?? 0})`);
  setTxt("bot-cnt-blocked", `(${c.blocked ?? 0})`);

  const byPlat = c.by_platform || {};
  const globalTotal = Object.values(byPlat).reduce((acc, item) => acc + (item?.total || 0), 0);
  const globalPending = Object.values(byPlat).reduce((acc, item) => acc + (item?.pending || 0), 0);
  setTxt("bot-plat-cnt-all", globalPending > 0 ? `${globalTotal} · 대기 ${globalPending}` : String(globalTotal));

  for (const p of ["telegram", "discord", "synology"]) {
    const pc = byPlat[p] || { total: 0, pending: 0 };
    setTxt(`bot-plat-cnt-${p}`, pc.pending > 0 ? `${pc.total} · 대기 ${pc.pending}` : String(pc.total));
  }
  updateBotUserNavBadge(globalPending);
}

function renderBotUsersTable() {
  const wrap = document.getElementById("bot-users-table-wrap");
  if (!wrap) return;
  const items = state.botUsers.items || [];
  if (!items.length) {
    wrap.innerHTML = `<div class="empty-state" style="padding:20px 14px">조건에 해당하는 봇 명령어 사용자가 없습니다. 화이트리스트가 켜진 채널에서 미등록 사용자가 명령어를 보내면 해당 채널 범위로 <strong>승인 대기</strong> 목록에 자동 등록됩니다.</div>`;
    return;
  }

  wrap.innerHTML = `
    <table>
      <thead>
        <tr>
          <th>플랫폼</th>
          <th>적용 채널 범위</th>
          <th>사용자 ID</th>
          <th>사용자명 / 표시 이름</th>
          <th>최근 명령어 · 호출방</th>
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
          const cid = Number(u.channel_id || 0);
          const scopeBadge = cid > 0
            ? `<span class="badge badge-asset"># ${esc(u.channel_name || `채널 #${cid}`)}</span>`
            : `<span class="badge badge-info">🌐 플랫폼 전체 공통</span>`;
          return `
            <tr data-bot-user-id="${u.id}">
              <td><span class="badge badge-source">${PLATFORM_LABELS[u.platform] || esc(u.platform)}</span></td>
              <td>${scopeBadge}</td>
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
                  ${u.status !== "approved" ? `<button type="button" class="btn btn-primary btn-sm btn-bot-approve" data-id="${u.id}">${cid > 0 ? "채널 승인" : "승인"}</button>` : ""}
                  ${cid > 0 ? `<button type="button" class="btn btn-secondary btn-sm btn-bot-promote-global" data-id="${u.id}" title="이 플랫폼의 모든 채널에서 허용하도록 승격">🌐 전체 허용</button>` : ""}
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
        showToast("봇 사용자를 승인했습니다.", "ok");
        await loadBotUsers();
      } catch (err) {
        showToast(err.message, "error");
        btn.disabled = false;
      }
    });
  });

  wrap.querySelectorAll(".btn-bot-promote-global").forEach((btn) => {
    btn.addEventListener("click", async () => {
      btn.disabled = true;
      try {
        await api(`/api/bot-users/${btn.dataset.id}`, {
          method: "PATCH",
          body: JSON.stringify({ status: "approved", channel_id: 0 }),
        });
        showToast("해당 플랫폼의 모든 채널에서 명령어를 사용할 수 있도록 전체 승인으로 전환했습니다.", "ok");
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
    if (state.botUsers.channelFilter !== "") {
      p.set("channel_id", state.botUsers.channelFilter);
      if (Number(state.botUsers.channelFilter) > 0) {
        p.set("include_global", "true");
      }
    }
    const qs = p.toString();
    const res = await api(`/api/bot-users${qs ? `?${qs}` : ""}`);
    state.botUsers.items = res.items || [];
    state.botUsers.counts = res.counts || { pending: 0, approved: 0, blocked: 0, total: 0, by_platform: {} };
    updateBotUserCountsUI(state.botUsers.counts);
    renderBotUsersTable();
  } catch (err) {
    console.error("loadBotUsers error:", err);
  }
}

// ---------- Unified Logs Center (Consolidated KPI Tabs + Pagination) ----------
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
    desc: "피드, 자산 태그, 봇 채널, 브랜딩, 메시지 템플릿, DB 백업/복원 등 주요 변경 이력을 추적합니다.",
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
      { value: "bot_user", label: "봇 사용자" },
      { value: "ai_profile", label: "AI 프로필" },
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
  state.logsPagination.page = 1;
  document.querySelectorAll("#log-summary-grid .log-kpi-card").forEach((el) => {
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
    // Non-fatal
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

function renderLogsPagination() {
  const pag = document.getElementById("logs-pagination");
  if (!pag) return;
  const total = state.logsPagination.total || 0;
  const pageSize = state.logsPagination.page_size || 30;
  if (!total) {
    pag.innerHTML = "";
    return;
  }
  const totalPages = Math.max(1, Math.ceil(total / pageSize));
  const curPage = Math.min(state.logsPagination.page || 1, totalPages);
  pag.innerHTML = `
    <button type="button" class="btn btn-secondary btn-sm" id="logs-pg-prev" ${curPage <= 1 ? "disabled" : ""}>이전</button>
    <span class="muted small">${curPage} / ${totalPages} 페이지 (총 ${total}건)</span>
    <button type="button" class="btn btn-secondary btn-sm" id="logs-pg-next" ${curPage >= totalPages ? "disabled" : ""}>다음</button>
  `;
  document.getElementById("logs-pg-prev")?.addEventListener("click", () => {
    if (state.logsPagination.page > 1) {
      state.logsPagination.page -= 1;
      loadLogs();
    }
  });
  document.getElementById("logs-pg-next")?.addEventListener("click", () => {
    if (state.logsPagination.page < totalPages) {
      state.logsPagination.page += 1;
      loadLogs();
    }
  });
}

async function loadLogs() {
  const key = state.logTab || "delivery";
  const meta = LOG_TAB_META[key] || LOG_TAB_META.delivery;
  const statusF = document.getElementById("log-status-filter")?.value || "";
  const secF = document.getElementById("log-secondary-filter")?.value || "";
  const searchF = (document.getElementById("log-search-input")?.value || "").trim();
  const pageSize = state.logsPagination.page_size || 30;
  const offset = ((state.logsPagination.page || 1) - 1) * pageSize;

  const p = new URLSearchParams({
    limit: String(pageSize),
    offset: String(offset),
  });
  if (statusF) p.set("status", statusF);
  if (secF) p.set(meta.secondaryParam, secF);
  if (searchF) p.set("search", searchF);

  const [{ data: logs, headers }] = await Promise.all([apiWithHeaders(`${meta.endpoint}?${p.toString()}`), loadLogSummary()]);
  const totalHdr = headers.get("X-Total-Count");
  state.logsPagination.total = totalHdr !== null ? Number(totalHdr) : logs.length;

  const wrap = document.getElementById("logs-table-wrap");
  if (!logs.length) {
    wrap.innerHTML = `<div class="empty-state">조건에 해당하는 로그가 없습니다.</div>`;
    renderLogsPagination();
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
    renderLogsPagination();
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
    renderLogsPagination();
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
    renderLogsPagination();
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
    renderLogsPagination();
    return;
  }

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
  renderLogsPagination();
}

// ---------- Delivery Policy, Templates & Admin Settings ----------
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
    wrap.innerHTML = `<div class="empty-state" style="padding:20px 14px">등록된 알림 채널이 없습니다. <strong>봇 · 알림 &gt; 알림 채널 관리</strong>에서 채널을 먼저 추가해 주세요.</div>`;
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

function insertTokenAtCursor(textareaEl, token) {
  if (!textareaEl) return;
  const start = textareaEl.selectionStart ?? textareaEl.value.length;
  const end = textareaEl.selectionEnd ?? textareaEl.value.length;
  const before = textareaEl.value.slice(0, start);
  const after = textareaEl.value.slice(end);
  textareaEl.value = `${before}${token}${after}`;
  const nextPos = start + token.length;
  textareaEl.focus();
  textareaEl.setSelectionRange(nextPos, nextPos);
}

function renderTemplateVariableChips() {
  for (const kind of ["article", "cve"]) {
    const wrap = document.getElementById(`tpl-vars-${kind}`);
    const ta = document.getElementById(`tpl-${kind}-input`);
    if (!wrap) continue;
    const vars = state.templateEditor.variables[kind] || [];
    wrap.innerHTML = vars.map((v) =>
      `<button type="button" class="tpl-var-chip" data-token="${esc(v.token)}" title="${esc(v.label)} (${esc(v.token)})"><code>${esc(v.token)}</code> <span class="muted">${esc(v.label)}</span></button>`
    ).join("");
    wrap.querySelectorAll(".tpl-var-chip").forEach((btn) => {
      btn.addEventListener("click", () => {
        insertTokenAtCursor(ta, btn.dataset.token);
        scheduleTemplatePreview();
      });
    });
  }
}

function renderSafeTelegramPreviewHtml(rawTelegramHtml) {
  // Parse server-generated Telegram HTML via DOMParser and allow ONLY <b>, <code>, and safe http(s) <a href>
  const doc = new DOMParser().parseFromString(`<div>${rawTelegramHtml || ""}</div>`, "text/html");
  const walk = (node) => {
    if (node.nodeType === Node.TEXT_NODE) {
      return esc(node.textContent || "");
    }
    if (node.nodeType !== Node.ELEMENT_NODE) return "";
    const tag = node.tagName.toLowerCase();
    const inner = Array.from(node.childNodes).map(walk).join("");
    if (tag === "b" || tag === "strong") return `<strong>${inner}</strong>`;
    if (tag === "code") return `<code>${inner}</code>`;
    if (tag === "a") {
      const href = safeHttpUrl(node.getAttribute("href") || "");
      return href !== "#" ? `<a href="${esc(href)}" target="_blank" rel="noopener noreferrer">${inner}</a>` : inner;
    }
    return inner;
  };
  return walk(doc.body.firstElementChild || doc.body);
}

function renderTemplatePreviewBox() {
  const box = document.getElementById("tpl-preview-output");
  if (!box) return;
  const pData = state.templateEditor.lastPreview;
  if (!pData) {
    box.textContent = "미리보기를 불러오는 중...";
    return;
  }
  const plat = state.templateEditor.previewPlat || "telegram";
  if (plat === "telegram") {
    box.innerHTML = renderSafeTelegramPreviewHtml(pData.telegram_html || "");
    return;
  }
  if (plat === "synology") {
    const escaped = esc(pData.synology_text || "");
    box.innerHTML = escaped.replace(
      /&lt;(https?:\/\/[^|&\s]+)\|([^&]+?)&gt;/g,
      (_, url, label) => `<a href="${url}" target="_blank" rel="noopener noreferrer">${label}</a>`,
    );
    return;
  }
  // discord
  const dc = pData.discord_payload || {};
  const emb = (dc.embeds && dc.embeds[0]) || {};
  const colorHex = typeof emb.color === "number" ? `#${emb.color.toString(16).padStart(6, "0")}` : "var(--primary)";
  const fieldsHtml = (emb.fields || []).map((f) =>
    `<div style="margin-top:8px"><div class="small muted"><strong>${esc(f.name)}</strong></div><div>${esc(f.value)}</div></div>`
  ).join("");
  box.innerHTML = `
    <div class="small muted" style="margin-bottom:6px">발신자: <strong>${esc(dc.username || state.branding.effective_bot_name)}</strong></div>
    <div style="border-left:4px solid ${esc(colorHex)}; background:var(--bg-elevated); padding:12px 14px; border-radius:8px">
      <div style="font-weight:700; margin-bottom:6px">${esc(emb.title || "")}</div>
      <div>${esc(emb.description || "")}</div>
      ${fieldsHtml}
      <div class="muted small" style="margin-top:10px">${esc(emb.footer?.text || "")}</div>
    </div>
  `;
}

let tplPreviewTimer = null;
function scheduleTemplatePreview() {
  clearTimeout(tplPreviewTimer);
  tplPreviewTimer = setTimeout(() => refreshTemplatePreview(), 280);
}

async function refreshTemplatePreview() {
  const kind = state.templateEditor.kind || "article";
  const ta = document.getElementById(kind === "cve" ? "tpl-cve-input" : "tpl-article-input");
  const tplText = ta ? ta.value : "";
  try {
    const res = await api("/api/settings/templates/preview", {
      method: "POST",
      body: JSON.stringify({ kind, template: tplText }),
    });
    state.templateEditor.lastPreview = res;
    renderTemplatePreviewBox();
  } catch (err) {
    const box = document.getElementById("tpl-preview-output");
    if (box) box.textContent = `미리보기 오류: ${err.message}`;
  }
}

async function loadSettings() {
  const [s] = await Promise.all([api("/api/settings"), loadChannels()]);
  applyBrandingToDOM(s);

  const setVal = (id, val) => {
    const el = document.getElementById(id);
    if (el) el.value = val ?? "";
  };
  const setChk = (id, val) => {
    const el = document.getElementById(id);
    if (el) el.checked = Boolean(val);
  };

  setVal("set-poll-interval", s.poll_interval_minutes);
  setVal("set-urgent-keywords", s.urgent_keywords);
  setChk("set-urgent-require-asset", s.urgent_require_asset_match !== false);
  setVal("set-nvd-key", s.nvd_api_key || "");
  setChk("set-skip-initial", s.skip_initial_sync_notifications);
  setChk("set-auto-cve-enrich", s.auto_cve_enrich !== false);
  setVal("set-auto-cve-max", s.auto_cve_max_per_article || 5);
  setVal("set-public-base-url", s.public_base_url || "");

  setChk("set-ai-enabled", s.ai_summary_enabled !== false);
  setVal("set-ai-auto-mode", s.ai_auto_mode || s.ollama_auto_mode || "urgent");
  setChk("set-ai-extract-products", s.ai_extract_cve_products !== false);
  setVal("set-ai-prompt", s.ai_prompt || s.ollama_prompt || "");
  state.defaultAiPrompt = s.default_ai_prompt || "";

  setChk("set-auth-enabled", s.auth_enabled);
  setChk("bot-whitelist-enabled", s.bot_whitelist_enabled !== false);
  state.botWhitelistEnabled = s.bot_whitelist_enabled !== false;

  setVal("set-retention-ops", s.log_retention_days_ops ?? 90);
  setVal("set-retention-security", s.log_retention_days_security ?? 365);
  setVal("net-outbound-blocked", s.outbound_blocked_cidrs || "");
  setVal("net-outbound-allowed", s.outbound_allowed_cidrs || "");
  setVal("net-inbound-blocked", s.inbound_blocked_cidrs || "");
  setVal("net-trusted-proxies", s.trusted_proxy_cidrs || "");

  // Populate Branding form
  setVal("brand-name-input", s.brand_name || DEFAULT_BRANDING.brand_name);
  setVal("brand-subtitle-input", s.brand_subtitle ?? DEFAULT_BRANDING.brand_subtitle);
  setVal("brand-login-sub-input", s.brand_login_subtitle ?? DEFAULT_BRANDING.brand_login_subtitle);
  setVal("brand-bot-name-input", s.brand_bot_name || "");
  setVal("brand-icon-hidden", s.brand_icon || "🛡️");
  setVal("brand-icon-text-input", isSafeImageDataUrl(s.brand_icon) ? "" : (s.brand_icon || "🛡️"));
  updateBrandingLivePreview();

  // Populate Bot Message Templates editor
  if (s.default_bot_message_templates) {
    state.templateEditor.defaults = s.default_bot_message_templates;
  }
  if (s.template_variables) {
    state.templateEditor.variables = s.template_variables;
    renderTemplateVariableChips();
  }
  const customTpls = s.bot_message_templates || {};
  setVal("tpl-article-input", customTpls.article || state.templateEditor.defaults.article || "");
  setVal("tpl-cve-input", customTpls.cve || state.templateEditor.defaults.cve || "");

  if (s.channel_delivery_defaults) {
    state.deliveryDefaults = s.channel_delivery_defaults;
    populatePlatformDeliveryInputs(s.channel_delivery_defaults);
  }
  renderAdminChannelDeliveryTable();
}

// ---------- Multi-Provider AI Profiles & Priority Failover ----------
const AI_PROVIDER_META = {
  openai: {
    label: "OpenAI",
    badgeCls: "badge-info",
    baseUrlLabel: "Base URL (선택 — 기본값 https://api.openai.com/v1)",
    baseUrlPlaceholder: "https://api.openai.com/v1 (비워두면 기본값 사용)",
    baseUrlRequired: false,
    baseUrlHint: "공식 OpenAI API는 비워두면 https://api.openai.com/v1 엔드포인트로 자동 연결됩니다.",
    apiKeyLabel: "OpenAI API Key *",
    apiKeyPlaceholder: "sk-proj-...",
    apiKeyRequired: true,
    modelPlaceholder: "gpt-4o-mini",
    presetModels: ["gpt-4o-mini", "gpt-4.1-mini", "gpt-4.1-nano", "gpt-4o"],
  },
  google: {
    label: "Google Gemini",
    badgeCls: "badge-accent",
    baseUrlLabel: "Base URL (선택 — 기본값 https://generativelanguage.googleapis.com/v1beta)",
    baseUrlPlaceholder: "https://generativelanguage.googleapis.com/v1beta (비워두면 기본값 사용)",
    baseUrlRequired: false,
    baseUrlHint: "API Key는 URL 파라미터가 아닌 HTTP 보안 헤더(x-goog-api-key)로만 안전하게 전송됩니다.",
    apiKeyLabel: "Google AI Studio (Gemini) API Key *",
    apiKeyPlaceholder: "AIza...",
    apiKeyRequired: true,
    modelPlaceholder: "gemini-2.5-flash",
    presetModels: ["gemini-2.5-flash", "gemini-2.5-flash-lite", "gemini-2.0-flash", "gemini-2.5-pro"],
  },
  openai_compatible: {
    label: "OpenAI Compatible",
    badgeCls: "badge-source",
    baseUrlLabel: "호환 서버 Base URL (루트 URL 또는 /v1 모두 지원) *",
    baseUrlPlaceholder: "예: https://aiapi.ycyun.xyz 또는 https://openrouter.ai/api/v1",
    baseUrlRequired: true,
    baseUrlHint: "mlx-serve, vLLM, LM Studio, OpenRouter, Groq, DeepSeek 등을 지원합니다. 루트 주소(https://aiapi.ycyun.xyz/)만 입력해도 /v1 엔드포인트를 자동 탐색하며, 사설 IP로 해석되는 경우 '보안 · 접근 제어 > 네트워크 IP · CIDR'의 Outbound 허용 예외 대역에 IP/32를 추가하세요.",
    apiKeyLabel: "API Key (선택 — 인증 없는 mlx-serve / 로컬 vLLM은 비워두세요)",
    apiKeyPlaceholder: "Bearer API Key (선택)",
    apiKeyRequired: false,
    modelPlaceholder: "🔍 우측 '연결 · 모델 목록 조회' 클릭 또는 직접 입력",
    presetModels: ["deepseek-chat", "llama-3.3-70b-versatile", "qwen/qwen-2.5-72b-instruct"],
  },
  ollama: {
    label: "Ollama",
    badgeCls: "badge-muted",
    baseUrlLabel: "Ollama 서버 URL (기본값 http://localhost:11434)",
    baseUrlPlaceholder: "http://localhost:11434",
    baseUrlRequired: false,
    baseUrlHint: "로컬(127.0.0.1/localhost) 또는 사내 IP 사용 시 '보안 · 접근 제어 > 네트워크 IP · CIDR'의 Outbound 허용 예외 대역(예: 127.0.0.1/32) 등록이 필요합니다.",
    apiKeyLabel: "Bearer API Key (선택 — 리버스 프록시 인증 시에만 입력)",
    apiKeyPlaceholder: "일반 로컬 Ollama는 비워두세요",
    apiKeyRequired: false,
    modelPlaceholder: "llama3.2",
    presetModels: ["llama3.2", "qwen2.5:7b", "gemma2:9b", "exaone3.5:7.8b"],
  },
};

function renderAiProfileStatusBadge(p) {
  if (!p.enabled) {
    return `<span class="badge badge-muted">비활성</span>`;
  }
  if (p.in_cooldown && p.cooldown_remaining_sec > 0) {
    return `<span class="badge badge-warn" title="${esc(p.last_error || "")}">⏳ 쿨다운 (${p.cooldown_remaining_sec}초)</span>`;
  }
  if (p.last_status === "ok") {
    return `<span class="badge badge-ok" title="최근 성공: ${esc(fmtDate(p.last_used_at))}">✅ 정상</span>`;
  }
  if (p.last_status === "rate_limited") {
    return `<span class="badge badge-warn" title="${esc(p.last_error || "")}">⚠️ 한도초과 이력</span>`;
  }
  if (p.last_status === "error") {
    return `<span class="badge badge-urgent" title="${esc(p.last_error || "")}">❌ 오류</span>`;
  }
  return `<span class="badge badge-muted">대기 중</span>`;
}

async function loadAiProfiles() {
  try {
    const items = await api("/api/ai-profiles");
    state.aiProfiles = Array.isArray(items) ? items : [];
    renderAiProfilesList();
  } catch (err) {
    const wrap = document.getElementById("ai-profiles-list");
    if (wrap) {
      wrap.innerHTML = `<div class="error-box">AI 프로필 목록을 불러오지 못했습니다: ${esc(err.message)}</div>`;
    }
  }
}

function renderAiProfilesList() {
  const wrap = document.getElementById("ai-profiles-list");
  if (!wrap) return;
  const items = state.aiProfiles || [];
  if (!items.length) {
    wrap.innerHTML = `
      <div class="empty-state" style="padding:22px 16px">
        등록된 AI 프로필이 없습니다. 우측 상단의 <strong>+ AI 프로필 추가</strong> 버튼을 눌러 OpenAI, Google Gemini, OpenAI 호환 서버, 또는 로컬 Ollama를 우선순위별로 등록하세요.<br />
        <span class="muted small">(프로필이 없어도 원문 기반 구조화 요약은 정상 동작합니다.)</span>
      </div>
    `;
    return;
  }

  let activeRank = 0;
  wrap.innerHTML = items.map((p, idx) => {
    if (p.enabled) activeRank += 1;
    const meta = AI_PROVIDER_META[p.provider] || { label: p.provider, badgeCls: "badge-muted" };
    const rankTxt = p.enabled ? `${activeRank}순위` : `제외`;
    const keyBadge = p.api_key_set
      ? `🔑 <code>${esc(p.api_key)}</code>`
      : `🔓 키 없음`;
    const lastUsedTxt = p.last_used_at ? ` · 최근 호출: ${esc(fmtDate(p.last_used_at))}` : "";
    const errLine = p.last_error
      ? `<div class="small" style="color:var(--danger); margin-top:2px">최근 오류: ${esc(p.last_error)}</div>`
      : "";

    return `
      <div class="ai-profile-row ${p.enabled ? "" : "is-disabled"}" data-ai-id="${p.id}">
        <div class="ai-profile-left">
          <div class="ai-rank-col">
            <div class="ai-rank-btns">
              <button type="button" class="btn btn-secondary btn-sm ai-rank-btn btn-ai-up" data-id="${p.id}" title="우선순위 위로" ${idx === 0 ? "disabled" : ""}>▲</button>
              <button type="button" class="btn btn-secondary btn-sm ai-rank-btn btn-ai-down" data-id="${p.id}" title="우선순위 아래로" ${idx === items.length - 1 ? "disabled" : ""}>▼</button>
            </div>
            <span class="ai-priority-pill">${esc(rankTxt)}</span>
          </div>
          <div class="ai-profile-info">
            <div class="ai-profile-title-line">
              <span class="badge ${meta.badgeCls}">${esc(meta.label)}</span>
              <strong>${esc(p.name)}</strong>
              <code>${esc(p.model)}</code>
              ${renderAiProfileStatusBadge(p)}
            </div>
            <div class="ai-profile-meta-line">
              <span>${esc(p.effective_base_url)}</span> · <span>${keyBadge}</span>${lastUsedTxt}
            </div>
            ${errLine}
          </div>
        </div>
        <div class="inline-actions">
          <button type="button" class="btn btn-secondary btn-sm btn-ai-test" data-id="${p.id}">🧪 요약 테스트</button>
          <button type="button" class="btn btn-secondary btn-sm btn-ai-toggle" data-id="${p.id}">${p.enabled ? "끄기" : "켜기"}</button>
          <button type="button" class="btn btn-secondary btn-sm btn-ai-edit" data-id="${p.id}">수정</button>
          <button type="button" class="btn btn-danger-ghost btn-sm btn-ai-del" data-id="${p.id}">삭제</button>
        </div>
      </div>
    `;
  }).join("");

  wrap.querySelectorAll(".btn-ai-up").forEach((btn) => {
    btn.addEventListener("click", () => moveAiProfilePriority(Number(btn.dataset.id), -1));
  });
  wrap.querySelectorAll(".btn-ai-down").forEach((btn) => {
    btn.addEventListener("click", () => moveAiProfilePriority(Number(btn.dataset.id), 1));
  });
  wrap.querySelectorAll(".btn-ai-test").forEach((btn) => {
    btn.addEventListener("click", () => runAiProfileTest(Number(btn.dataset.id), btn));
  });
  wrap.querySelectorAll(".btn-ai-toggle").forEach((btn) => {
    btn.addEventListener("click", () => toggleAiProfileEnabled(Number(btn.dataset.id), btn));
  });
  wrap.querySelectorAll(".btn-ai-edit").forEach((btn) => {
    btn.addEventListener("click", (e) => {
      const target = state.aiProfiles.find((x) => x.id === Number(btn.dataset.id));
      if (target) openAiProfileModal(target, e.currentTarget);
    });
  });
  wrap.querySelectorAll(".btn-ai-del").forEach((btn) => {
    btn.addEventListener("click", () => deleteAiProfileItem(Number(btn.dataset.id)));
  });
}

async function moveAiProfilePriority(profileId, delta) {
  const cur = (state.aiProfiles || []).map((p) => p.id);
  const idx = cur.indexOf(profileId);
  const nextIdx = idx + delta;
  if (idx < 0 || nextIdx < 0 || nextIdx >= cur.length) return;
  [cur[idx], cur[nextIdx]] = [cur[nextIdx], cur[idx]];
  try {
    const updated = await api("/api/ai-profiles/reorder", {
      method: "POST",
      body: JSON.stringify({ ordered_ids: cur }),
    });
    state.aiProfiles = Array.isArray(updated) ? updated : [];
    renderAiProfilesList();
    showToast("AI 프로필 호출 우선순위가 변경되었습니다.", "ok");
  } catch (err) {
    showToast(err.message, "error");
  }
}

async function toggleAiProfileEnabled(profileId, btnEl) {
  const target = (state.aiProfiles || []).find((x) => x.id === profileId);
  if (!target) return;
  if (btnEl) btnEl.disabled = true;
  try {
    await api(`/api/ai-profiles/${profileId}`, {
      method: "PUT",
      body: JSON.stringify({ enabled: !target.enabled }),
    });
    await loadAiProfiles();
    showToast(target.enabled ? `'${target.name}' 프로필이 비활성화되었습니다.` : `'${target.name}' 프로필이 활성화되었습니다.`, "ok");
  } catch (err) {
    showToast(err.message, "error");
  } finally {
    if (btnEl) btnEl.disabled = false;
  }
}

async function deleteAiProfileItem(profileId) {
  const target = (state.aiProfiles || []).find((x) => x.id === profileId);
  if (!target) return;
  if (!confirm(`'${target.name}' AI 프로필을 삭제할까요?`)) return;
  try {
    await api(`/api/ai-profiles/${profileId}`, { method: "DELETE" });
    await loadAiProfiles();
    showToast(`'${target.name}' 프로필이 삭제되었습니다.`, "ok");
  } catch (err) {
    showToast(err.message, "error");
  }
}

async function runAiProfileTest(profileId, btnEl) {
  const outBox = document.getElementById("ai-profile-test-result");
  const origLabel = btnEl ? btnEl.textContent : "🧪 요약 테스트";
  if (btnEl) {
    btnEl.disabled = true;
    btnEl.textContent = "테스트 중...";
  }
  if (outBox) {
    outBox.classList.remove("hidden");
    outBox.textContent = "⏳ 샘플 보안 공지로 실제 3줄 요약 응답을 테스트하는 중...";
  }
  try {
    const res = await api(`/api/ai-profiles/${profileId}/test`, { method: "POST" });
    await loadAiProfiles();
    if (!outBox) return;
    if (res.ok) {
      outBox.innerHTML = `
        <div class="inline-actions" style="justify-content:space-between; margin-bottom:6px">
          <strong>✅ [${esc(res.profile_name)}] 요약 테스트 성공 (${esc(res.provider)} · <code>${esc(res.model)}</code>)</strong>
          <span class="badge badge-ok">${res.latency_ms}ms</span>
        </div>
        <div style="white-space:pre-wrap; font-size:0.86rem">${esc(res.summary_preview || res.summary || "")}</div>
      `;
      showToast(`'${res.profile_name}' 요약 테스트 성공 (${res.latency_ms}ms)`, "ok");
    } else {
      outBox.innerHTML = `
        <div style="color:var(--danger)"><strong>❌ [${esc(res.profile_name)}] 요약 테스트 실패 (${res.latency_ms}ms)</strong></div>
        <div class="small" style="color:var(--danger); margin-top:4px">${esc(res.error || "알 수 없는 오류")}</div>
      `;
      showToast(`테스트 실패: ${res.error}`, "error");
    }
  } catch (err) {
    if (outBox) {
      outBox.innerHTML = `<div style="color:var(--danger)">❌ 테스트 요청 오류: ${esc(err.message)}</div>`;
    }
    showToast(err.message, "error");
  } finally {
    if (btnEl) {
      btnEl.disabled = false;
      btnEl.textContent = origLabel;
    }
  }
}

function syncAiProfileProviderFields(editingProfile = null) {
  const provider = document.getElementById("ai-prof-provider")?.value || "openai";
  const meta = AI_PROVIDER_META[provider] || AI_PROVIDER_META.openai;

  const urlLabel = document.getElementById("ai-prof-base-url-label");
  const urlInput = document.getElementById("ai-prof-base-url");
  const urlHint = document.getElementById("ai-prof-base-url-hint");
  if (urlLabel) urlLabel.textContent = meta.baseUrlLabel;
  if (urlInput) {
    urlInput.placeholder = meta.baseUrlPlaceholder;
    urlInput.required = Boolean(meta.baseUrlRequired);
    if (!editingProfile && provider === "ollama" && !urlInput.value.trim()) {
      urlInput.value = "http://localhost:11434";
    } else if (!editingProfile && provider !== "ollama" && urlInput.value.trim() === "http://localhost:11434") {
      urlInput.value = "";
    }
  }
  if (urlHint) urlHint.textContent = meta.baseUrlHint;

  const keyLabel = document.getElementById("ai-prof-api-key-label");
  const keyInput = document.getElementById("ai-prof-api-key");
  const clearWrap = document.getElementById("ai-prof-clear-key-wrap");
  const clearChk = document.getElementById("ai-prof-clear-key");
  const hasStoredKey = Boolean(editingProfile && editingProfile.api_key_set);

  if (keyLabel) keyLabel.textContent = meta.apiKeyLabel;
  if (keyInput) {
    if (hasStoredKey) {
      keyInput.placeholder = `저장된 키 유지됨 (${editingProfile.api_key}) — 변경할 때만 새 키 입력`;
      keyInput.required = false;
    } else {
      keyInput.placeholder = meta.apiKeyPlaceholder;
      keyInput.required = Boolean(meta.apiKeyRequired);
    }
  }
  if (clearChk) clearChk.checked = false;
  if (clearWrap) {
    clearWrap.classList.toggle("hidden", !(hasStoredKey && !meta.apiKeyRequired));
  }

  const modelInput = document.getElementById("ai-prof-model");
  if (modelInput) {
    modelInput.placeholder = meta.modelPlaceholder;
  }

  const presetsWrap = document.getElementById("ai-prof-preset-chips");
  if (presetsWrap) {
    presetsWrap.innerHTML = `<span class="muted small">추천 모델:</span> ` + (meta.presetModels || []).map(
      (m) => `<button type="button" class="cve-chip ai-preset-chip" data-model="${esc(m)}">${esc(m)}</button>`,
    ).join(" ");
    presetsWrap.querySelectorAll(".ai-preset-chip").forEach((chip) => {
      chip.addEventListener("click", () => {
        if (modelInput) modelInput.value = chip.dataset.model || "";
      });
    });
  }
}

function openAiProfileModal(profile = null, triggerEl = null) {
  const isEdit = Boolean(profile && profile.id);
  document.getElementById("ai-profile-modal-title").textContent = isEdit
    ? `✏️ AI 프로필 수정 — ${profile.name}`
    : "🧠 새 AI 프로필 추가";
  document.getElementById("ai-prof-submit-btn").textContent = isEdit ? "변경사항 저장" : "프로필 추가";

  document.getElementById("ai-prof-id").value = isEdit ? String(profile.id) : "";
  document.getElementById("ai-prof-provider").value = isEdit ? profile.provider : "openai";
  document.getElementById("ai-prof-name").value = isEdit ? profile.name : "";
  document.getElementById("ai-prof-base-url").value = isEdit ? (profile.base_url || "") : "";
  document.getElementById("ai-prof-api-key").value = "";
  document.getElementById("ai-prof-model").value = isEdit ? profile.model : "";
  document.getElementById("ai-prof-enabled").checked = isEdit ? Boolean(profile.enabled) : true;

  const modelsOut = document.getElementById("ai-prof-models-result");
  if (modelsOut) modelsOut.textContent = "";

  syncAiProfileProviderFields(isEdit ? profile : null);
  openModal("ai-profile-modal", triggerEl);
}

function jumpToAssetCves(tag) {
  state.cveFilter.asset_impacted_only = false;
  state.cveFilter.asset_tag = tag;
  state.cveFilter.page = 1;
  const searchEl = document.getElementById("cve-list-search");
  if (searchEl) searchEl.value = "";
  setSelectValueSafely(document.getElementById("cve-asset-tag-filter"), tag);
  switchTab("cve");
}

function jumpToAssetDashboard(tag) {
  state.articles.source_group = "";
  state.articles.search = "";
  state.articles.urgent_only = false;
  state.articles.asset_impacted_only = false;
  state.articles.asset_tag = tag;
  state.articles.focus_id = null;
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
    "a[href]",
    "button:not([disabled])",
    'input:not([disabled]):not([type="hidden"])',
    "select:not([disabled])",
    "textarea:not([disabled])",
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

function closeModal(modalId, { restoreRoute = true } = {}) {
  const modalEl = document.getElementById(modalId);
  if (!modalEl) return;
  modalEl.classList.add("hidden");
  const idx = state.modalStack.findIndex((entry) => entry.modalId === modalId);
  let opener = null;
  if (idx !== -1) {
    opener = state.modalStack[idx].opener;
    state.modalStack.splice(idx, 1);
  }

  if (modalId === "cve-detail-modal" && restoreRoute) {
    if (window.location.pathname.toLowerCase().startsWith("/cve/")) {
      const backUrl = state.cveModalReturnUrl || TAB_PATHS[state.tab] || "/cve";
      pushRoute(backUrl, false);
    }
    const curTitle = TAB_TITLES[state.tab] || state.branding.brand_name;
    document.title = `${curTitle} — ${state.branding.brand_name}`;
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
      listEl.innerHTML = `<div class="muted small" style="padding:6px 4px">등록된 알림 채널이 없습니다. '알림 채널 관리'에서 채널을 먼저 추가하세요.</div>`;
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

  // Sidebar items & collapsible submenu toggles
  document.querySelectorAll(".nav-item, .nav-subitem").forEach((el) => {
    el.addEventListener("click", (e) => {
      if (!isPlainLeftClick(e)) return;
      e.preventDefault();
      setMobileDrawerOpen(false);
      switchTab(el.dataset.tab);
    });
  });

  document.querySelectorAll(".nav-group-toggle").forEach((btn) => {
    btn.addEventListener("click", () => {
      const groupName = btn.dataset.groupToggle;
      const isExpanded = btn.getAttribute("aria-expanded") === "true";
      setSidebarGroupExpanded(groupName, !isExpanded);
    });
  });

  // Generic subtab bars
  document.querySelectorAll(".subtab-bar[data-subtab-group]").forEach((bar) => {
    const groupName = bar.dataset.subtabGroup;
    bar.querySelectorAll(".subtab-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        selectSubtab(groupName, btn.dataset.subtab, { updateUrl: true });
      });
    });
  });

  on("mobile-menu-btn", "click", toggleSidebarSlide);
  on("sidebar-backdrop", "click", () => setMobileDrawerOpen(false));
  window.addEventListener("resize", syncSidebarAria);

  // Topbar quick CVE & Sync all
  on("quick-cve-form", "submit", (e) => {
    e.preventDefault();
    const val = document.getElementById("quick-cve-input").value.trim();
    if (val) openCveDetail(val, false, { triggerEl: e.submitter || e.currentTarget });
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

  // Dashboard filters & view mode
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
  document.querySelectorAll("#article-view-mode-group .view-mode-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      const mode = btn.dataset.viewMode === "compact" ? "compact" : "card";
      state.articles.view_mode = mode;
      state.articles.page = 1;
      localStorage.setItem("vw_article_view_mode", mode);
      syncArticleViewModeUI();
      loadArticles();
    });
  });

  // CVE tab
  on("cve-lookup-form", "submit", (e) => {
    e.preventDefault();
    const val = document.getElementById("cve-lookup-input").value.trim();
    if (val) openCveDetail(val, false, { triggerEl: e.submitter || e.currentTarget });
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

  // Assets tab & modals
  on("open-asset-create-modal-btn", "click", (e) => {
    document.getElementById("asset-create-form")?.reset();
    document.getElementById("rpm-preview-box")?.classList.add("hidden");
    openModal("asset-create-modal", e.currentTarget);
  });
  on("modal-open-asset-help-btn", "click", (e) => {
    openModal("asset-help-modal", e.currentTarget);
  });
  document.querySelectorAll("#asset-filter-pills .pill").forEach((pill) => {
    pill.addEventListener("click", () => {
      document.querySelectorAll("#asset-filter-pills .pill").forEach((x) => x.classList.remove("active"));
      pill.classList.add("active");
      state.assetFilter.mode = pill.dataset.assetFilter || "all";
      renderAssetProfilesGrid();
    });
  });
  on("asset-profile-search", "input", (e) => {
    state.assetFilter.search = e.target.value || "";
    renderAssetProfilesGrid();
  });
  on("asset-rpm-file", "change", async (e) => {
    const file = e.target.files?.[0];
    if (!file) return;
    document.getElementById("asset-rpm-text").value = await file.text();
    showToast(`${file.name} 파일을 불러왔습니다.`, "ok");
  });
  on("preview-rpm-btn", "click", async () => {
    const txt = document.getElementById("asset-rpm-text").value;
    if (!txt.trim()) {
      showToast("먼저 패키지 목록을 붙여넣어 주세요.", "error");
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
      closeModal("asset-create-modal");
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
  on("asset-reimport-btn", "click", (e) => {
    if (!state.selectedAssetProfile) return;
    document.getElementById("reimport-profile-id").value = state.selectedAssetProfile.id;
    document.getElementById("reimport-modal-title").textContent = `🎯 ${state.selectedAssetProfile.tag} — 패키지 목록 갱신`;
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
        document.getElementById("asset-packages-title").textContent = `🎯 ${updated.tag} — 설치 패키지 목록`;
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

  // Channels & Synology callback guide
  on("toggle-synology-guide-btn", "click", () => {
    document.getElementById("synology-guide-banner")?.classList.toggle("hidden");
  });
  on("open-add-channel-btn", "click", (e) => openChannelModal(null, e.currentTarget));
  on("ch-platform", "change", (e) => togglePlatformFields(e.target.value));
  on("copy-synology-url-btn", "click", async () => {
    const txt = document.getElementById("synology-callback-url").textContent;
    try { await copyTextToClipboard(txt); showToast("콜백 URL이 복사되었습니다.", "ok"); } catch { showToast(txt, "info"); }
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
    config.bot_whitelist_mode = document.getElementById("ch-whitelist-mode").value || "inherit";
    config.send_interval_sec = parseOptionalNumber(document.getElementById("ch-send-interval").value, false);
    config.retry_delay_sec = parseOptionalNumber(document.getElementById("ch-retry-delay").value, false);
    config.max_retries = parseOptionalNumber(document.getElementById("ch-max-retries").value, true);
    config.custom_article_template = document.getElementById("ch-custom-article-tpl").value.trim();
    config.custom_cve_template = document.getElementById("ch-custom-cve-tpl").value.trim();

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

  // Bot Users Whitelist & Per-Channel Management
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
      await loadChannels();
      showToast(
        state.botWhitelistEnabled
          ? "전역 기본 화이트리스트가 활성화되었습니다."
          : "전역 기본 화이트리스트가 비활성화되었습니다 (개별 ON 채널은 유지).",
        "ok",
      );
    } catch (err) {
      el.checked = !enabled;
      showToast(err.message, "error");
    } finally {
      el.disabled = false;
    }
  });
  document.querySelectorAll("#bot-platform-subtabs .subtab-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.botUsers.platformFilter = btn.dataset.botPlat || "";
      state.botUsers.channelFilter = "";
      syncBotUserPlatformSubtabsUI();
      pushRoute(
        state.botUsers.platformFilter
          ? `/channels/users?platform=${encodeURIComponent(state.botUsers.platformFilter)}`
          : "/channels/users",
        true,
      );
      loadBotUsers();
    });
  });
  document.querySelectorAll("#bot-user-status-pills .pill").forEach((pill) => {
    pill.addEventListener("click", () => {
      document.querySelectorAll("#bot-user-status-pills .pill").forEach((x) => x.classList.remove("active"));
      pill.classList.add("active");
      state.botUsers.statusFilter = pill.dataset.status || "";
      loadBotUsers();
    });
  });
  on("bot-user-channel-filter", "change", (e) => {
    state.botUsers.channelFilter = e.target.value;
    loadBotUsers();
  });
  on("bot-add-platform", "change", () => syncBotAddChannelDropdown());
  on("refresh-bot-users-btn", "click", () => { loadChannels(); loadBotUsers(); });
  on("bot-user-add-form", "submit", async (e) => {
    e.preventDefault();
    const payload = {
      platform: document.getElementById("bot-add-platform").value,
      channel_id: Number(document.getElementById("bot-add-channel").value || 0),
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
      document.getElementById("bot-add-user-id").value = "";
      document.getElementById("bot-add-username").value = "";
      document.getElementById("bot-add-note").value = "";
      document.getElementById("bot-add-status").value = "approved";
      showToast("봇 사용자가 등록되었습니다.", "ok");
      await loadBotUsers();
    } catch (err) {
      showToast(err.message, "error");
    }
  });

  // Delivery Policy & Bot Message Templates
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

  document.querySelectorAll("#tpl-kind-pills .pill").forEach((pill) => {
    pill.addEventListener("click", () => {
      const kind = pill.dataset.tplKind === "cve" ? "cve" : "article";
      state.templateEditor.kind = kind;
      document.querySelectorAll("#tpl-kind-pills .pill").forEach((x) => x.classList.toggle("active", x === pill));
      document.getElementById("tpl-editor-article")?.classList.toggle("hidden", kind !== "article");
      document.getElementById("tpl-editor-cve")?.classList.toggle("hidden", kind !== "cve");
      refreshTemplatePreview();
    });
  });
  document.querySelectorAll("#tpl-preview-plat-pills .pill").forEach((pill) => {
    pill.addEventListener("click", () => {
      state.templateEditor.previewPlat = pill.dataset.previewPlat || "telegram";
      document.querySelectorAll("#tpl-preview-plat-pills .pill").forEach((x) => x.classList.toggle("active", x === pill));
      renderTemplatePreviewBox();
    });
  });
  on("tpl-article-input", "input", scheduleTemplatePreview);
  on("tpl-cve-input", "input", scheduleTemplatePreview);
  on("tpl-preview-article-btn", "click", refreshTemplatePreview);
  on("tpl-preview-cve-btn", "click", refreshTemplatePreview);
  on("tpl-reset-article-btn", "click", () => {
    document.getElementById("tpl-article-input").value = state.templateEditor.defaults.article || "";
    refreshTemplatePreview();
  });
  on("tpl-reset-cve-btn", "click", () => {
    document.getElementById("tpl-cve-input").value = state.templateEditor.defaults.cve || "";
    refreshTemplatePreview();
  });
  on("bot-templates-form", "submit", async (e) => {
    e.preventDefault();
    try {
      const updated = await api("/api/settings", {
        method: "PUT",
        body: JSON.stringify({
          bot_message_templates: {
            article: document.getElementById("tpl-article-input").value,
            cve: document.getElementById("tpl-cve-input").value,
          },
        }),
      });
      const customTpls = updated.bot_message_templates || {};
      document.getElementById("tpl-article-input").value = customTpls.article || state.templateEditor.defaults.article || "";
      document.getElementById("tpl-cve-input").value = customTpls.cve || state.templateEditor.defaults.cve || "";
      showToast("전역 봇 메시지 템플릿이 저장되었습니다.", "ok");
      refreshTemplatePreview();
    } catch (err) {
      showToast(err.message, "error");
    }
  });

  // Unified Logs Center
  document.querySelectorAll("#log-summary-grid .log-kpi-card").forEach((el) => {
    el.addEventListener("click", () => selectLogSubTab(el.dataset.logTab));
  });
  on("log-status-filter", "change", () => { state.logsPagination.page = 1; loadLogs(); });
  on("log-secondary-filter", "change", () => { state.logsPagination.page = 1; loadLogs(); });
  on("log-page-size", "change", (e) => {
    state.logsPagination.page_size = Number(e.target.value) || 30;
    state.logsPagination.page = 1;
    loadLogs();
  });
  let logSearchTimer = null;
  on("log-search-input", "input", () => {
    clearTimeout(logSearchTimer);
    logSearchTimer = setTimeout(() => {
      state.logsPagination.page = 1;
      loadLogs();
    }, 220);
  });
  on("refresh-logs-btn", "click", loadLogs);
  on("clear-logs-btn", "click", async () => {
    const key = state.logTab || "delivery";
    const meta = LOG_TAB_META[key] || LOG_TAB_META.delivery;
    if (!confirm(`${meta.clearLabel}를 삭제할까요?`)) return;
    await api(meta.endpoint, { method: "DELETE" });
    showToast("로그가 초기화되었습니다.", "ok");
    state.logsPagination.page = 1;
    await loadLogs();
    if (key === "delivery") loadStats();
  });

  // Admin: Branding Form
  for (const id of ["brand-name-input", "brand-subtitle-input", "brand-login-sub-input", "brand-bot-name-input"]) {
    on(id, "input", updateBrandingLivePreview);
  }
  document.querySelectorAll("#brand-emoji-presets [data-emoji]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const emoji = btn.dataset.emoji || "🛡️";
      document.getElementById("brand-icon-hidden").value = emoji;
      document.getElementById("brand-icon-text-input").value = emoji;
      const fileInput = document.getElementById("brand-logo-file-input");
      if (fileInput) fileInput.value = "";
      updateBrandingLivePreview();
    });
  });
  on("brand-icon-text-input", "input", (e) => {
    const val = e.target.value.trim();
    if (val) {
      document.getElementById("brand-icon-hidden").value = val;
      const fileInput = document.getElementById("brand-logo-file-input");
      if (fileInput) fileInput.value = "";
      updateBrandingLivePreview();
    }
  });
  on("brand-logo-file-input", "change", (e) => {
    const file = e.target.files?.[0];
    if (!file) return;
    if (file.size > 128 * 1024) {
      showToast("로고 이미지는 128KB 이하 파일만 업로드할 수 있습니다.", "error");
      e.target.value = "";
      return;
    }
    const reader = new FileReader();
    reader.onload = () => {
      const dataUrl = String(reader.result || "");
      if (!isSafeImageDataUrl(dataUrl)) {
        showToast("PNG, JPEG, WebP, GIF 형식의 이미지만 사용할 수 있습니다.", "error");
        e.target.value = "";
        return;
      }
      document.getElementById("brand-icon-hidden").value = dataUrl;
      document.getElementById("brand-icon-text-input").value = "";
      updateBrandingLivePreview();
    };
    reader.readAsDataURL(file);
  });
  on("clear-brand-logo-btn", "click", () => {
    document.getElementById("brand-icon-hidden").value = "🛡️";
    document.getElementById("brand-icon-text-input").value = "🛡️";
    const fileInput = document.getElementById("brand-logo-file-input");
    if (fileInput) fileInput.value = "";
    updateBrandingLivePreview();
  });
  on("reset-branding-btn", "click", async () => {
    if (!confirm("브랜딩 설정을 기본값(VulnWatch)으로 복원할까요?")) return;
    try {
      const updated = await api("/api/settings", {
        method: "PUT",
        body: JSON.stringify({
          brand_name: DEFAULT_BRANDING.brand_name,
          brand_subtitle: DEFAULT_BRANDING.brand_subtitle,
          brand_login_subtitle: DEFAULT_BRANDING.brand_login_subtitle,
          brand_icon: DEFAULT_BRANDING.brand_icon,
          brand_bot_name: "",
        }),
      });
      applyBrandingToDOM(updated);
      await loadSettings();
      showToast("기본 브랜딩(VulnWatch)으로 복원되었습니다.", "ok");
    } catch (err) {
      showToast(err.message, "error");
    }
  });
  on("branding-settings-form", "submit", async (e) => {
    e.preventDefault();
    try {
      const updated = await api("/api/settings", {
        method: "PUT",
        body: JSON.stringify({
          brand_name: document.getElementById("brand-name-input").value.trim(),
          brand_subtitle: document.getElementById("brand-subtitle-input").value.trim(),
          brand_login_subtitle: document.getElementById("brand-login-sub-input").value.trim(),
          brand_bot_name: document.getElementById("brand-bot-name-input").value.trim(),
          brand_icon: document.getElementById("brand-icon-hidden").value.trim() || "🛡️",
        }),
      });
      applyBrandingToDOM(updated);
      showToast(`브랜딩 설정이 '${updated.brand_name}'(으)로 저장되었습니다.`, "ok");
    } catch (err) {
      showToast(err.message, "error");
    }
  });

  // Admin: Independent Split Forms (Collection / CVE API / Ollama / Log Retention)
  on("collection-policy-form", "submit", async (e) => {
    e.preventDefault();
    try {
      await api("/api/settings", {
        method: "PUT",
        body: JSON.stringify({
          poll_interval_minutes: Number(document.getElementById("set-poll-interval").value),
          skip_initial_sync_notifications: document.getElementById("set-skip-initial").checked,
          urgent_keywords: document.getElementById("set-urgent-keywords").value,
          urgent_require_asset_match: document.getElementById("set-urgent-require-asset").checked,
        }),
      });
      await loadStats();
      showToast("RSS 수집 주기 및 긴급 판정 정책이 저장되었습니다.", "ok");
    } catch (err) {
      showToast(err.message, "error");
    }
  });

  on("cve-api-settings-form", "submit", async (e) => {
    e.preventDefault();
    try {
      const updated = await api("/api/settings", {
        method: "PUT",
        body: JSON.stringify({
          public_base_url: document.getElementById("set-public-base-url").value.trim(),
          nvd_api_key: document.getElementById("set-nvd-key").value,
          auto_cve_enrich: document.getElementById("set-auto-cve-enrich").checked,
          auto_cve_max_per_article: Number(document.getElementById("set-auto-cve-max").value || 5),
        }),
      });
      document.getElementById("set-public-base-url").value = updated.public_base_url || "";
      document.getElementById("set-nvd-key").value = updated.nvd_api_key || "";
      showToast("CVE 분석 및 외부 연동 설정이 저장되었습니다.", "ok");
    } catch (err) {
      showToast(err.message, "error");
    }
  });

  on("ai-global-settings-form", "submit", async (e) => {
    e.preventDefault();
    try {
      const updated = await api("/api/settings", {
        method: "PUT",
        body: JSON.stringify({
          ai_summary_enabled: document.getElementById("set-ai-enabled").checked,
          ai_auto_mode: document.getElementById("set-ai-auto-mode").value,
          ai_extract_cve_products: document.getElementById("set-ai-extract-products").checked,
          ai_prompt: document.getElementById("set-ai-prompt").value,
        }),
      });
      if (updated.default_ai_prompt) {
        state.defaultAiPrompt = updated.default_ai_prompt;
      }
      showToast("전역 AI 요약 동작 및 프롬프트 설정이 저장되었습니다.", "ok");
    } catch (err) {
      showToast(err.message, "error");
    }
  });

  on("reset-ai-prompt-btn", "click", () => {
    const promptEl = document.getElementById("set-ai-prompt");
    if (promptEl && state.defaultAiPrompt) {
      promptEl.value = state.defaultAiPrompt;
      showToast("기본 한국어 3줄 요약 프롬프트로 복원되었습니다. 저장 버튼을 눌러 적용하세요.", "info");
    }
  });

  on("open-add-ai-profile-btn", "click", (e) => openAiProfileModal(null, e.currentTarget));
  on("ai-prof-provider", "change", () => {
    const curId = Number(document.getElementById("ai-prof-id")?.value || 0);
    const existing = curId ? (state.aiProfiles || []).find((x) => x.id === curId) : null;
    const out = document.getElementById("ai-prof-models-result");
    if (out) out.textContent = "";
    syncAiProfileProviderFields(existing);
  });

  on("ai-prof-probe-models-btn", "click", async (e) => {
    const btn = e.currentTarget;
    const curId = Number(document.getElementById("ai-prof-id")?.value || 0);
    const provider = document.getElementById("ai-prof-provider").value;
    const baseUrl = document.getElementById("ai-prof-base-url").value.trim();
    const apiKey = document.getElementById("ai-prof-api-key").value.trim();
    const out = document.getElementById("ai-prof-models-result");
    if (out) out.textContent = "⏳ 프로바이더 연결 및 사용 가능한 모델 목록 조회 중...";
    btn.disabled = true;
    try {
      const res = await api("/api/ai-profiles/models", {
        method: "POST",
        body: JSON.stringify({
          provider,
          base_url: baseUrl,
          api_key: apiKey,
          profile_id: curId || null,
        }),
      });
      if (!out) return;
      if (res.ok) {
        const models = (res.models || []).slice(0, 30);
        const modelInput = document.getElementById("ai-prof-model");
        if (models.length && modelInput && !modelInput.value.trim()) {
          modelInput.value = models[0];
        }
        const moreTxt = (res.models || []).length > 30 ? ` <span class="muted">(+${res.models.length - 30}개 더 있음)</span>` : "";
        out.innerHTML = `✅ 연결 성공! 조회된 모델 (클릭하여 선택): ` + (
          models.length
            ? models.map((m) => `<button type="button" class="cve-chip ai-probed-pick" data-m="${esc(m)}">${esc(m)}</button>`).join(" ") + moreTxt
            : "모델 목록이 비어 있습니다 (모델명을 직접 입력하세요)."
        );
        out.querySelectorAll(".ai-probed-pick").forEach((b) => {
          b.addEventListener("click", () => {
            document.getElementById("ai-prof-model").value = b.dataset.m || "";
          });
        });
      } else {
        out.innerHTML = `<span style="color:var(--danger)">⚠️ 연결 실패: ${esc(res.error || "알 수 없는 오류")}</span>`;
      }
    } catch (err) {
      if (out) out.innerHTML = `<span style="color:var(--danger)">⚠️ 조회 오류: ${esc(err.message)}</span>`;
    } finally {
      btn.disabled = false;
    }
  });

  on("ai-profile-form", "submit", async (e) => {
    e.preventDefault();
    const id = document.getElementById("ai-prof-id").value.trim();
    const payload = {
      provider: document.getElementById("ai-prof-provider").value,
      name: document.getElementById("ai-prof-name").value.trim(),
      base_url: document.getElementById("ai-prof-base-url").value.trim(),
      api_key: document.getElementById("ai-prof-api-key").value.trim(),
      model: document.getElementById("ai-prof-model").value.trim(),
      enabled: document.getElementById("ai-prof-enabled").checked,
    };
    if (id) {
      payload.clear_api_key = Boolean(document.getElementById("ai-prof-clear-key")?.checked);
    }
    const submitBtn = document.getElementById("ai-prof-submit-btn");
    if (submitBtn) submitBtn.disabled = true;
    try {
      await api(id ? `/api/ai-profiles/${encodeURIComponent(id)}` : "/api/ai-profiles", {
        method: id ? "PUT" : "POST",
        body: JSON.stringify(payload),
      });
      closeModal("ai-profile-modal");
      await loadAiProfiles();
      showToast(id ? "AI 프로필이 수정되었습니다." : "새 AI 프로필이 우선순위 체인에 추가되었습니다.", "ok");
    } catch (err) {
      showToast(err.message, "error");
    } finally {
      if (submitBtn) submitBtn.disabled = false;
    }
  });

  on("log-retention-form", "submit", async (e) => {
    e.preventDefault();
    try {
      const updated = await api("/api/settings", {
        method: "PUT",
        body: JSON.stringify({
          log_retention_days_ops: Number(document.getElementById("set-retention-ops").value ?? 90),
          log_retention_days_security: Number(document.getElementById("set-retention-security").value ?? 365),
        }),
      });
      document.getElementById("set-retention-ops").value = updated.log_retention_days_ops ?? 90;
      document.getElementById("set-retention-security").value = updated.log_retention_days_security ?? 365;
      showToast("로그 자동 보존 주기가 저장되었습니다.", "ok");
    } catch (err) {
      showToast(err.message, "error");
    }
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
