"use strict";

const TOKEN_KEY = `malre-token-${location.host}`;
const MODEL_KEY = `marlen-selected-model-${location.host}`;
const SWARM_KEY = `marlen-swarm-enabled-${location.host}`;
const WORKER_MODEL_KEY = `marlen-worker-model-${location.host}`;
const PERMISSION_MODE_KEY = `marlen-permission-mode-${location.host}`;
const THEME_KEY = `marlen-theme-${location.host}`;
const LANGUAGE_KEY = "marlen-ui-language";
let storedLanguage = "ru";
try { if (["ru", "en"].includes(localStorage.getItem(LANGUAGE_KEY))) storedLanguage = localStorage.getItem(LANGUAGE_KEY); } catch (_) { /* optional storage */ }
let storedTheme = "light";
try { if (localStorage.getItem(THEME_KEY) === "dark") storedTheme = "dark"; } catch (_) { /* optional storage */ }
let storedPermissionMode = "always";
try {
  const saved = localStorage.getItem(PERMISSION_MODE_KEY);
  if (["always", "needed", "never"].includes(saved)) storedPermissionMode = saved;
} catch (_) { /* optional storage */ }
const params = new URLSearchParams(location.search);
let initialToken = params.get("token") || "";
try {
  initialToken = initialToken || sessionStorage.getItem(TOKEN_KEY) || "";
  if (initialToken) sessionStorage.setItem(TOKEN_KEY, initialToken);
} catch (_) { /* sessionStorage can be unavailable in hardened browsers */ }
if (location.search) history.replaceState({}, "", `${location.pathname}${location.hash}`);
let storedModel = null;
try { storedModel = JSON.parse(localStorage.getItem(MODEL_KEY) || "null"); } catch (_) { /* invalid or unavailable storage */ }
let storedSwarm = false;
let storedWorkerModel = null;
try {
  storedSwarm = localStorage.getItem(SWARM_KEY) === "true";
  storedWorkerModel = JSON.parse(localStorage.getItem(WORKER_MODEL_KEY) || "null");
} catch (_) { /* optional storage */ }

const state = {
  token: initialToken,
  route: "analysis",
  caseId: "",
  activeAnalysis: null,
  overview: null,
  cases: [],
  samples: [],
  models: [],
  defaultModel: null,
  selectedModel: storedModel,
  modelSelectionTarget: "coordinator",
  swarmEnabled: storedSwarm,
  workerModel: storedWorkerModel,
  permissionMode: storedPermissionMode,
  theme: storedTheme,
  language: storedLanguage,
  uiPreferences: null,
  reportPreview: null,
  reportObjectUrls: [],
  reportZoom: 2,
  jobs: [],
  currentCase: null,
  caseDataSignature: "",
  caseRenderedSignature: "",
  casesSignature: "",
  samplesSignature: "",
  remnuxSignature: "",
  refreshing: false,
  autoIntake: false,
  chatDraft: "",
  chatSending: false,
  pendingPermissionIDs: new Set(),
  pendingPermissionRequests: [],
  virusTotalKeyEditing: "",
  scrollToPendingPermission: false,
  knownJobStates: new Map(),
  initialized: false,
};

let jobStreamKey = "";
let jobStreamController = null;
let jobStreamReconnect = null;

const t = (value) => window.MARLEN_I18N.translate(state.language, value);
// Backend text is translated only on an exact dictionary match. Unknown event text,
// sample names, Evidence, model output, and other untrusted values stay verbatim.
const tMessage = (value) => window.MARLEN_I18N.translateExact(state.language, value);

const ROUTES = {
  analysis: ["Анализы", "Загрузите файл — анализ начнётся автоматически"],
  samples: ["Образцы", "Все файлы и готовые отчёты"],
  case: ["Анализ", "Исследование образца"],
  sandbox: ["Песочница", "Изолированная среда для запуска файлов"],
};

const $ = (selector, root = document) => root.querySelector(selector);
const $$ = (selector, root = document) => [...root.querySelectorAll(selector)];
const escapeHtml = (value) => String(value ?? "").replace(/[&<>"']/g, (char) => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"})[char]);
const shortHash = (value, length = 14) => value ? `${value.slice(0, length)}…` : "—";
const formatBytes = (value) => {
  const bytes = Number(value || 0);
  if (!Number.isFinite(bytes)) return "—";
  const units = ["B", "KiB", "MiB", "GiB"];
  let index = 0, size = bytes;
  while (size >= 1024 && index < units.length - 1) { size /= 1024; index += 1; }
  return `${size.toFixed(index ? 1 : 0)} ${units[index]}`;
};
const formatDate = (value) => {
  if (!value) return "—";
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? String(value) : date.toLocaleString(state.language === "en" ? "en-US" : "ru-RU", { day:"2-digit", month:"2-digit", hour:"2-digit", minute:"2-digit", second:"2-digit" });
};
const badge = (value, label = "") => `<span class="badge ${escapeHtml(value || "unknown")}">${escapeHtml(label ? t(label) : label || value || "unknown")}</span>`;
const emptyState = (title, text) => `<div class="empty-state"><strong>${escapeHtml(t(title))}</strong>${escapeHtml(t(text))}</div>`;
const jobLabel = (action) => t(({pipeline:"Анализ файла",triage:"Проверка файла",iocs:"Поиск индикаторов",dynamic:"Запуск в песочнице",card:"Отчёт",chat:"Сообщение",verify:"Проверка целостности",summary:"Сводка","remnux-check":"Проверка песочницы","remnux-prepare":"Подготовка песочницы"})[action] || action);

function applyLanguage(language) {
  state.language = language === "en" ? "en" : "ru";
  document.documentElement.lang = state.language;
  try { localStorage.setItem(LANGUAGE_KEY, state.language); } catch (_) { /* optional storage */ }
  window.MARLEN_I18N.translateStatic(state.language);
  state.casesSignature = "";
  state.samplesSignature = "";
  state.caseRenderedSignature = "";
  state.remnuxSignature = "";
  const button = $("#language-toggle");
  if (button) {
    button.textContent = state.language === "en" ? "RU" : "EN";
    button.title = t(state.language === "en" ? "Переключить на русский" : "Переключить на английский");
    button.setAttribute("aria-label", button.title);
  }
  if (state.overview?.workspace) $("#workspace-path").textContent = state.overview.workspace;
  if (state.reportPreview) $("#report-page-label").textContent = `${state.reportPreview.pageCount} ${t("страниц")}`;
  renderModelPicker();
  renderVariantPicker();
}

function applyTheme(theme) {
  state.theme = theme === "dark" ? "dark" : "light";
  document.documentElement.dataset.theme = state.theme;
  try { localStorage.setItem(THEME_KEY, state.theme); } catch (_) { /* optional storage */ }
  const button = $("#theme-toggle");
  if (button) button.textContent = t(`Тема: ${state.theme === "dark" ? "тёмная" : "светлая"}`);
}

async function loadUIPreferences() {
  const preferences = await api("/api/ui-preferences");
  state.uiPreferences = preferences;
  applyLanguage(preferences.language);
  applyTheme(preferences.theme);
  renderRoute();
  if (!preferences.setup_complete) showSetup();
}

async function saveThemePreference(theme, setupComplete = true, workspace = "", remnuxPassword = "") {
  const response = await api("/api/ui-preferences", {method:"POST", json:{theme, language:state.language, setup_complete:setupComplete, workspace, remnux_password:remnuxPassword}});
  state.uiPreferences = response;
  applyTheme(theme);
  return response;
}

async function saveLanguagePreference(language) {
  const response = await api("/api/ui-preferences", {method:"POST", json:{language}});
  state.uiPreferences = response;
  applyLanguage(language);
  applyTheme(state.theme);
  renderRoute();
  return response;
}

function showSetup() {
  $("#setup-workspace").value = state.overview?.workspace || "";
  applyTheme(state.theme);
  $("#setup-dialog").showModal();
}

applyLanguage(state.language);
applyTheme(state.theme);

function showAuth() {
  const dialog = $("#auth-dialog");
  if (!dialog.open) dialog.showModal();
}

function toast(message, type = "info", detail = "") {
  const item = document.createElement("div");
  item.className = `toast ${type}`;
  const text = document.createElement("span");
  text.textContent = t(message);
  item.append(text);
  if (detail) {
    const small = document.createElement("small");
    small.textContent = tMessage(detail);
    item.append(small);
  }
  $("#toast-region").append(item);
  setTimeout(() => item.remove(), type === "error" ? 8000 : 4500);
}

async function api(path, options = {}) {
  const headers = new Headers(options.headers || {});
  headers.set("X-Malre-Token", state.token);
  if (options.json !== undefined) {
    headers.set("Content-Type", "application/json");
    options.body = JSON.stringify(options.json);
  }
  const response = await fetch(path, {...options, headers});
  if (response.status === 401) showAuth();
  const contentType = response.headers.get("Content-Type") || "";
  const payload = contentType.includes("application/json") ? await response.json() : null;
  if (!response.ok) throw new Error(payload?.error || `HTTP ${response.status}`);
  return payload;
}

function setActiveAnalysis(value) {
  if (state.activeAnalysis?.caseId !== value?.caseId || state.activeAnalysis?.sha256 !== value?.sha256) state.chatDraft = "";
  state.activeAnalysis = value;
  state.caseId = value?.caseId || "";
  startJobStream();
}

function selectedModel() {
  return state.selectedModel || state.defaultModel || {id:"k3.1-pro-highspeed", providerID:"kimi-code-plan-cn", variant:"high"};
}

function selectedWorkerModel() {
  return state.workerModel || null;
}

function swarmControls() {
  const coordinator = selectedModel();
  const worker = selectedWorkerModel();
  const coordinatorInfo = state.models.find((model) => model.id === coordinator.id && model.providerID === coordinator.providerID);
  const workerInfo = state.models.find((model) => model.id === worker?.id && model.providerID === worker?.providerID);
  return `<section class="swarm-control-panel" aria-label="${t("Модели и режим анализа")}">
    <div class="swarm-control-intro"><div><strong>Agent swarm</strong><p>${t("Coordinator планирует и проверяет. Workers решают узкие задачи параллельно.")}</p></div><label class="swarm-toggle-control"><input type="checkbox" role="switch" data-swarm-toggle ${state.swarmEnabled ? "checked" : ""} aria-label="${t("Использовать agent swarm")}"><span class="swarm-switch-track" aria-hidden="true"><span></span></span><span class="swarm-toggle-label">${t(state.swarmEnabled ? "Включён" : "Выключен")}</span></label></div>
    <div class="swarm-model-flow">
      <button type="button" class="swarm-model-card" data-action="model" aria-haspopup="dialog" aria-label="${t("Выбрать модель coordinator")}"><span class="swarm-role-icon coordinator">C</span><span class="swarm-model-copy"><span class="swarm-role-label">COORDINATOR</span><strong>${escapeHtml(coordinatorInfo?.name || coordinator.id)}</strong><small>${escapeHtml(coordinator.providerID)} · ${t("план и финальный контроль")}</small></span><span class="swarm-model-change">${t("Изменить")}</span></button>
      <span class="swarm-flow-arrow" aria-hidden="true">→</span>
      <button type="button" class="swarm-model-card worker ${state.swarmEnabled ? "" : "disabled"}" data-action="worker-model" aria-haspopup="dialog" aria-label="${t("Выбрать модель workers")}" ${state.swarmEnabled ? "" : "disabled"}><span class="swarm-role-icon worker">W</span><span class="swarm-model-copy"><span class="swarm-role-label">WORKERS</span><strong>${escapeHtml(workerInfo?.name || worker?.id || t("Не выбрана"))}</strong><small>${state.swarmEnabled ? `${escapeHtml(worker?.providerID || "—")} · ${t("узкие подзадачи")}` : t("Не используются при выключенном Swarm")}</small></span><span class="swarm-model-change">${state.swarmEnabled ? t("Изменить") : "—"}</span></button>
    </div>
    <div class="swarm-control-footer"><span>Reasoning coordinator</span><button type="button" class="swarm-variant-chip" data-action="variant" aria-haspopup="dialog" aria-label="${t("Уровень рассуждений coordinator")}">${escapeHtml(coordinator.variant || "default")}</button><span class="muted">${t("Применяется к следующему анализу")}</span></div>
  </section>`;
}

function selectModel(model, variant = "") {
  if (state.modelSelectionTarget === "worker") {
    state.workerModel = {id:model.id, providerID:model.providerID};
    try { localStorage.setItem(WORKER_MODEL_KEY, JSON.stringify(state.workerModel)); } catch (_) { /* optional */ }
    $("#model-dialog").close();
    state.casesSignature = "";
    renderAnalysis();
    return;
  }
  state.selectedModel = {id:model.id, providerID:model.providerID, variant};
  try { localStorage.setItem(MODEL_KEY, JSON.stringify(state.selectedModel)); } catch (_) { /* optional */ }
  $("#model-dialog").close();
  renderModelPicker();
  renderVariantPicker();
}

function openModelDialog(target) {
  state.modelSelectionTarget = target === "worker" ? "worker" : "coordinator";
  const worker = state.modelSelectionTarget === "worker";
  $("#model-dialog .eyebrow").textContent = worker ? "WORKER MODEL" : "COORDINATOR MODEL";
  $("#model-dialog h2").textContent = worker ? t("Модель для workers") : t("Модель coordinator");
  $("#model-search").value = "";
  renderModelPicker();
  $("#model-dialog").showModal();
  $("#model-search").focus();
}

function renderModelPicker() {
  const buttons = $$('[data-action="model"]');
  const coordinator = selectedModel();
  const coordinatorAvailable = state.models.find((model) => model.id === coordinator.id && model.providerID === coordinator.providerID);
  for (const button of buttons) {
    if (button.classList.contains("swarm-model-card")) continue;
    button.innerHTML = `<span class="model-current-name">${escapeHtml(coordinatorAvailable?.name || coordinator.id)}</span><span class="model-chevron">⌄</span>`;
    button.title = t("Модель coordinator для следующего сообщения или нового AI-анализа");
  }
  const current = state.modelSelectionTarget === "worker" ? selectedWorkerModel() || {id:"", providerID:""} : coordinator;
  const available = state.models.find((model) => model.id === current.id && model.providerID === current.providerID);
  const modelStatus = $("#model-status");
  if (modelStatus) modelStatus.textContent = state.models.length ? t("Модель готова") : t("Список моделей недоступен");
  const query = ($("#model-search")?.value || "").trim().toLowerCase();
  const filtered = state.models.filter((model) => `${model.name} ${model.id} ${model.providerID}`.toLowerCase().includes(query));
  const providers = [...new Set(filtered.map((model) => model.providerID))].sort();
  const unavailable = !available && current.id ? `<div class="warning-block"><strong>${escapeHtml(current.id)}</strong><p>${t("Выбранная модель сейчас отсутствует в списке. Она не была заменена автоматически.")}</p></div>` : "";
  $("#model-list").innerHTML = unavailable + (providers.length ? providers.map((provider) => `
    <section class="model-provider"><h3>${escapeHtml(provider)}</h3>${filtered.filter((model) => model.providerID === provider).map((model) => {
      const index = state.models.indexOf(model);
      const variants = state.modelSelectionTarget === "worker" ? [] : model.variants?.length ? model.variants : [""];
      const activeModel = current.id === model.id && current.providerID === model.providerID;
      return `<div class="model-row ${activeModel ? "selected" : ""}"><button class="model-choice" data-model-index="${index}" data-model-variant=""><span>${escapeHtml(model.name)}</span><small>${escapeHtml(model.id)}</small></button><div class="model-variants" ${state.modelSelectionTarget === "worker" ? "hidden" : ""}>${variants.map((variant) => `<button class="model-variant ${activeModel && current.variant === variant ? "active" : ""}" data-model-index="${index}" data-model-variant="${escapeHtml(variant)}">${escapeHtml(variant || "default")}</button>`).join("")}</div></div>`;
    }).join("")}</section>`).join("") : `<div class="empty-state">${t("Нет моделей по текущему фильтру")}</div>`);
}

function selectVariant(variant) {
  const current = selectedModel();
  state.selectedModel = {id:current.id, providerID:current.providerID, variant};
  try { localStorage.setItem(MODEL_KEY, JSON.stringify(state.selectedModel)); } catch (_) { /* optional */ }
  $("#variant-dialog").close();
  renderModelPicker();
  renderVariantPicker();
}

function renderVariantPicker() {
  const buttons = $$('[data-action="variant"]');
  if (!buttons.length) return;
  const current = selectedModel();
  const available = state.models.find((model) => model.id === current.id && model.providerID === current.providerID);
  const variants = available?.variants?.length ? available.variants : [""];
  for (const button of buttons) {
    button.innerHTML = `<span>${escapeHtml(current.variant || "default")}</span><span class="model-chevron">⌄</span>`;
    button.disabled = !available;
    button.title = available ? t("Уровень рассуждений coordinator") : t("Выбранная модель отсутствует в списке");
  }
  $("#variant-list").innerHTML = available ? variants.map((variant) => `<button class="variant-choice ${current.variant === variant ? "active" : ""}" data-variant="${escapeHtml(variant)}"><strong>${escapeHtml(variant || "default")}</strong><small>${variant ? t("Уровень reasoning выбранной модели") : t("Без отдельного variant")}</small></button>`).join("") : `<div class="warning-block">${t("Для выбранной модели нет доступных variants. Модель не была заменена.")}</div>`;
}

async function loadModels() {
  if (!state.token) return;
  try {
    const response = await api("/api/models");
    state.models = response.models || [];
    const preferred = state.models.find((model) => model.id === "k3.1-pro-highspeed" && model.providerID === "kimi-code-plan-cn");
    const initial = preferred || response.default || state.models[0];
    if (initial?.id) {
      const variant = initial.variants?.includes("high") ? "high" : initial.variants?.[0] || "";
      state.defaultModel = {id:initial.id, providerID:initial.providerID, variant};
    } else {
      state.defaultModel = {id:"k3.1-pro-highspeed", providerID:"kimi-code-plan-cn", variant:"high"};
    }
    if (!state.selectedModel) state.selectedModel = state.defaultModel;
    if (!state.workerModel) {
      const freeWorker = state.models.find((model) => model.id === "flint-v1.1-free" && model.providerID === "opencode");
      if (freeWorker) state.workerModel = {id:freeWorker.id, providerID:freeWorker.providerID};
    }
    renderModelPicker();
    renderVariantPicker();
    if (state.overview) {
      state.casesSignature = "";
      renderAnalysis();
    }
  } catch (error) {
    if ($("#model-status")) $("#model-status").textContent = tMessage(error.message);
    renderModelPicker();
  }
}

function routeFromHash() {
  const value = location.hash.replace(/^#/, "");
  if (value.startsWith("analysis/")) {
    const parts = value.split("/");
    if (parts.length === 3) {
      setActiveAnalysis({caseId:decodeURIComponent(parts[1]), sha256:decodeURIComponent(parts[2])});
      state.route = "analysis";
      return;
    }
  }
  if (value.startsWith("case/")) {
    state.caseId = decodeURIComponent(value.slice(5));
    state.route = "case";
    return;
  }
  const requested = value === "cases" || value === "jobs" || value === "dashboard" ? "analysis" : value === "remnux" ? "sandbox" : value;
  state.route = requested === "samples" || requested === "sandbox" ? requested : "analysis";
  setActiveAnalysis(null);
  state.currentCase = null;
  state.caseDataSignature = "";
  state.caseRenderedSignature = "";
}

function navigate(route, caseId = "") {
  if (route === "case") location.hash = `case/${encodeURIComponent(caseId)}`;
  else if (route === "analysis" && state.activeAnalysis?.caseId && state.activeAnalysis?.sha256) {
    location.hash = `analysis/${encodeURIComponent(state.activeAnalysis.caseId)}/${encodeURIComponent(state.activeAnalysis.sha256)}`;
  } else location.hash = route;
}

function showAnalysisList() {
  setActiveAnalysis(null);
  state.currentCase = null;
  state.caseDataSignature = "";
  state.caseRenderedSignature = "";
  if (location.hash === "#analysis") renderRoute();
  else location.hash = "analysis";
}

function renderRoute() {
  for (const name of Object.keys(ROUTES)) {
    const section = $(`#route-${name}`);
    if (section) section.hidden = name !== state.route;
  }
  $$(".nav-item").forEach((button) => button.classList.toggle("active", button.dataset.route === (state.route === "case" ? "analysis" : state.route)));
  const [title, subtitle] = state.route === "case" && state.currentCase
    ? [state.currentCase.case.title || state.caseId, "Исследование образца"]
    : state.route === "analysis" && state.activeAnalysis
      ? ["Анализ файла", "Результаты проверки и чат по образцу"]
      : ROUTES[state.route] || ROUTES.analysis;
  $("#page-title").textContent = state.route === "case" && state.currentCase ? title : t(title);
  $("#page-subtitle").textContent = t(subtitle);
  renderAnalysis();
  renderSamples();
  renderCase();
  renderRemnux();
}

function analysisStage(sample, jobs, kind) {
  const analyses = sample.analyses || {};
  const completed = {
    basic: Boolean(analyses.static_triage),
    static: Boolean(analyses.auto_iocs) && (!sample.original_name.toLowerCase().endsWith(".zip") || Boolean(analyses.archive_analysis)),
    dynamic: Boolean(analyses.dynamic_remnux),
    ai: Boolean(analyses.ai_analysis),
    report: Boolean(analyses.sample_card?.paths?.pdf && analyses.sample_card?.paths?.docx),
  }[kind];
  if (completed) return "done";
  const relevant = jobs.filter((job) => {
    if (kind === "basic") return job.action === "pipeline" || job.action === "triage";
    if (kind === "static") return job.action === "pipeline" || job.action === "iocs";
    if (kind === "dynamic") return job.action === "dynamic";
    if (kind === "ai") {
      if (sample.original_name.toLowerCase().endsWith(".zip") && !analyses.archive_analysis) return false;
      return ["pipeline", "card", "dynamic"].includes(job.action);
    }
    if (kind === "report") return ["pipeline", "card", "dynamic"].includes(job.action);
    return false;
  });
  if (relevant.some((job) => ["queued", "running"].includes(job.state))) {
    if (kind === "static" && jobs.some((job) => job.action === "pipeline" && ["queued", "running"].includes(job.state)) && !analyses.static_triage) return "pending";
    if (kind === "report" && !analyses.auto_iocs && jobs.some((job) => job.action === "pipeline" && ["queued", "running"].includes(job.state))) return "pending";
    return "active";
  }
  if (relevant.some((job) => job.state === "failed")) return "error";
  return "pending";
}

function dynamicActionFromResult(text) {
  try {
    let value = JSON.parse(String(text || ""));
    if (value && typeof value.content === "string") value = JSON.parse(value.content);
    if (!value || value.marlen_action !== "dynamic_analysis" || value.execution_started !== false) return null;
    if (!/^[A-Za-z0-9_.-]{1,64}$/.test(value.case_id || "") || !/^[a-f0-9]{64}$/i.test(value.sample_sha256 || "")) return null;
    return {caseID:value.case_id, sha256:value.sample_sha256};
  } catch (_) { return null; }
}

function groupAIEvents(events) {
  const groups = [];
  const tools = new Map();
  const permissions = new Map();
  const reasoningContexts = new Map();
  const answerContexts = new Map();
  const eventContextKey = (data) => `${data.sessionID || data.session_id || data.session?.id || "default"}:${data.assistantMessageID || "assistant"}:${data.ordinal || 0}`;
  for (const event of events) {
    const type = event.type || "event";
    const data = event.data || {};
    if (type === "session.user") {
      groups.push({kind:"user", text:event.text || ""});
      continue;
    }
    if (type === "session.reasoning.started") {
      continue;
    }
    if (type === "session.reasoning.delta") {
      const key = eventContextKey(data);
      let reasoning = reasoningContexts.get(key);
      if (!reasoning) { reasoning = {kind:"reasoning", text:"", active:true}; reasoningContexts.set(key, reasoning); groups.push(reasoning); }
      reasoning.text += event.text || data.delta || "";
      continue;
    }
    if (type === "session.reasoning.ended") {
      const key = eventContextKey(data);
      let reasoning = reasoningContexts.get(key);
      if (!reasoning && data.text) { reasoning = {kind:"reasoning", text:data.text, active:false}; reasoningContexts.set(key, reasoning); groups.push(reasoning); }
      if (reasoning && data.text) reasoning.text = data.text;
      if (reasoning) reasoning.active = false;
      continue;
    }
    if (type === "session.text.started") {
      continue;
    }
    if (type === "session.text.delta") {
      const key = eventContextKey(data);
      let answer = answerContexts.get(key);
      if (!answer) { answer = {kind:"answer", text:""}; answerContexts.set(key, answer); groups.push(answer); }
      answer.text += event.text || data.delta || "";
      continue;
    }
    if (type === "session.text.ended") {
      const key = eventContextKey(data);
      let answer = answerContexts.get(key);
      if (!answer) { answer = {kind:"answer", text:data.text || event.text || ""}; answerContexts.set(key, answer); groups.push(answer); }
      if (data.text || event.text) answer.text = data.text || event.text;
      continue;
    }
    if (type === "permission.asked") {
      const group = {kind:"permission", id:data.id, action:data.action || "", resources:data.resources || [], metadata:data.metadata || {}, status:"pending"};
      permissions.set(group.id, group);
      groups.push(group);
      continue;
    }
    if (type === "session.permission") {
      const group = permissions.get(data.requestID);
      if (group) group.status = data.decision || "replied";
      continue;
    }
    if (type.includes("session.tool.")) {
      const id = data.id || data.toolCallID || data.toolCallId || event.tool || `tool-${groups.length}`;
      if (!tools.has(id)) {
        const group = {kind:"tool", id, name:event.tool || data.name || "tool", status:"running", input:"", result:""};
        tools.set(id, group);
        groups.push(group);
      }
      const group = tools.get(id);
      group.name = event.tool || data.name || group.name;
      if (data.input) group.input = typeof data.input === "string" ? data.input : JSON.stringify(data.input, null, 2);
      if (type === "session.tool.input.ended" && data.text) group.input = data.text;
      if (type === "session.tool.progress" && data.output) group.result = typeof data.output === "string" ? data.output : JSON.stringify(data.output, null, 2);
      if (type === "session.tool.success" || type === "session.tool.failed") {
        group.status = type === "session.tool.success" ? "completed" : "failed";
        if (data.content) {
          const content = Array.isArray(data.content) ? data.content.map((part) => part.text || "").join("\n") : data.content;
          group.result = typeof content === "string" ? content : JSON.stringify(content, null, 2);
        }
        if (data.error) group.result = data.error.message || JSON.stringify(data.error);
        if (type === "session.tool.success" && group.name === "marlen_dynamic_analysis") {
          const action = dynamicActionFromResult(group.result);
          if (action && !groups.some((item) => item.kind === "dynamic-action" && item.toolID === id)) groups.push({kind:"dynamic-action", toolID:id, ...action});
        }
      }
      continue;
    }
    if (type === "analysis.virustotal.started") {
      const update = {kind:"virustotal", status:"running", text:event.text || "Проверяю SHA-256 в VirusTotal", record:null, error:""};
      const group = [...groups].reverse().find((item) => item.kind === "virustotal");
      if (group) Object.assign(group, update);
      else groups.push(update);
      continue;
    }
    if (type === "analysis.virustotal.completed" || type === "analysis.virustotal.failed") {
      const update = {kind:"virustotal", status:type.endsWith(".failed") ? "failed" : "completed", text:event.text || "", record:data.record || null, error:data.error || ""};
      const group = groups.find((item) => item.kind === "virustotal" && item.status === "running");
      if (group) Object.assign(group, update);
      else groups.push(update);
      continue;
    }
    if (type === "analysis.dynamic.completed") {
      groups.push({kind:"dynamic-result", status:data.run?.status || "completed", run:data.run || {}, text:event.text || "Динамический анализ завершён"});
      continue;
    }
    if (type === "analysis.report.started") {
      groups.push({kind:"report", status:"running", text:event.text || "Собираю отчёт…"});
      continue;
    }
    if (type === "analysis.report.completed") {
      const update = {kind:"report", status:"completed", text:event.text || "Отчёт готов", paths:data.paths || {}, caseID:data.caseID || ""};
      const group = groups.find((item) => item.kind === "report" && item.status === "running");
      if (group) Object.assign(group, update);
      else groups.push(update);
      continue;
    }
    if (type === "analysis.report.failed") {
      const update = {kind:"report", status:"failed", text:event.text || "Не удалось собрать отчёт", error:data.error || event.text || ""};
      const group = groups.find((item) => item.kind === "report" && item.status === "running");
      if (group) Object.assign(group, update);
      else groups.push(update);
      continue;
    }
    if (type.startsWith("analysis.")) {
      const stage = type.replace(/\.(started|completed|failed)$/, "");
      const status = type.endsWith(".started") ? "running" : type.endsWith(".failed") ? "failed" : "completed";
      let group = groups.find((item) => item.kind === "status" && item.stage === stage);
      if (!group) {
        group = {kind:"status", stage};
        groups.push(group);
      }
      group.type = type;
      group.status = status;
      group.text = event.text || "";
      continue;
    }
    if (["session.execution.started", "session.execution.succeeded", "session.execution.failed", "session.execution.interrupted", "session.status"].includes(type)) {
      groups.push({kind:"status", type, text:event.text || data.message || data.error?.message || ""});
    }
  }
  return groups;
}

function markdownInline(value) {
  return String(value ?? "").split(/(`[^`\n]+`)/g).map((piece) => {
    if (/^`[^`\n]+`$/.test(piece)) return `<code>${escapeHtml(piece.slice(1, -1))}</code>`;
    let text = escapeHtml(piece);
    text = text.replace(/\[([^\]]+)\]\(([^)\s]+)\)/g, (_, label, url) => `<span class="md-link">${label}</span> <code class="md-url">${escapeHtml(url).replace(/\./g, "[.]").replace(/:\/\//g, "[://]")}</code>`);
    text = text.replace(/(^|[^\w])\*\*([^*]+)\*\*(?!\w)/g, (_, prefix, body) => `${prefix}<strong>${body}</strong>`);
    text = text.replace(/(^|[^\w])__([^_]+)__(?!\w)/g, (_, prefix, body) => `${prefix}<strong>${body}</strong>`);
    text = text.replace(/(^|[^\w])\*([^*\n]+)\*(?!\w)/g, (_, prefix, body) => `${prefix}<em>${body}</em>`);
    text = text.replace(/(^|[^\w])_([^_\n]+)_(?!\w)/g, (_, prefix, body) => `${prefix}<em>${body}</em>`);
    return text;
  }).join("");
}

function renderMarkdown(value) {
  if (!String(value ?? "").trim()) return "";
  const lines = String(value ?? "").replace(/\r\n?/g, "\n").split("\n");
  let html = "";
  let paragraph = [];
  let listType = "";
  let listItems = [];
  let quote = [];
  let code = null;
  const flushParagraph = () => {
    if (!paragraph.length) return;
    html += `<p>${paragraph.map((line) => markdownInline(line)).join("<br>")}</p>`;
    paragraph = [];
  };
  const flushList = () => {
    if (!listType) return;
    html += `<${listType}>${listItems.map((item) => `<li>${markdownInline(item)}</li>`).join("")}</${listType}>`;
    listType = "";
    listItems = [];
  };
  const flushQuote = () => {
    if (!quote.length) return;
    html += `<blockquote>${quote.map((line) => markdownInline(line)).join("<br>")}</blockquote>`;
    quote = [];
  };
  const flush = () => { flushParagraph(); flushList(); flushQuote(); };
  for (const line of lines) {
    const trimmed = line.trim();
    if (code !== null) {
      if (trimmed.startsWith("```")) {
        html += `<pre><code>${escapeHtml(code.join("\n"))}</code></pre>`;
        code = null;
      } else code.push(line);
      continue;
    }
    if (trimmed.startsWith("```")) { flush(); code = []; continue; }
    if (!trimmed) { flush(); continue; }
    const heading = trimmed.match(/^(#{1,4})\s+(.+)$/);
    if (heading) {
      flush();
      const level = Math.min(6, heading[1].length + 2);
      html += `<h${level}>${markdownInline(heading[2])}</h${level}>`;
      continue;
    }
    if (/^(?:-{3,}|\*{3,}|_{3,})$/.test(trimmed)) { flush(); html += "<hr>"; continue; }
    const bullet = trimmed.match(/^[-+*]\s+(.+)$/);
    const ordered = trimmed.match(/^\d+[.)]\s+(.+)$/);
    if (bullet || ordered) {
      const type = bullet ? "ul" : "ol";
      if (listType !== type) { flushParagraph(); flushQuote(); flushList(); }
      listType = type;
      listItems.push((bullet || ordered)[1]);
      continue;
    }
    const quoted = trimmed.match(/^>\s?(.*)$/);
    if (quoted) { flushParagraph(); flushList(); quote.push(quoted[1]); continue; }
    paragraph.push(line);
  }
  flush();
  if (code !== null) html += `<pre><code>${escapeHtml(code.join("\n"))}</code></pre>`;
  return html;
}

function renderAIResponse(text) {
  try {
    const normalized = text.trim().replace(/^```(?:json)?\s*/i, "").replace(/\s*```$/, "");
    const value = JSON.parse(normalized);
    if (value && value.verdict) {
      return `<div class="ai-final-response markdown-body">${value.reason ? renderMarkdown(value.reason) : ""}${value.summary ? `<div class="muted markdown-body">${renderMarkdown(value.summary)}</div>` : ""}${value.limitations?.length ? `<details class="ai-response-limitations"><summary>${t("Ограничения анализа")}</summary><ul>${value.limitations.map((item) => `<li>${markdownInline(item)}</li>`).join("")}</ul></details>` : ""}</div>`;
    }
  } catch (_) { /* plain text response */ }
  return `<div class="ai-answer-text markdown-body">${renderMarkdown(text)}</div>`;
}

function aiDetailText(value) {
  const text = String(value || "");
  return text.length > 16000 ? `${text.slice(0, 16000)}\n… ${t("вывод сокращён")}` : text;
}

function renderAIGroup(group, index, keyPrefix = "live", jobID = "") {
  if (group.kind === "user") return `<div class="ai-user-message"><span>${t("Вы")}</span><p>${escapeHtml(group.text)}</p></div>`;
  if (group.kind === "reasoning") {
    return `<details class="ai-reasoning" data-ai-detail="${escapeHtml(keyPrefix)}-reasoning-${index}" ${group.active ? "open" : ""}><summary><span class="thinking-icon ${group.active ? "active" : ""}">◌</span> ${group.active ? t("Модель рассуждает…") : t("Ход рассуждений")}</summary><div class="ai-reasoning-text">${escapeHtml(group.text)}</div></details>`;
  }
  if (group.kind === "answer") return renderAIResponse(group.text);
  if (group.kind === "permission") {
    const metadata = group.metadata || {};
    const pending = group.status === "pending";
    const python = group.action === "marlen_python_approve";
    const hostMCP = /^(rea_|ghidra_|ghidra-mcp_)/.test(group.action);
    const title = t(python ? "Python в REMnux" : hostMCP ? "Действие на хосте" : "Действие в REMnux");
    const description = t(python ? "Код выполнится только в REMnux после network lockdown. На хосте он не запускается." : hostMCP ? "Статический инструмент работает на хосте. Проверьте файлы и параметры перед разрешением." : "Действие выполняется в изолированной REMnux VM.");
    const safeMetadata = Object.fromEntries(Object.entries(metadata).filter(([key]) => !key.endsWith("_sha256") && key !== "source_preview"));
    const resources = group.resources.map((value) => String(value).replace(/\b[a-f0-9]{64}\b/gi, "…"));
    const detail = metadata.source_preview ? `<details data-ai-detail="${escapeHtml(keyPrefix)}-permission-${escapeHtml(group.id)}"><summary>${t("Исходник")}</summary><pre>${escapeHtml(metadata.source_preview)}</pre></details>` : `<details data-ai-detail="${escapeHtml(keyPrefix)}-permission-${escapeHtml(group.id)}"><summary>${t("Параметры")}</summary><pre>${escapeHtml(aiDetailText(JSON.stringify({resources, ...safeMetadata}, null, 2)))}</pre></details>`;
    return `<div class="ai-permission"><div class="ai-permission-title"><strong>${escapeHtml(title)}</strong>${badge(pending ? "queued" : "completed", pending ? "нужно разрешение" : group.status === "once" ? "разрешено" : "отклонено")}</div><p>${escapeHtml(description)}</p><code>${escapeHtml(group.action)}</code>${detail}${pending ? `<div class="ai-permission-actions"><button class="button primary small" data-permission-job="${escapeHtml(jobID)}" data-permission-request="${escapeHtml(group.id)}" data-permission-decision="once">${t("Разрешить один раз")}</button><button class="button ghost small" data-permission-job="${escapeHtml(jobID)}" data-permission-request="${escapeHtml(group.id)}" data-permission-decision="reject">${t("Отклонить")}</button></div>` : ""}</div>`;
  }
  if (group.kind === "virustotal") {
    if (group.status === "running") {
      return `<div class="ai-report-status running"><span class="thinking-icon active">◌</span><strong>${escapeHtml(tMessage(group.text || "Проверяю SHA-256 в VirusTotal"))}</strong></div>`;
    }
    const record = group.record || {};
    const status = record.status || "error";
    const configured = Boolean(state.overview?.virustotal_key_configured);
    const sampleSHA = record.sample_sha256 || "";
    const rejected = status === "requires_key" && /отклонён|reject/i.test(record.error || "");
    const editing = Boolean(sampleSHA && state.virusTotalKeyEditing === sampleSHA);
    const showKeyForm = editing || (status === "requires_key" && !configured);
    const heading = configured && status === "requires_key" && !rejected ? t("VirusTotal: ключ сохранён") : status === "found" && record.detections ? `VirusTotal: ${record.detections.detected || 0}/${record.detections.total || 0} ${t("детектов")}` : tMessage(group.text || "VirusTotal");
    const visibleError = configured && status === "requires_key" && !rejected ? "" : tMessage(group.error || record.error);
    const keyForm = showKeyForm ? `<div class="vt-key-form"><input type="password" data-virustotal-key-input autocomplete="off" spellcheck="false" placeholder="${configured ? t("Новый VirusTotal API key") : t("Вставьте VirusTotal API key")}" aria-label="VirusTotal API key"><button class="button small primary" data-vt-save-key data-sample="${escapeHtml(sampleSHA)}">${t("Сохранить и проверить")}</button>${configured ? `<button class="button small ghost" type="button" data-vt-cancel-key>${t("Отмена")}</button>` : ""}</div><small class="vt-key-note">${t("Новый ключ заменит значение в config/virustotal.local.json. Сам ключ не попадёт в Evidence, чат или Git.")}</small>` : "";
    const keySaved = configured && !showKeyForm ? `<div class="vt-key-saved"><span>✓ ${t("VirusTotal API key настроен")}</span><button class="button small ghost" type="button" data-vt-edit-key data-sample="${escapeHtml(sampleSHA)}">${t("Изменить ключ")}</button></div><small class="vt-key-note">${t("Значение скрыто и не включается в Evidence. При изменении будет выполнен новый SHA-256 lookup.")}</small>` : "";
    const fields = [
      ["Детекты", status === "found" && record.detections ? `${record.detections.detected || 0}/${record.detections.total || 0}` : ""],
      ["Семейство", record.family], ["Файл", record.file_name], ["Тип", record.file_type],
      ["Последний анализ", record.last_analysis_utc], ["Репутация", record.reputation],
    ].filter(([, value]) => value !== "" && value !== null && value !== undefined);
    const tags = (record.tags || []).map((tag) => `<span class="vt-tag">${escapeHtml(tag)}</span>`).join("");
    const engines = (record.engines || []).map((engine) => `<li><strong>${escapeHtml(engine.name)}</strong><span>${escapeHtml(engine.result || engine.category || "—")}</span></li>`).join("");
    return `<div class="ai-virustotal ${escapeHtml(status)}"><div class="ai-virustotal-heading"><span>⌁</span><strong>${escapeHtml(heading)}</strong></div>${visibleError ? `<p>${escapeHtml(visibleError)}</p>` : ""}${keyForm}${keySaved}${fields.length || tags || engines ? `<details class="ai-virustotal-details"><summary>${t("Подробности VirusTotal")}</summary>${fields.length ? `<dl class="vt-fields">${fields.map(([label, value]) => `<div><dt>${escapeHtml(t(label))}</dt><dd>${escapeHtml(value)}</dd></div>`).join("")}</dl>` : ""}${tags ? `<div class="vt-tags">${tags}</div>` : ""}${engines ? `<ul class="ai-virustotal-engines">${engines}</ul>` : ""}</details>` : ""}</div>`;
  }
  if (group.kind === "dynamic-result") {
    const run = group.run || {};
    const isolation = run.isolation || {};
    const execution = run.execution || {};
    const emulation = run.emulation || {};
    const budget = run.download_budget || {};
    const fields = [
      ["Run ID", run.run_id], ["Runtime", run.runtime || run.backend], ["Статус / exit", `${run.status || "—"}${run.returncode !== null && run.returncode !== undefined ? ` · ${run.returncode}` : ""}`],
      ["Network lockdown", isolation.status], ["Sandbox user", execution.sandbox_user], ["Таймаут", execution.timeout_seconds ? `${execution.timeout_seconds} ${t("с")}` : ""],
      ["Запуск предпринят", run.execution_attempted === undefined ? "" : run.execution_attempted ? t("да") : t("нет")], ["Образец выполнен/эмулирован", run.sample_executed === undefined ? "" : run.sample_executed ? t("да") : t("нет")],
      ["Тип файла", run.file_type], ["Evidence", budget.downloaded_bytes !== undefined ? `${formatBytes(budget.downloaded_bytes)} · ${t("пропущено")}: ${run.skipped_count || 0}` : ""],
      ["Очистка VM", run.remote_cleanup === undefined ? "" : run.remote_cleanup ? t("временный каталог удалён") : t("не подтверждена")],
    ].filter(([, value]) => value !== "" && value !== null && value !== undefined);
    const apiNames = emulation.api_names || [];
    const artifacts = (run.artifacts || []).filter((item) => item.path);
    const dynamicText = String(group.text || "Динамический анализ завершён");
    const dynamicPrefix = "Динамический анализ завершён";
    const dynamicHeading = dynamicText.startsWith(`${dynamicPrefix}:`) ? `${t(dynamicPrefix)}${dynamicText.slice(dynamicPrefix.length)}` : tMessage(dynamicText);
    return `<details class="dynamic-run-result" data-ai-detail="${escapeHtml(keyPrefix)}-dynamic-${escapeHtml(run.run_id || index)}" open><summary><span>${escapeHtml(dynamicHeading)}</span>${badge(run.status || "completed")}</summary><div class="dynamic-run-content"><dl class="dynamic-run-fields">${fields.map(([label, value]) => `<div><dt>${escapeHtml(t(label))}</dt><dd>${escapeHtml(value)}</dd></div>`).join("")}</dl>${run.error ? `<div class="warning-block compact"><strong>${t("Ошибка или ограничение")}</strong><p>${escapeHtml(tMessage(run.error))}</p></div>` : ""}${emulation.report_present || emulation.api_call_count !== undefined ? `<div class="dynamic-emulation"><strong>Speakeasy</strong><p>Entry points: ${escapeHtml(emulation.entry_point_count ?? "—")} · API calls: ${escapeHtml(emulation.api_call_count ?? "—")}</p>${apiNames.length ? `<div class="dynamic-api-names">${apiNames.map((name) => `<code>${escapeHtml(name)}</code>`).join("")}</div>` : ""}</div>` : ""}${artifacts.length ? `<div class="dynamic-artifacts"><strong>${t("Evidence и подробные журналы")}</strong><div>${artifacts.map((item) => `<span class="dynamic-artifact"><span>${escapeHtml(item.name)} · ${formatBytes(item.size)}</span>${artifactButton(state.caseId, item.path, "Скачать")}</span>`).join("")}</div></div>` : ""}${run.limitations?.length ? `<details class="dynamic-limitations"><summary>${t("Ограничения запуска")}</summary><ul>${run.limitations.map((item) => `<li>${escapeHtml(item)}</li>`).join("")}</ul></details>` : ""}</div></details>`;
  }
  if (group.kind === "dynamic-action") {
    return `<div class="ai-dynamic-action"><div><strong>${t("Можно перейти к динамическому анализу")}</strong><p>${t("Модель подготовила действие, но ничего не запускала. Файл будет передан только в REMnux после вашего отдельного подтверждения.")}</p></div><button class="button primary" type="button" data-dynamic="${escapeHtml(group.sha256)}" data-dynamic-case="${escapeHtml(group.caseID)}">${t("Динамический анализ")}</button></div>`;
  }
  if (group.kind === "analysis-result") {
    const result = group.result || {};
    return `<div class="ai-report-ready ai-analysis-result"><div><strong>${t("Итог анализа")}: ${escapeHtml(result.verdict || "unknown")} · ${escapeHtml(result.confidence || "low")}</strong><p>${escapeHtml(result.reason || t("AI-анализ завершён."))}</p></div></div>`;
  }
  if (group.kind === "report") {
    if (group.status === "running") {
      return `<div class="ai-report-status running"><span class="thinking-icon active">◌</span><strong>${escapeHtml(tMessage(group.text || "Собираю отчёт…"))}</strong></div>`;
    }
    if (group.status === "failed") {
      return `<div class="ai-report-status error"><strong>${escapeHtml(tMessage(group.text || "Не удалось собрать отчёт"))}</strong>${group.error ? `<p>${escapeHtml(tMessage(group.error))}</p>` : ""}</div>`;
    }
    const paths = group.paths || {};
    return `<div class="ai-report-ready"><div><strong>${escapeHtml(tMessage(group.text || "Отчёт готов"))}</strong><p>${t("PDF и редактируемые материалы сохранены в папке анализа.")}</p></div><div class="ai-report-actions">${paths.pdf ? artifactButton(group.caseID || state.caseId, paths.pdf, "Открыть отчёт", true) : ""}${paths.docx ? artifactButton(group.caseID || state.caseId, paths.docx, "DOCX") : ""}</div></div>`;
  }
  if (group.kind === "tool") {
    const statusLabel = {running:"выполняется", completed:"готово", failed:"ошибка"}[group.status] || group.status;
    return `<details class="ai-tool-call" data-ai-detail="${escapeHtml(keyPrefix)}-tool-${escapeHtml(group.id)}" ${group.status === "running" ? "open" : ""}><summary><span class="tool-call-name">⚙ ${escapeHtml(group.name)}</span>${badge(group.status, statusLabel)}</summary><div class="ai-tool-detail">${group.input ? `<div class="tool-detail-label">${t("Входные данные")}</div><pre>${escapeHtml(aiDetailText(group.input))}</pre>` : ""}${group.result ? `<div class="tool-detail-label">${t("Результат")}</div><pre>${escapeHtml(aiDetailText(group.result))}</pre>` : ""}</div></details>`;
  }
  if (group.kind === "status" && group.stage) {
    const running = group.status === "running";
    const failed = group.status === "failed";
    return `<div class="ai-status-line ${failed ? "error" : ""}"><span class="thinking-icon ${running ? "active" : ""}">${running ? "◌" : failed ? "!" : "✓"}</span><span>${escapeHtml(tMessage(group.text))}</span></div>`;
  }
  const labels = {"session.execution.started":"Анализ запущен", "session.execution.succeeded":"Анализ завершён", "session.execution.failed":"Ошибка анализа", "session.execution.interrupted":"Анализ прерван", "permission.asked":"Запрос разрешения", "session.status":"Статус"};
  return `<div class="ai-status-line ${group.type?.endsWith("failed") ? "error" : ""}"><span>•</span><strong>${escapeHtml(t(labels[group.type] || group.type || "Статус"))}</strong>${group.text ? `<span>${escapeHtml(tMessage(group.text))}</span>` : ""}</div>`;
}

function renderAIChatGroups(groups, job) {
  const running = ["queued", "running"].includes(job.state);
  const before = [];
  const after = [];
  const details = [];
  let responseStarted = false;
  groups.forEach((group, index) => {
    if (group.kind === "permission" && group.status === "pending") return;
    const transientStatus = group.kind === "status" && !group.stage && ["session.execution.started", "session.execution.succeeded", "session.status"].includes(group.type);
    if (transientStatus && !running) return;
    const html = renderAIGroup(group, index, `chat-${job.id}`, job.id);
    const technical = group.kind === "reasoning" || group.kind === "tool" || (group.kind === "permission" && group.status !== "pending");
    if (technical) {
      details.push(html);
      return;
    }
    if (group.kind === "answer" || group.kind === "report" || group.kind === "dynamic-result") responseStarted = true;
    (responseStarted ? after : before).push(html);
  });
  if (job.state === "completed" && job.result?.stage === "report" && !groups.some((group) => group.kind === "report")) {
    after.push(renderAIGroup({kind:"analysis-result", result:job.result}, groups.length, `chat-${job.id}`, job.id));
  }
  const detailMarkup = details.length ? `<details class="ai-work-details" data-ai-detail="chat-${escapeHtml(job.id)}-work" data-ai-active="${running ? "true" : "false"}" ${running ? "open" : ""}><summary><span class="thinking-icon ${running ? "active" : ""}">${running ? "◌" : "⚙"}</span><span>${running ? t("Модель работает…") : t("Детали работы")}</span></summary><div class="ai-work-content">${details.join("")}</div></details>` : "";
  return [...before, ...after, detailMarkup].join("");
}

function chatIsNearBottom() {
  const root = document.scrollingElement || document.documentElement;
  return window.innerHeight + window.scrollY >= root.scrollHeight - 64;
}

function updateChatScrollButton() {
  const button = $("#chat-scroll-bottom");
  if (button) button.hidden = chatIsNearBottom();
}

function scrollChatToBottom(smooth = false) {
  const root = document.scrollingElement || document.documentElement;
  window.scrollTo({top:root.scrollHeight, behavior:smooth ? "smooth" : "auto"});
  requestAnimationFrame(updateChatScrollButton);
}

function captureAILiveView() {
  const root = $("#analysis-tracker .ai-live");
  const log = $("#ai-live-log");
  const details = {};
  if (root) $$('[data-ai-detail]', root).forEach((item) => { details[item.dataset.aiDetail] = item.open; });
  const chat = $("#ai-chat-messages");
  const composer = $("#chat-input");
  const chatFocus = document.activeElement === composer ? {start:composer.selectionStart, end:composer.selectionEnd} : null;
  const chatDetails = {};
  $$('#analysis-tracker .ai-chat [data-ai-detail]').forEach((item) => { chatDetails[item.dataset.aiDetail] = {open:item.open, active:item.dataset.aiActive || ""}; });
  return {
    jobID: root?.dataset.aiJob || "",
    open: root?.open || false,
    details,
    scrollTop: log?.scrollTop || 0,
    follow: !log || log.scrollHeight - log.clientHeight - log.scrollTop < 40,
    chatDetails,
    chatFocus,
    chatScrollTop: window.scrollY,
    chatFollow: !chat || chatIsNearBottom(),
  };
}

function restoreAILiveView(view, running) {
  const chat = $("#ai-chat-messages");
  if (chat) {
    if (view) {
      $$('#analysis-tracker .ai-chat [data-ai-detail]').forEach((item) => {
        if (!Object.hasOwn(view.chatDetails, item.dataset.aiDetail)) return;
        const saved = view.chatDetails[item.dataset.aiDetail];
        if (item.classList.contains("ai-work-details") && saved.active === "true" && item.dataset.aiActive !== "true") item.open = false;
        else item.open = typeof saved === "object" ? saved.open : saved;
      });
    }
    if (state.scrollToPendingPermission) {
      state.scrollToPendingPermission = false;
      scrollChatToBottom(true);
    } else if (!view || view.chatFollow) scrollChatToBottom();
    else window.scrollTo({top:view.chatScrollTop, behavior:"auto"});
  }
  if (view?.chatFocus) {
    const composer = $("#chat-input");
    if (composer && !composer.disabled) {
      composer.focus();
      composer.setSelectionRange(view.chatFocus.start, view.chatFocus.end);
    }
  }
  updateChatScrollButton();
  const root = $("#analysis-tracker .ai-live");
  const log = $("#ai-live-log");
  if (!root || !log) return;
  if (!view || view.jobID !== root.dataset.aiJob) {
    if (running) log.scrollTop = log.scrollHeight;
    return;
  }
  root.open = view.open;
  $$('[data-ai-detail]', root).forEach((item) => {
    if (Object.hasOwn(view.details, item.dataset.aiDetail)) item.open = view.details[item.dataset.aiDetail];
  });
  log.scrollTop = view.follow ? log.scrollHeight : view.scrollTop;
  updateChatScrollButton();
}

function aiChatMarkup(sample, jobs) {
  const actions = ["pipeline", "card", "dynamic", "chat"];
  const latestAnalysis = jobs.find((job) => job.action !== "chat" && actions.includes(job.action));
  const conversation = jobs.filter((job) => job.action === "chat" || job === latestAnalysis).slice().reverse();
  const sessionJob = jobs.find((job) => job.session_id && actions.includes(job.action));
  const sessionID = sessionJob?.session_id || sample.analyses?.ai_analysis?.session_id || "";
  const analysisActive = Boolean(latestAnalysis && ["queued", "running"].includes(latestAnalysis.state));
  const chatActive = conversation.some((job) => job.action === "chat" && ["queued", "running"].includes(job.state));
  const active = analysisActive || chatActive;
  const statusLabel = t(chatActive ? "отвечаю" : analysisActive ? "анализирую файл" : sessionID ? "готов к вопросам" : "подготовка");
  const pendingPermissions = [];
  const currentPermissionIDs = new Set();
  const messages = conversation.map((job) => {
    const groups = groupAIEvents(job.events || []);
    if (job.result?.status === "rejected") groups.forEach((group) => { if (group.kind === "permission" && group.status === "pending") group.status = "reject"; });
    if (job.result?.text && !groups.some((group) => group.kind === "answer")) groups.push({kind:"answer", text:job.result.text});
    groups.forEach((group, index) => {
      if (group.kind !== "permission" || group.status !== "pending") return;
      const id = `${job.id}:${group.id}`;
      currentPermissionIDs.add(id);
      if (!state.pendingPermissionIDs.has(id)) state.scrollToPendingPermission = true;
      pendingPermissions.push({group, job, index});
    });
    let preparation = "";
    if (!groups.length && job.action !== "chat") {
      const analyses = sample.analyses || {};
      const stage = t(!analyses.static_triage ? "Определяем формат и базовые свойства файла" : !analyses.auto_iocs ? "Ищем индикаторы в строках" : sample.original_name.toLowerCase().endsWith(".zip") && !analyses.archive_analysis ? "Безопасно распаковываем архив в песочнице" : "Готовим AI-анализ");
      preparation = `<div class="ai-system-message"><span class="thinking-icon ${["queued", "running"].includes(job.state) ? "active" : ""}">◌</span><div><strong>${t("Подготовка")}</strong><p>${stage}. ${t("Модель получит только краткие результаты проверки.")}</p></div></div>`;
    }
    const title = t(job.action === "chat" ? "Ваше сообщение" : job.action === "dynamic" ? "AI после песочницы" : "Первичный анализ");
    return `<article class="ai-chat-turn"><div class="ai-chat-turn-meta">${title} · ${formatDate(job.created_utc)}</div>${preparation}${renderAIChatGroups(groups, job)}${job.error ? `<div class="ai-status-line error"><span>•</span><strong>${t("Ошибка")}</strong><span>${escapeHtml(tMessage(job.error.message))}</span></div>` : ""}</article>`;
  }).join("");
  state.pendingPermissionIDs = currentPermissionIDs;
  state.pendingPermissionRequests = pendingPermissions.map(({group, job}) => ({jobID:job.id, requestID:group.id}));
  const pendingMarkup = pendingPermissions.length ? `<div class="ai-pending-permissions"><div class="ai-pending-permissions-title"><div><strong>${t("Нужны разрешения")} (${pendingPermissions.length})</strong><p>${t("Все ожидающие действия собраны здесь, в конце чата.")}</p></div><div class="ai-approve-all"><button class="button primary small" data-permission-all>${t("Разрешить все")} (${pendingPermissions.length})</button><p>${t("Одноразово разрешить перечисленные статические действия и работу в REMnux; файлы на хосте не запускаются.")}</p></div></div>${pendingPermissions.map(({group, job, index}) => renderAIGroup(group, index, `pending-${job.id}`, job.id)).join("")}</div>` : "";
  return `<section class="ai-chat"><div class="ai-chat-header"><div><h3>${t("Чат по файлу")}</h3><p>${t("Спросите о поведении, строках или отчёте. Модель можно сменить ниже.")}</p></div>${badge(active ? "running" : sessionID ? "ready" : "waiting", statusLabel)}</div><div class="ai-chat-messages" id="ai-chat-messages">${messages || '<div class="ai-system-message"><span class="thinking-icon active">◌</span><div><strong>${t("Анализ начался")}</strong><p>${t("Сначала соберём базовые данные о файле, затем здесь появится ответ AI.")}</p></div></div>'}${pendingMarkup}</div><div class="ai-chat-compose"><div class="ai-chat-input-wrap"><textarea id="chat-input" rows="3" maxlength="8000" placeholder="${analysisActive ? t("Дождитесь завершения анализа…") : sessionID ? t("Спросите о файле…") : t("Чат откроется после подготовки")}" ${!sessionID || active || state.chatSending ? "disabled" : ""}>${escapeHtml(state.chatDraft)}</textarea><button class="chat-send-button" data-chat-send="${escapeHtml(sample.sha256)}" aria-label="${t("Отправить сообщение")}" title="${t("Отправить")}" ${!sessionID || active || state.chatSending || !state.chatDraft.trim() ? "disabled" : ""}>↑</button></div><div class="ai-chat-composer-footer"><div class="ai-chat-model-controls"><button id="analysis-model" class="chat-model-button" type="button" data-action="model" aria-haspopup="dialog" aria-label="${t("Модель для AI-анализа")}">${t("Модель")}</button><button id="analysis-variant" class="chat-model-button" type="button" data-action="variant" aria-haspopup="dialog" aria-label="${t("Уровень рассуждений")}">${t("Уровень")}</button><label class="permission-mode-control" title="${t("Ask always — спрашивать о REMnux и host MCP; Ask if needed — REMnux без запросов, host MCP спрашивать; Never ask — REMnux без запросов, host MCP блокировать")}"><span>${t("Разрешения")}</span><select id="permission-mode" data-permission-mode aria-label="${t("Режим permission-запросов")}"><option value="always" ${state.permissionMode === "always" ? "selected" : ""}>Ask always</option><option value="needed" ${state.permissionMode === "needed" ? "selected" : ""}>Ask if needed</option><option value="never" ${state.permissionMode === "never" ? "selected" : ""}>Never ask</option></select></label></div><span id="model-status"></span><span class="ai-chat-hint">${t("Enter — отправить · Shift+Enter — новая строка")}</span></div></div><button id="chat-scroll-bottom" class="chat-scroll-bottom" data-chat-scroll-bottom aria-label="${t("К последнему сообщению")}" title="${t("К последнему сообщению")}" hidden>↓</button></section>`;
}

function analysisTracker(sample, caseRecord, jobs) {
  const analyses = sample.analyses || {};
  const report = analyses.sample_card?.paths || sample.report_paths || {};
  const aiAnalysis = analyses.ai_analysis;
  const activeJob = jobs.some((job) => job.action !== "chat" && ["queued", "running"].includes(job.state));
  const deleteBlocked = jobs.some((job) => ["queued", "running"].includes(job.state));
  const verdict = sample.verdict || aiAnalysis?.verdict || "";
  const caseActive = !["closed", "archived"].includes(caseRecord.status);
  return `<div class="analysis-focus chat-focus">
    <button class="text-button analysis-back" data-route="analysis" data-analysis-home>${t("← Все анализы")}</button>
    <div class="analysis-file-line">
      <div class="analysis-file-main">
        <h2>${escapeHtml(sample.original_name)}</h2>
        <p>${formatBytes(sample.size)} · ${t("добавлен")} ${formatDate(sample.acquired_utc)}</p>
        <div class="analysis-badges">${verdict ? badge(verdict) : ""}${aiAnalysis ? `<span class="muted">AI: ${escapeHtml(aiAnalysis.confidence || "—")}</span>` : ""}<label class="analysis-status-toggle ${caseActive ? "active" : ""}" title="${activeJob ? t("Дождитесь завершения анализа") : t("Переключить активность анализа")}"><input type="checkbox" data-case-active-toggle ${caseActive ? "checked" : ""} ${activeJob ? "disabled" : ""} aria-label="${t("Анализ активен")}"><span class="analysis-status-track"><span></span></span><span>${caseActive ? t("Активный") : t("Неактивный")}</span></label></div>
      </div>
      <div class="analysis-primary-actions">
        ${report.pdf ? `<button class="button small primary" data-artifact-case="${escapeHtml(caseRecord.case_id)}" data-artifact-path="${escapeHtml(report.pdf)}" data-inline="1">${t("Открыть отчёт")}</button><button class="button small ghost" data-artifact-case="${escapeHtml(caseRecord.case_id)}" data-artifact-path="${escapeHtml(report.pdf)}" data-inline="0">${t("Скачать PDF")}</button>` : ""}
        ${report.docx ? `<button class="button small ghost" data-artifact-case="${escapeHtml(caseRecord.case_id)}" data-artifact-path="${escapeHtml(report.docx)}" data-inline="0">DOCX</button>` : ""}
        <button class="button small ghost" data-dynamic="${escapeHtml(sample.sha256)}" ${activeJob ? "disabled" : ""}>${t("Песочница")}</button>
        <button class="text-button" data-analysis="pipeline" data-sha="${escapeHtml(sample.sha256)}" ${activeJob ? "disabled" : ""}>${aiAnalysis ? t("Повторить AI-анализ") : t("Запустить AI-анализ")}</button>
        <button class="text-button danger" data-delete-case="${escapeHtml(caseRecord.case_id)}" data-delete-title="${escapeHtml(sample.original_name)}" ${deleteBlocked ? "disabled" : ""}>${t("Удалить анализ")}</button>
      </div>
    </div>
    ${swarmControls()}
    ${aiChatMarkup(sample, jobs)}
  </div>`;
}

function renderAnalysis() {
  if (!state.overview) return;
  const active = Boolean(state.activeAnalysis);
  const preAnalysis = $("#pre-analysis-settings");
  if (preAnalysis) preAnalysis.hidden = active;
  const preAnalysisSwarm = $("#pre-analysis-swarm");
  if (preAnalysisSwarm) preAnalysisSwarm.innerHTML = swarmControls();
  const zone = $("#analysis-create-zone");
  const listHeader = $("#analysis-list-header");
  if (zone) zone.hidden = active;
  if (listHeader) listHeader.hidden = active;
  const summary = $("#analysis-summary");
  if (summary) summary.textContent = `${t("Анализов")}: ${state.cases.length} · ${t("Файлов")}: ${state.samples.length}`;
  const signature = JSON.stringify([state.cases, state.activeAnalysis, state.caseDataSignature, state.jobs]);
  if (state.casesSignature === signature) return;
  state.casesSignature = signature;
  if (active && state.currentCase?.case) {
    const sample = state.currentCase.case.samples?.find((item) => item.sha256 === state.activeAnalysis.sha256);
    if (sample) {
      const librarySample = state.samples.find((item) => item.case_id === state.activeAnalysis.caseId && item.sha256 === sample.sha256) || {};
      const merged = {...sample, ...librarySample, analyses: sample.analyses};
      const jobs = state.jobs.filter((job) => job.case_id === state.activeAnalysis.caseId && (!job.sample_sha256 || job.sample_sha256 === sample.sha256));
      const liveView = captureAILiveView();
      $("#analysis-tracker").innerHTML = analysisTracker(merged, state.currentCase.case, jobs);
      renderModelPicker();
      renderVariantPicker();
      restoreAILiveView(liveView, jobs.some((job) => ["queued", "running"].includes(job.state)));
      $("#cases-list").innerHTML = "";
      return;
    }
  }
  $("#analysis-tracker").innerHTML = "";
  if (active) {
    $("#cases-list").innerHTML = emptyState("Загрузка анализа…", "Получаем данные из папки проекта.");
    return;
  }
  if (!state.cases.length) {
    $("#cases-list").innerHTML = emptyState("Анализов пока нет", "Перетащите файл в область выше — анализ создастся автоматически.");
    return;
  }
  $("#cases-list").innerHTML = state.cases.map((record) => {
    const title = record.title && record.title !== record.case_id ? record.title : record.case_id;
    const caseActive = !["closed", "archived"].includes(record.status);
    const activeJob = state.jobs.some((job) => job.case_id === record.case_id && job.action !== "chat" && ["queued", "running"].includes(job.state));
    const deleteBlocked = state.jobs.some((job) => job.case_id === record.case_id && ["queued", "running"].includes(job.state));
    return `<article class="case-card" tabindex="0" role="button" data-open-case="${escapeHtml(record.case_id)}" aria-label="${t("Открыть")} ${escapeHtml(record.case_id)}">
      <h3>${escapeHtml(title)}</h3>
      <p class="case-id mono">${escapeHtml(record.case_id)}</p>
      <div class="case-card-footer"><label class="analysis-status-toggle ${caseActive ? "active" : ""}" title="${activeJob ? t("Дождитесь завершения анализа") : t("Переключить активность анализа")}"><input type="checkbox" data-case-active-toggle data-case-id="${escapeHtml(record.case_id)}" ${caseActive ? "checked" : ""} ${activeJob ? "disabled" : ""} aria-label="${t("Анализ")} ${escapeHtml(title)} ${t("Активный")}"><span class="analysis-status-track"><span></span></span><span>${caseActive ? t("Активный") : t("Неактивный")}</span></label><span>${record.sample_count || 0} ${t("файл(ов)")} · ${formatDate(record.updated_utc)}</span><span>→</span><button class="text-button danger" data-delete-case="${escapeHtml(record.case_id)}" data-delete-title="${escapeHtml(title)}" ${deleteBlocked ? "disabled" : ""} title="${deleteBlocked ? t("Дождитесь завершения всех задач") : t("Удалить анализ")}">${t("Удалить")}</button></div>
    </article>`;
  }).join("");
}

function renderSamples() {
  if (!state.overview) return;
  const query = ($("#library-search")?.value || "").trim().toLowerCase();
  const filter = $("#library-filter")?.value || "all";
  const signature = JSON.stringify([state.samples, query, filter]);
  if (state.samplesSignature === signature) return;
  state.samplesSignature = signature;
  const filtered = state.samples.filter((sample) => {
    const haystack = `${sample.original_name} ${sample.sha256} ${sample.case_id} ${sample.case_title}`.toLowerCase();
    if (query && !haystack.includes(query)) return false;
    if (filter === "report") return Boolean(sample.report_paths?.pdf);
    if (filter === "dynamic") return Boolean(sample.dynamic_runs?.length);
    if (["malicious", "suspicious", "legitimate"].includes(filter)) return sample.verdict === filter;
    return true;
  });
  const reportCount = state.samples.filter((sample) => sample.report_paths?.pdf).length;
  $("#library-stats").textContent = `${t("Файлов")}: ${state.samples.length} · ${t("С отчётом")}: ${reportCount}`;
  if (!filtered.length) {
    $("#samples-library").innerHTML = emptyState(state.samples.length ? "Ничего не найдено" : "Здесь пока пусто", state.samples.length ? "Измените поиск или фильтр." : "Загрузите файл на вкладке «Анализы» — он появится здесь.");
    return;
  }
  $("#samples-library").innerHTML = filtered.map((sample) => {
    const reports = sample.report_paths || {};
    const subtitle = sample.case_title && sample.case_title !== sample.original_name ? sample.case_title : sample.case_id;
    return `<article class="library-card">
      <div class="sample-header"><div class="sample-title"><div class="sample-fingerprint">⬡</div><div><h3>${escapeHtml(sample.original_name)}</h3><p>${escapeHtml(subtitle)}</p></div></div>${badge(sample.verdict)}</div>
      <div class="hash-row"><span class="hash-value" title="${escapeHtml(sample.sha256)}">${escapeHtml(shortHash(sample.sha256, 24))}</span><button class="copy-button" data-copy="${escapeHtml(sample.sha256)}" title="${t("Копировать SHA-256")}">⧉</button></div>
      <div class="sample-meta"><span>${t("Размер")} <strong>${formatBytes(sample.size)}</strong></span><span>${t("добавлен")} <strong>${formatDate(sample.acquired_utc)}</strong></span><span>${t("Запусков")} <strong>${sample.dynamic_runs?.length || 0}</strong></span></div>
      <div class="sample-actions"><button class="button small primary" data-open-case="${escapeHtml(sample.case_id)}" data-open-sample="${escapeHtml(sample.sha256)}">${t("Открыть")}</button>${reports.pdf ? artifactButton(sample.case_id, reports.pdf, "Отчёт", true) : ""}${reports.docx ? artifactButton(sample.case_id, reports.docx, "DOCX") : ""}${reports.markdown ? artifactButton(sample.case_id, reports.markdown, "Markdown") : ""}</div>
    </article>`;
  }).join("");
}

function artifactButton(caseId, path, label = "Evidence", inline = false) {
  if (!path) return "";
  return `<button class="button small ghost" data-artifact-case="${escapeHtml(caseId)}" data-artifact-path="${escapeHtml(path)}" data-inline="${inline ? "1" : "0"}">${escapeHtml(t(label))}</button>`;
}

function sampleMarkup(sample, caseId, active) {
  const analyses = sample.analyses || {};
  const card = analyses.sample_card;
  const verdict = sample.verdict || "unknown";
  const runs = sample.dynamic_runs || [];
  const disabled = active ? "disabled" : "";
  return `<article class="sample-card" data-sample="${escapeHtml(sample.sha256)}">
    <div class="sample-header"><div class="sample-title"><div class="sample-fingerprint">⬡</div><div><h3>${escapeHtml(sample.original_name || t("без имени"))}</h3><p>${escapeHtml(sample.source_description || t("Загруженный файл"))}</p></div></div>${badge(verdict)}</div>
    <div class="hash-row"><span class="hash-value" title="${escapeHtml(sample.sha256)}">${escapeHtml(shortHash(sample.sha256, 24))}</span><button class="copy-button" data-copy="${escapeHtml(sample.sha256)}" title="${t("Копировать SHA-256")}">⧉</button></div>
    <div class="sample-meta"><span>${t("Размер")} <strong>${formatBytes(sample.size)}</strong></span><span>${t("добавлен")} <strong>${formatDate(sample.acquired_utc)}</strong></span><span>${t("Уверенность")} <strong>${escapeHtml(sample.verdict_confidence || "low")}</strong></span></div>
    <div class="sample-actions">
      <button class="button small primary" data-analysis="triage" data-sha="${escapeHtml(sample.sha256)}" ${disabled}>${t("Проверить файл")}</button>
      <button class="button small ghost" data-analysis="iocs" data-sha="${escapeHtml(sample.sha256)}" ${disabled}>${t("Индикаторы")}</button>
      <button class="button small ghost" data-dynamic="${escapeHtml(sample.sha256)}" ${disabled}>${t("Песочница")}</button>
      <button class="button small ghost" data-card="${escapeHtml(sample.sha256)}" ${disabled}>${t("Отчёт")}</button>
      ${card?.paths?.pdf ? artifactButton(caseId, card.paths.pdf, "Открыть отчёт", true) : ""}
      ${analyses.static_triage?.path ? artifactButton(caseId, analyses.static_triage.path, t("Данные проверки")) : ""}
    </div>
    ${runs.length ? `<div class="run-list"><div class="mini-label">${t("ЗАПУСКИ В ПЕСОЧНИЦЕ")}</div>${runs.slice(-4).reverse().map((run) => `<div class="run-item"><span class="mono">${escapeHtml(run.run_id)}</span>${badge(run.status)}${artifactButton(caseId, run.result_path, t("Результат"))}</div>`).join("")}</div>` : ""}
  </article>`;
}

function renderCase() {
  if (state.route !== "case") return;
  if (state.currentCase && state.caseRenderedSignature === state.caseDataSignature && $("#case-detail").children.length) return;
  if (!state.currentCase) {
    $("#case-detail").innerHTML = emptyState("Загрузка анализа…", "Получаем данные из папки проекта.");
    return;
  }
  const detail = state.currentCase;
  const record = detail.case;
  const samples = record.samples || [];
  const active = detail.active_job_count > 0;
  const statuses = {open:"Открыт", in_progress:"В работе", closed:"Закрыт", archived:"В архиве"};
  $("#case-detail").innerHTML = `
    <button class="text-button case-back" data-route="analysis">${t("← Все анализы")}</button>
    <div class="case-header"><div><h2>${escapeHtml(record.title || record.case_id)}</h2><p class="mono">${escapeHtml(record.case_id)}</p><p>${t("Аналитик")}: ${escapeHtml(record.analyst || "—")} · ${t("создан")} ${formatDate(record.created_utc)}</p></div>
      <div class="case-actions">${badge(record.status)}<select data-case-status aria-label="${t("Статус анализа")}">${Object.entries(statuses).map(([value, label]) => `<option value="${value}" ${value === record.status ? "selected" : ""}>${t(label)}</option>`).join("")}</select><button class="button small ghost" data-case-action="verify" ${active ? "disabled" : ""}>${t("Проверить целостность")}</button><button class="button small ghost" data-case-action="summary" ${active ? "disabled" : ""}>${t("Сводка")}</button></div></div>
    ${active ? `<div class="notice">${t("Идёт задача анализа. Изменения временно заблокированы.")}</div>` : ""}
    <div class="upload-zone" id="upload-zone" tabindex="0" role="button"><strong>${t("Перетащите файл сюда")}</strong><span>${t("или нажмите, чтобы выбрать · максимум 256 MiB")}</span><small id="upload-progress"></small><input id="sample-file" type="file" hidden></div>
    <div class="panel"><div class="panel-header"><div><h3>${t("Образцы")} <span class="mono">${samples.length}</span></h3><p>${t("Файл не исполняется на этом компьютере")}</p></div></div>
      <div class="sample-list">${samples.length ? samples.map((sample) => sampleMarkup(sample, record.case_id, active)).join("") : emptyState("Нет образцов", "Загрузите первый файл через область выше.")}</div></div>
    <div class="panel timeline"><div class="panel-header"><div><h3>${t("История")}</h3><p>${t("Последние события по образцу")}</p></div></div>${detail.timeline?.length ? `<div class="table-wrap"><table><thead><tr><th>${t("Время")}</th><th>${t("Событие")}</th><th>${t("Описание")}</th><th>Evidence</th></tr></thead><tbody>${detail.timeline.slice(-12).reverse().map((event) => `<tr><td class="mono">${formatDate(event.timestamp_utc)}</td><td>${escapeHtml(event.event_type)}</td><td>${escapeHtml(event.description)}</td><td class="mono">${escapeHtml(event.evidence_ref || "—")}</td></tr>`).join("")}</tbody></table></div>` : emptyState("История пуста", "События появятся после загрузки и анализа.")}</div>`;
  bindUploadZone();
  state.caseRenderedSignature = state.caseDataSignature;
}

function renderRemnux() {
  if (!state.overview) return;
  const signature = JSON.stringify([state.overview.remnux_preflight, state.jobs.filter((job) => job.action.startsWith("remnux-"))]);
  if (state.remnuxSignature === signature) return;
  state.remnuxSignature = signature;
  const preflight = state.overview.remnux_preflight;
  const latestCheck = state.jobs.find((job) => job.action === "remnux-check" && job.state === "completed" && job.result);
  const latestPrepare = state.jobs.find((job) => job.action === "remnux-prepare" && job.state === "completed" && job.result);
  const check = latestCheck?.result;
  const prepared = latestPrepare?.result || preflight;
  const isolation = check?.isolation_configured ? "enforced" : prepared?.isolation?.status || "unknown";
  const service = check?.lockdown_service_active;
  const tools = check?.tools || {};
  const toolCount = Object.values(tools).filter(Boolean).length;
  const toolTotal = Object.keys(tools).length;
  $("#remnux-overview").innerHTML = `
    <div class="remnux-hero"><div class="remnux-symbol">◇</div><div><h3>${t("Изолированная среда")}</h3><p>${t("Запуск файлов только внутри REMnux VM. На этом компьютере образец не исполняется.")}</p></div><div>${badge(isolation, isolation === "enforced" ? t("защита включена") : t("не подготовлена"))}</div></div>
    <article class="panel"><div class="panel-header"><div><h3>${t("Состояние")}</h3><p>${check ? `${t("Проверено")} ${formatDate(latestCheck.finished_utc)}` : t("Нажмите «Проверить», чтобы узнать состояние")}</p></div>${check ? badge(check.connected ? "completed" : "failed", check.connected ? t("на связи") : t("нет связи")) : ""}</div>
      <div class="status-grid">
        <div><span>${t("Подключение")}</span><strong>${check ? check.connected ? t("есть") : t("нет") : t("не проверено")}</strong></div>
        <div><span>${t("Защита сети")}</span><strong>${isolation === "enforced" ? t("включена") : t("не настроена")}</strong></div>
        <div><span>${t("Инструменты")}</span><strong>${toolTotal ? `${toolCount} / ${toolTotal}` : t("не проверены")}</strong></div>
        <div><span>${t("Запуск PE")}</span><strong>${check ? check.speakeasy_ok ? t("доступен") : t("недоступен") : t("не проверен")}</strong></div>
      </div>
      <div class="notice">${isolation === "enforced" ? t("Внешняя сеть для запускаемого файла заблокирована.") : t("Перед запуском нажмите «Подготовить», чтобы включить сетевую защиту.")}</div>
    </article>
    <details class="advanced-block">
      <summary>${t("Технические детали")}</summary>
      <div class="remnux-grid"><div>
        <div class="sample-meta"><span>VM <strong>${escapeHtml(check?.vm_state || "unknown")}</strong></span><span>Sudo <strong>${check ? check.sudo_ok : "—"}</strong></span><span>Speakeasy <strong>${check ? check.speakeasy_ok : "—"}</strong></span><span>Lockdown service <strong>${service === undefined ? "—" : service}</strong></span></div>
        <div class="panel top-gap"><div class="panel-header"><div><h3>${t("Инструменты VM")}</h3><p>${t("Доступность через SSH")}</p></div></div>
          ${toolTotal ? `<div class="tool-grid">${Object.entries(tools).map(([name, ok]) => `<div class="tool-item ${ok ? "ok" : "missing"}"><span>${escapeHtml(name)}</span></div>`).join("")}</div>` : emptyState("Нет данных", "Выполните проверку песочницы.")}
        </div>
      </div><aside>
        <div class="panel"><div class="panel-header"><div><h3>${t("Типы запуска")}</h3><p>${t("Определяются по формату файла")}</p></div></div><div class="runtime-list">
          <div class="runtime-item"><strong>ELF</strong><p>${t("Нативный запуск с ограничениями и записью событий.")}</p></div>
          <div class="runtime-item"><strong>PE</strong><p>${t("Эмуляция Windows API. Не заменяет настоящую Windows.")}</p></div>
          <div class="runtime-item"><strong>${t("Другое")}</strong><p>${t("Не запускается. Доступен только статический анализ.")}</p></div>
        </div></div>
        <div class="panel top-gap"><div class="panel-header"><div><h3>${t("Точка восстановления")}</h3></div></div><div class="notice">MARLEN prepared 2026-12-03<br>${t("Снимок VM не восстанавливается автоматически.")}</div></div>
      </aside></div>
    </details>`;
}

async function refreshCase() {
  if (!state.caseId || (state.route !== "case" && !(state.route === "analysis" && state.activeAnalysis))) return;
  const next = await api(`/api/cases/${encodeURIComponent(state.caseId)}`);
  const signature = JSON.stringify(next);
  if (signature !== state.caseDataSignature) {
    state.currentCase = next;
    state.caseDataSignature = signature;
  }
}

function stopJobStream() {
  jobStreamKey = "";
  if (jobStreamController) jobStreamController.abort();
  jobStreamController = null;
  if (jobStreamReconnect) clearTimeout(jobStreamReconnect);
  jobStreamReconnect = null;
}

function startJobStream() {
  const caseId = state.activeAnalysis?.caseId || "";
  const key = `${state.overview?.workspace || ""}:${caseId}`;
  if (key === jobStreamKey) return;
  stopJobStream();
  if (!caseId || !state.token) return;
  jobStreamKey = key;
  jobStreamController = new AbortController();
  void consumeJobStream(key, caseId, jobStreamController);
}

function upsertStreamJob(job, event) {
  const index = state.jobs.findIndex((item) => item.id === job.id);
  const current = index >= 0 ? state.jobs[index] : null;
  const merged = {...(current || {}), ...job};
  const events = current?.events || [];
  if (event) {
    const signature = JSON.stringify(event);
    const duplicate = events.slice(-20).some((item) => JSON.stringify(item) === signature);
    merged.events = duplicate ? events : [...events, event].slice(-500);
  } else if (job.events === undefined) {
    merged.events = events;
  }
  if (index >= 0) state.jobs[index] = merged;
  else state.jobs.unshift(merged);
}

function scheduleJobStreamReconnect(key) {
  if (key !== jobStreamKey) return;
  jobStreamReconnect = setTimeout(async () => {
    if (key !== jobStreamKey) return;
    jobStreamKey = "";
    await refreshAll();
    startJobStream();
  }, 1500);
}

async function consumeJobStream(key, caseId, controller) {
  try {
    const response = await fetch(`/api/jobs/stream?case_id=${encodeURIComponent(caseId)}`, {headers:{"X-Malre-Token":state.token}, signal:controller.signal});
    if (response.status === 401) showAuth();
    if (!response.ok || !response.body) throw new Error(`Stream HTTP ${response.status}`);
    const reader = response.body.getReader();
    const decoder = new TextDecoder();
    let buffer = "";
    while (true) {
      const {done, value} = await reader.read();
      if (done) break;
      buffer += decoder.decode(value, {stream:true});
      const lines = buffer.split("\n");
      buffer = lines.pop() || "";
      for (const line of lines) {
        if (!line.trim()) continue;
        const update = JSON.parse(line);
        if (update.type === "ping") continue;
        if (update.type === "snapshot") {
          state.jobs = [...state.jobs.filter((job) => job.case_id !== caseId), ...(update.jobs || [])];
          renderAnalysis();
          continue;
        }
        if (update.type === "resync") {
          await refreshAll();
          continue;
        }
        if (!update.job) continue;
        upsertStreamJob(update.job, update.type === "event" ? update.event : null);
        renderAnalysis();
        if (update.type === "state" && ["completed", "failed"].includes(update.job.state)) await refreshAll();
      }
    }
    if (!controller.signal.aborted) scheduleJobStreamReconnect(key);
  } catch (error) {
    if (!controller.signal.aborted) scheduleJobStreamReconnect(key);
  }
}

async function refreshAll({quiet = true} = {}) {
  if (!state.token || state.refreshing) return;
  state.refreshing = true;
  try {
    const [overview, jobs, library] = await Promise.all([api("/api/overview"), api("/api/jobs"), api("/api/samples")]);
    state.overview = overview;
    state.cases = overview.cases || [];
    state.samples = library.samples || [];
    state.jobs = jobs.jobs || [];
    if (state.activeAnalysis && !state.samples.some((sample) => sample.case_id === state.activeAnalysis.caseId && sample.sha256 === state.activeAnalysis.sha256)) {
      setActiveAnalysis(null);
      state.currentCase = null;
      state.caseDataSignature = "";
    }
    if (state.caseId && (state.route === "case" || (state.route === "analysis" && state.activeAnalysis))) await refreshCase();
    for (const job of state.jobs) {
      const previous = state.knownJobStates.get(job.id);
      if (previous && previous !== job.state && ["completed", "failed"].includes(job.state)) {
        toast(job.state === "completed" ? `${jobLabel(job.action)} завершено` : `${jobLabel(job.action)}: ошибка`, job.state === "completed" ? "success" : "error", job.error?.message || job.label);
      }
      state.knownJobStates.set(job.id, job.state);
    }
    $("#workspace-path").textContent = overview.workspace;
    $("#ui-version").textContent = `v${overview.version}`;
    if (!state.models.length) await loadModels();
    renderRoute();
    startJobStream();
    if (!quiet) toast("Данные обновлены", "success");
  } catch (error) {
    if (!quiet) toast("Не удалось обновить данные", "error", error.message);
  } finally {
    state.refreshing = false;
  }
}

async function submitAnalysis(action, sha, extra = {}, options = {}) {
  const analyst = state.currentCase?.case?.analyst || "web-ui";
  const job = await api("/api/analysis", {method:"POST", json:{action, case_id:state.caseId, sample:sha, analyst, model:selectedModel(), swarm:state.swarmEnabled, worker_model:selectedWorkerModel(), ...extra, permission_mode:state.permissionMode}});
  toast(`${jobLabel(action)} добавлено в очередь`, "success", job.id);
  state.route = "analysis";
  navigate("analysis");
  await refreshAll();
}

async function sendChat(sha) {
  const active = state.activeAnalysis;
  const message = state.chatDraft.trim();
  const pending = state.jobs.some((job) => job.action === "chat" && job.case_id === active?.caseId && job.sample_sha256 === active?.sha256 && ["queued", "running"].includes(job.state));
  if (!message || !active || pending || state.chatSending) return;
  state.chatSending = true;
  const button = $("[data-chat-send]");
  if (button) button.disabled = true;
  try {
    await api("/api/chat", {method:"POST", json:{case_id:active.caseId, sample:sha, message, model:selectedModel(), permission_mode:state.permissionMode}});
    state.chatDraft = "";
    toast("Сообщение добавлено в очередь AI-сессии", "success");
    await refreshAll();
    $("#chat-input")?.focus();
  } catch (error) {
    toast("Не удалось отправить сообщение", "error", error.message);
  } finally {
    state.chatSending = false;
    const currentButton = $("[data-chat-send]");
    if (currentButton) currentButton.disabled = !state.chatDraft.trim();
  }
}

function showDeleteCase(caseID, title = "") {
  if (!caseID) return;
  $("#delete-case-id").value = caseID;
  $("#delete-case-title").textContent = title && title !== caseID ? `${t(title)} · ${caseID}` : caseID;
  $("#delete-case-confirmation").value = "";
  $("#delete-case-dialog").showModal();
  $("#delete-case-confirmation").focus();
}

function showDynamic(sha, caseID = "") {
  if (caseID && caseID !== state.caseId) {
    toast("Действие относится к другому анализу", "error");
    return;
  }
  const sample = state.currentCase?.case?.samples?.find((item) => item.sha256 === sha) || state.samples.find((item) => item.sha256 === sha && (!caseID || item.case_id === caseID));
  if (!sample) {
    toast("Образец для динамического анализа не найден", "error");
    return;
  }
  $("#dynamic-sha").value = sha;
  $("#dynamic-verdict").value = "";
  $("#dynamic-confidence").value = "";
  $("#dynamic-notes").value = sample?.verdict_notes || "";
  $("#dynamic-acknowledge").checked = false;
  $("#dynamic-confirmation").value = "";
  $("#dynamic-dialog").showModal();
}

function showCard(sha) {
  const sample = state.currentCase.case.samples.find((item) => item.sha256 === sha);
  $("#card-sha").value = sha;
  $("#card-verdict").value = sample?.verdict || "unknown";
  $("#card-confidence").value = sample?.verdict_confidence || "low";
  $("#card-notes").value = sample?.verdict_notes || "";
  $("#card-dialog").showModal();
}

const REPORT_ZOOM_LEVELS = [50, 75, 100, 150, 200, 300];
const REPORT_ZOOM_CLASSES = REPORT_ZOOM_LEVELS.map((level) => `zoom-${level}`);

function applyReportZoom() {
  $$(".pdf-frame", $("#report-pages")).forEach((image) => {
    image.classList.remove(...REPORT_ZOOM_CLASSES);
    image.classList.add(`zoom-${REPORT_ZOOM_LEVELS[state.reportZoom]}`);
  });
  $("#report-zoom-label").textContent = `${REPORT_ZOOM_LEVELS[state.reportZoom]}%`;
  $("#report-zoom-out").disabled = state.reportZoom === 0;
  $("#report-zoom-in").disabled = state.reportZoom === REPORT_ZOOM_LEVELS.length - 1;
}

function zoomReportAt(container, nextIndex, clientX, clientY) {
  let anchor = null;
  let nearestDistance = Infinity;
  $$(".pdf-frame", container).forEach((page) => {
    const rect = page.getBoundingClientRect();
    if (!rect.width || !rect.height) return;
    const dx = clientX < rect.left ? rect.left - clientX : clientX > rect.right ? clientX - rect.right : 0;
    const dy = clientY < rect.top ? rect.top - clientY : clientY > rect.bottom ? clientY - rect.bottom : 0;
    const distance = dx * dx + dy * dy;
    if (distance < nearestDistance) {
      nearestDistance = distance;
      anchor = {page, x:(clientX - rect.left) / rect.width, y:(clientY - rect.top) / rect.height};
    }
  });
  state.reportZoom = nextIndex;
  applyReportZoom();
  if (!anchor) return;
  const rect = anchor.page.getBoundingClientRect();
  container.scrollLeft += rect.left - (clientX - anchor.x * rect.width);
  container.scrollTop += rect.top - (clientY - anchor.y * rect.height);
}

function clearReportObjectUrls() {
  for (const url of state.reportObjectUrls) URL.revokeObjectURL(url);
  state.reportObjectUrls = [];
}

async function fetchReportPage(caseId, path, page) {
  const response = await fetch(`/api/report-preview?case_id=${encodeURIComponent(caseId)}&path=${encodeURIComponent(path)}&page=${page}`, {headers:{"X-Malre-Token":state.token}});
  if (!response.ok) {
    const payload = await response.json();
    throw new Error(payload.error || `HTTP ${response.status}`);
  }
  return {blob:await response.blob(), pageCount:Number(response.headers.get("X-Page-Count") || 1)};
}

function appendReportPage(blob, page) {
  const url = URL.createObjectURL(blob);
  state.reportObjectUrls.push(url);
  const image = document.createElement("img");
  image.className = "pdf-frame";
  image.src = url;
  image.alt = `${t("Страница")} ${page} ${t("отчёта")}`;
  $("#report-pages").append(image);
  applyReportZoom();
}

async function loadReportDocument(caseId, path) {
  const dialog = $("#artifact-dialog");
  if (!dialog.open) dialog.showModal();
  clearReportObjectUrls();
  $("#report-pages").innerHTML = "";
  $("#report-page-label").textContent = t("Загрузка страниц…");
  const first = await fetchReportPage(caseId, path, 1);
  state.reportPreview = {caseId, path, pageCount:first.pageCount};
  appendReportPage(first.blob, 1);
  $("#report-page-label").textContent = `${first.pageCount} ${t("страниц")}`;
  for (let page = 2; page <= first.pageCount; page++) {
    const next = await fetchReportPage(caseId, path, page);
    appendReportPage(next.blob, page);
  }
}

async function openArtifact(caseId, path, inline, button) {
  if (inline) {
    try { await loadReportDocument(caseId, path); }
    catch (error) { toast("Не удалось открыть отчёт", "error", error.message); }
    finally { if (button) button.disabled = false; }
    return;
  }
  try {
    const response = await fetch(`/api/artifact?case_id=${encodeURIComponent(caseId)}&path=${encodeURIComponent(path)}&inline=0`, {headers:{"X-Malre-Token":state.token}});
    if (!response.ok) {
      const payload = await response.json();
      throw new Error(payload.error || `HTTP ${response.status}`);
    }
    const blob = await response.blob();
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = path.split("/").pop() || "artifact";
    document.body.append(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  } catch (error) {
    toast("Не удалось открыть Evidence", "error", error.message);
  } finally {
    if (button) button.disabled = false;
  }
}

async function openAnalysis(caseId, sha256 = "") {
  const librarySample = state.samples.find((item) => item.case_id === caseId && (!sha256 || item.sha256 === sha256));
  setActiveAnalysis({caseId, sha256: sha256 || librarySample?.sha256 || ""});
  state.currentCase = null;
  state.caseDataSignature = "";
  state.caseRenderedSignature = "";
  state.route = "analysis";
  navigate("analysis");
  await refreshCase();
  if (!state.activeAnalysis.sha256) {
    const sample = state.currentCase?.case?.samples?.[0];
    if (sample) setActiveAnalysis({caseId, sha256:sample.sha256});
  }
  state.casesSignature = "";
  renderRoute();
}

async function createAnalysisFromFile(file) {
  if (!file || state.autoIntake) return;
  state.autoIntake = true;
  const progress = $("#analysis-upload-progress");
  if (progress) progress.textContent = `${t("Создание анализа из")} ${file.name}…`;
  try {
    const analyst = state.currentCase?.case?.analyst || "web-ui";
    const result = await api(`/api/auto-intake?filename=${encodeURIComponent(file.name)}&analyst=${encodeURIComponent(analyst)}`, {
      method:"POST", headers:{"Content-Type":"application/octet-stream"}, body:file,
    });
    toast("Файл принят. Базовый и статический анализ запущены", "success", `${result.case.case_id} · ${result.case.title}`);
    if (progress) progress.textContent = "";
    setActiveAnalysis({caseId:result.case.case_id, sha256:result.sample.sha256});
    state.currentCase = null;
    state.caseDataSignature = "";
    await submitAnalysis("pipeline", result.sample.sha256, {}, {navigateToJobs:false});
  } catch (error) {
    toast("Не удалось создать анализ", "error", error.message);
    if (progress) progress.textContent = tMessage(error.message);
  } finally {
    state.autoIntake = false;
  }
}

function bindAnalysisDropZones() {
  $$('[data-analysis-drop]').forEach((zone) => {
    zone.addEventListener("dragover", (event) => { event.preventDefault(); event.stopPropagation(); zone.classList.add("dragging"); });
    zone.addEventListener("dragleave", () => zone.classList.remove("dragging"));
    zone.addEventListener("drop", (event) => {
      event.preventDefault();
      event.stopPropagation();
      zone.classList.remove("dragging");
      if (event.dataTransfer.files.length) createAnalysisFromFile(event.dataTransfer.files[0]);
    });
  });
  const zone = $("#analysis-create-zone");
  const input = $("#analysis-file");
  if (zone && input) {
    zone.addEventListener("click", () => input.click());
    zone.addEventListener("keydown", (event) => { if (["Enter", " "].includes(event.key)) { event.preventDefault(); input.click(); } });
    input.addEventListener("change", () => { if (input.files.length) createAnalysisFromFile(input.files[0]); });
  }
}

function bindUploadZone() {
  const zone = $("#upload-zone");
  const input = $("#sample-file");
  if (!zone || !input) return;
  zone.addEventListener("click", (event) => { if (event.target !== input) input.click(); });
  zone.addEventListener("keydown", (event) => { if (["Enter", " "].includes(event.key)) { event.preventDefault(); input.click(); } });
  zone.addEventListener("dragover", (event) => { event.preventDefault(); zone.classList.add("dragging"); });
  zone.addEventListener("dragleave", () => zone.classList.remove("dragging"));
  zone.addEventListener("drop", (event) => {
    event.preventDefault();
    zone.classList.remove("dragging");
    if (event.dataTransfer.files.length) uploadSample(event.dataTransfer.files[0]);
  });
  input.addEventListener("change", () => { if (input.files.length) uploadSample(input.files[0]); });
}

async function uploadSample(file) {
  const progress = $("#upload-progress");
  if (progress) progress.textContent = `${t("Загрузка")} ${file.name} (${formatBytes(file.size)})…`;
  try {
    const analyst = state.currentCase?.case?.analyst || "web-ui";
    const result = await api(`/api/cases/${encodeURIComponent(state.caseId)}/samples?filename=${encodeURIComponent(file.name)}&analyst=${encodeURIComponent(analyst)}&source=${encodeURIComponent("Web UI upload")}`, {
      method:"POST", headers:{"Content-Type":"application/octet-stream"}, body:file,
    });
    toast("Образец зарегистрирован", "success", result.sample.sha256);
    await refreshAll();
  } catch (error) {
    toast("Ошибка intake", "error", error.message);
    if (progress) progress.textContent = tMessage(error.message);
  }
}

async function saveVirusTotalKey(button) {
  const card = button.closest(".ai-virustotal");
  const input = card?.querySelector("[data-virustotal-key-input]");
  if (!input || !input.value.trim()) {
    toast("Вставьте VirusTotal API key", "error");
    input?.focus();
    return;
  }
  button.disabled = true;
  input.disabled = true;
  try {
    const response = await api("/api/virustotal", {method:"POST", json:{action:"save_key", api_key:input.value.trim(), case_id:state.caseId, sample:button.dataset.sample}});
    input.value = "";
    state.virusTotalKeyEditing = "";
    if (state.overview) state.overview.virustotal_key_configured = true;
    const rejected = response.record?.status === "requires_key";
    toast(response.lookup_pending ? "Ключ сохранён. Lookup будет выполнен при следующем анализе." : rejected ? "Ключ сохранён, но VirusTotal его отклонил" : "Ключ сохранён. VirusTotal обновлён.", rejected ? "error" : "success");
    await refreshAll();
  } catch (error) {
    toast("Не удалось сохранить VirusTotal key", "error", error.message);
    button.disabled = false;
    input.disabled = false;
  }
}

async function approveAllPermissions() {
  const requests = state.pendingPermissionRequests.map((item) => ({...item}));
  if (!requests.length) return;
  const button = $("[data-permission-all]");
  if (button) button.disabled = true;
  let approved = 0;
  const failures = [];
  for (const request of requests) {
    try {
      await api("/api/permission", {method:"POST", json:{job_id:request.jobID, request_id:request.requestID, decision:"once"}});
      approved++;
    } catch (error) {
      failures.push(error.message);
    }
  }
  await refreshAll();
  if (failures.length) toast(`Разрешено: ${approved}/${requests.length}`, "error", failures.join(" · "));
  else toast(`Разрешены все действия: ${approved}`, "success");
  if (button) button.disabled = false;
}

async function handleClick(event) {
  if (event.target.closest(".analysis-status-toggle")) return;
  const deleteCase = event.target.closest("[data-delete-case]");
  if (deleteCase) {
    showDeleteCase(deleteCase.dataset.deleteCase, deleteCase.dataset.deleteTitle || "");
    return;
  }
  const route = event.target.closest("[data-route]");
  if (route) {
    if (route.hasAttribute("data-analysis-home")) { showAnalysisList(); return; }
    navigate(route.dataset.route);
    return;
  }
  const opener = event.target.closest("[data-open-case]");
  if (opener) { await openAnalysis(opener.dataset.openCase, opener.dataset.openSample || ""); return; }
  const closer = event.target.closest("[data-close]");
  if (closer) { $(`#${closer.dataset.close}`).close(); return; }
  const action = event.target.closest("[data-action]");
  if (action?.dataset.action === "refresh") { await refreshAll({quiet:false}); return; }
  if (action?.dataset.action === "settings") {
    $("#settings-dialog").showModal();
    return;
  }
  if (action?.dataset.action === "model") {
    openModelDialog("coordinator");
    return;
  }
  if (action?.dataset.action === "worker-model") {
    openModelDialog("worker");
    return;
  }
  if (action?.dataset.action === "variant") {
    renderVariantPicker();
    $("#variant-dialog").showModal();
    return;
  }
  if (action?.dataset.action === "theme") {
    try { await saveThemePreference(state.theme === "dark" ? "light" : "dark", true); }
    catch (error) { toast(t("Не удалось сменить тему"), "error", error.message); }
    return;
  }
  if (action?.dataset.action === "language") {
    try { await saveLanguagePreference(state.language === "en" ? "ru" : "en"); }
    catch (error) { toast(t("Не удалось сменить язык"), "error", error.message); }
    return;
  }
  if (action?.dataset.action === "workspace") {
    if ($("#settings-dialog")?.open) $("#settings-dialog").close();
    $("#workspace-input").value = state.overview?.workspace || "";
    $("#workspace-dialog").showModal();
    $("#workspace-input").focus();
    return;
  }
  const variantButton = event.target.closest("[data-variant]");
  if (variantButton) { selectVariant(variantButton.dataset.variant || ""); return; }
  const modelButton = event.target.closest("[data-model-index]");
  if (modelButton) {
    const model = state.models[Number(modelButton.dataset.modelIndex)];
    if (model) {
      const variant = modelButton.classList.contains("model-choice")
        ? (model.variants?.includes("high") ? "high" : model.variants?.[0] || "")
        : (modelButton.dataset.modelVariant || "");
      selectModel(model, variant);
    }
    return;
  }
  if (event.target.closest("[data-chat-scroll-bottom]")) { scrollChatToBottom(true); return; }
  const virusTotalEdit = event.target.closest("[data-vt-edit-key]");
  if (virusTotalEdit) {
    state.virusTotalKeyEditing = virusTotalEdit.dataset.sample || "";
    state.casesSignature = "";
    renderAnalysis();
    requestAnimationFrame(() => $("[data-virustotal-key-input]")?.focus());
    return;
  }
  if (event.target.closest("[data-vt-cancel-key]")) {
    state.virusTotalKeyEditing = "";
    state.casesSignature = "";
    renderAnalysis();
    return;
  }
  const virusTotalKeyButton = event.target.closest("[data-vt-save-key]");
  if (virusTotalKeyButton) { await saveVirusTotalKey(virusTotalKeyButton); return; }
  if (event.target.closest("[data-permission-all]")) { await approveAllPermissions(); return; }
  const permission = event.target.closest("[data-permission-request]");
  if (permission) {
    const buttons = $$(`[data-permission-request="${CSS.escape(permission.dataset.permissionRequest)}"]`);
    buttons.forEach((button) => { button.disabled = true; });
    try {
      await api("/api/permission", {method:"POST", json:{job_id:permission.dataset.permissionJob, request_id:permission.dataset.permissionRequest, decision:permission.dataset.permissionDecision}});
      toast(permission.dataset.permissionDecision === "once" ? "Разрешение выдано один раз" : "Permission request отклонён", "success");
      await refreshAll();
    } catch (error) {
      toast("Не удалось ответить на permission request", "error", error.message);
      buttons.forEach((button) => { button.disabled = false; });
    }
    return;
  }
  const chat = event.target.closest("[data-chat-send]");
  if (chat) { await sendChat(chat.dataset.chatSend); return; }
  const analysis = event.target.closest("[data-analysis]");
  if (analysis) {
    analysis.disabled = true;
    try { await submitAnalysis(analysis.dataset.analysis, analysis.dataset.sha); }
    catch (error) { toast("Не удалось запустить задачу", "error", error.message); analysis.disabled = false; }
    return;
  }
  const dynamic = event.target.closest("[data-dynamic]");
  if (dynamic) { showDynamic(dynamic.dataset.dynamic, dynamic.dataset.dynamicCase || ""); return; }
  const card = event.target.closest("[data-card]");
  if (card) { showCard(card.dataset.card); return; }
  const caseAction = event.target.closest("[data-case-action]");
  if (caseAction) {
    caseAction.disabled = true;
    try { await submitAnalysis(caseAction.dataset.caseAction, "", {}); }
    catch (error) { toast("Операция не запущена", "error", error.message); caseAction.disabled = false; }
    return;
  }
  const remnux = event.target.closest("[data-action^='remnux-']");
  if (remnux) {
    const actionName = remnux.dataset.action === "remnux-check" ? "check" : "prepare";
    remnux.disabled = true;
    try {
      const job = await api("/api/remnux", {method:"POST", json:{action:actionName}});
      toast(`${jobLabel(job.action)} добавлено в очередь`, "success");
      navigate("sandbox");
      await refreshAll();
    } catch (error) { toast("Sandbox action failed", "error", error.message); }
    finally { remnux.disabled = false; }
    return;
  }
  const artifact = event.target.closest("[data-artifact-path]");
  if (artifact) {
    artifact.disabled = true;
    await openArtifact(artifact.dataset.artifactCase || state.caseId, artifact.dataset.artifactPath, artifact.dataset.inline === "1", artifact);
    return;
  }
  const copy = event.target.closest("[data-copy]");
  if (copy) {
    try { await navigator.clipboard.writeText(copy.dataset.copy); toast("SHA-256 скопирован", "success"); }
    catch (_) { toast("Не удалось использовать clipboard", "error"); }
  }
}

async function handleChange(event) {
  if (event.target.matches("[data-swarm-toggle]")) {
    state.swarmEnabled = event.target.checked;
    try { localStorage.setItem(SWARM_KEY, String(state.swarmEnabled)); } catch (_) { /* optional storage */ }
    state.casesSignature = "";
    renderAnalysis();
    return;
  }
  if (event.target.matches("[data-case-active-toggle]")) {
    const checked = event.target.checked;
    const caseID = event.target.dataset.caseId || state.caseId;
    event.target.disabled = true;
    try {
      await api(`/api/cases/${encodeURIComponent(caseID)}/status`, {method:"POST", json:{status:checked ? "open" : "closed", analyst:state.currentCase?.case?.analyst || "web-ui", notes:checked ? "Analysis reactivated in Web UI" : "Analysis marked inactive in Web UI"}});
      toast(checked ? "Анализ отмечен активным" : "Анализ отмечен неактивным", "success");
      await refreshAll();
    } catch (error) {
      event.target.checked = !checked;
      event.target.closest(".analysis-status-toggle")?.classList.toggle("active", !checked);
      toast("Не удалось изменить статус анализа", "error", error.message);
    } finally {
      event.target.disabled = false;
    }
    return;
  }
  if (event.target.matches("[data-permission-mode]")) {
    const mode = ["always", "needed", "never"].includes(event.target.value) ? event.target.value : "always";
    state.permissionMode = mode;
    try { localStorage.setItem(PERMISSION_MODE_KEY, mode); } catch (_) { /* optional storage */ }
    const detail = {
      always: "Каждое permission-действие будет требовать решение",
      needed: "Read-only static tools разрешены; чувствительные операции будут спрашивать",
      never: "Запросы отключены; обязательные approval-операции будут блокироваться",
    }[mode];
    toast(`Permission mode: ${event.target.selectedOptions[0].textContent}`, "success", detail);
    return;
  }
  if (event.target.matches("[data-case-status]")) {
    try {
      await api(`/api/cases/${encodeURIComponent(state.caseId)}/status`, {method:"POST", json:{status:event.target.value, analyst:state.currentCase.case.analyst || "web-ui", notes:"Changed through Web UI"}});
      toast("Статус анализа обновлён", "success");
      await refreshAll();
    } catch (error) { toast("Не удалось изменить статус", "error", error.message); }
  }
}

function bindForms() {
  $("#setup-form").addEventListener("change", (event) => {
    if (event.target.name === "setup-theme") applyTheme(event.target.value);
  });
  $("#setup-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    const prepare = event.submitter?.dataset.setupPrepare === "1";
    const buttons = $$("button", event.target);
    buttons.forEach((button) => { button.disabled = true; });
    try {
      const theme = event.target.querySelector('[name="setup-theme"]:checked').value;
      const workspace = $("#setup-workspace").value.trim();
      await saveThemePreference(theme, true, workspace, prepare ? $("#setup-remnux-password").value : "");
      $("#setup-dialog").close();
      if (prepare) {
        await api("/api/remnux", {method:"POST", json:{action:"prepare"}});
        navigate("sandbox");
        toast("REMnux preparation запущена", "success");
      }
      await refreshAll();
    } catch (error) {
      toast("Не удалось сохранить первую настройку", "error", error.message);
    } finally {
      buttons.forEach((button) => { button.disabled = false; });
    }
  });
  const reportContainer = $("#report-page-container");
  reportContainer.addEventListener("wheel", (event) => {
    if (!state.reportPreview) return;
    event.preventDefault();
    const oldIndex = state.reportZoom;
    const nextIndex = Math.max(0, Math.min(REPORT_ZOOM_LEVELS.length - 1, oldIndex + (event.deltaY < 0 ? 1 : -1)));
    if (nextIndex === oldIndex) return;
    zoomReportAt(reportContainer, nextIndex, event.clientX, event.clientY);
  }, {passive:false});
  let pan = null;
  reportContainer.addEventListener("pointerdown", (event) => {
    if (event.button !== 0) return;
    pan = {id:event.pointerId, x:event.clientX, y:event.clientY, left:reportContainer.scrollLeft, top:reportContainer.scrollTop};
    reportContainer.setPointerCapture(event.pointerId);
    reportContainer.classList.add("dragging");
    event.preventDefault();
  });
  reportContainer.addEventListener("pointermove", (event) => {
    if (!pan || pan.id !== event.pointerId) return;
    reportContainer.scrollLeft = pan.left - (event.clientX - pan.x);
    reportContainer.scrollTop = pan.top - (event.clientY - pan.y);
  });
  const stopPan = (event) => {
    if (!pan || pan.id !== event.pointerId) return;
    if (reportContainer.hasPointerCapture(event.pointerId)) reportContainer.releasePointerCapture(event.pointerId);
    pan = null;
    reportContainer.classList.remove("dragging");
  };
  reportContainer.addEventListener("pointerup", stopPan);
  reportContainer.addEventListener("pointercancel", stopPan);
  reportContainer.addEventListener("dragstart", (event) => event.preventDefault());
  $("#report-zoom-out").addEventListener("click", () => {
    if (state.reportZoom > 0) { state.reportZoom -= 1; applyReportZoom(); }
  });
  $("#report-zoom-in").addEventListener("click", () => {
    if (state.reportZoom < REPORT_ZOOM_LEVELS.length - 1) { state.reportZoom += 1; applyReportZoom(); }
  });
  $("#report-zoom-fit").addEventListener("click", () => { state.reportZoom = 2; applyReportZoom(); });
  $("#artifact-dialog").addEventListener("close", () => {
    clearReportObjectUrls();
    $("#report-pages").innerHTML = "";
    state.reportPreview = null;
  });
  $("#auth-form").addEventListener("submit", (event) => {
    event.preventDefault();
    const token = $("#auth-token").value.trim();
    if (!token) return;
    state.token = token;
    try { sessionStorage.setItem(TOKEN_KEY, token); } catch (_) { /* no-op */ }
    $("#auth-dialog").close();
    location.reload();
  });
  $("#workspace-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    const submit = event.target.querySelector("[type=submit]");
    submit.disabled = true;
    try {
      const result = await api("/api/workspace", {method:"POST", json:{path:$("#workspace-input").value.trim()}});
      $("#workspace-dialog").close();
      setActiveAnalysis(null);
      state.currentCase = null;
      state.jobs = [];
      state.knownJobStates.clear();
      state.caseDataSignature = "";
      state.casesSignature = "";
      toast("Workspace выбран", "success", result.workspace);
      await refreshAll();
    } catch (error) {
      toast("Не удалось сменить workspace", "error", error.message);
    } finally { submit.disabled = false; }
  });
  $("#delete-case-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    const caseID = $("#delete-case-id").value;
    const confirmation = $("#delete-case-confirmation").value.trim();
    if (!caseID || confirmation !== caseID) {
      toast("Введите точный ID анализа для подтверждения", "error");
      return;
    }
    const submit = event.target.querySelector("[type=submit]");
    submit.disabled = true;
    try {
      const result = await api(`/api/cases/${encodeURIComponent(caseID)}`, {method:"DELETE", json:{confirmation}});
      $("#delete-case-dialog").close();
      showAnalysisList();
      toast("Анализ перемещён в корзину", "success", result.trash_path);
      await refreshAll({quiet:true});
    } catch (error) {
      toast("Не удалось удалить анализ", "error", error.message);
    } finally { submit.disabled = false; }
  });
  $("#dynamic-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    const confirmation = $("#dynamic-confirmation").value;
    const acknowledged = $("#dynamic-acknowledge").checked;
    if (confirmation !== "EXECUTE_IN_REMNUX" || !acknowledged) {
      toast("Подтвердите изолированную VM и введите точную фразу", "error");
      return;
    }
    const submit = event.target.querySelector("[type=submit]");
    submit.disabled = true;
    try {
      await submitAnalysis("dynamic", $("#dynamic-sha").value, {
        confirmation, acknowledge_isolated_vm:acknowledged,
        runtime:$("#dynamic-runtime").value,
        timeout_seconds:Number($("#dynamic-timeout").value),
        verdict:$("#dynamic-verdict").value || null,
        confidence:$("#dynamic-confidence").value || null,
        verdict_notes:$("#dynamic-notes").value,
      }, {navigateToJobs:false});
      $("#dynamic-dialog").close();
    } catch (error) { toast("Dynamic run не запущен", "error", error.message); }
    finally { submit.disabled = false; }
  });
  $("#card-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    const submit = event.target.querySelector("[type=submit]");
    submit.disabled = true;
    try {
      await submitAnalysis("card", $("#card-sha").value, {
        verdict:$("#card-verdict").value,
        confidence:$("#card-confidence").value,
        verdict_notes:$("#card-notes").value,
      });
      $("#card-dialog").close();
    } catch (error) { toast("Не удалось создать карточку", "error", error.message); }
    finally { submit.disabled = false; }
  });
}

async function initialize() {
  document.addEventListener("click", handleClick);
  document.addEventListener("change", handleChange);
  window.addEventListener("scroll", updateChatScrollButton, {passive:true});
  window.addEventListener("resize", updateChatScrollButton);
  document.addEventListener("input", (event) => {
    if (event.target.id !== "chat-input") return;
    state.chatDraft = event.target.value;
    const button = $("[data-chat-send]");
    if (button) button.disabled = state.chatSending || !state.chatDraft.trim() || state.jobs.some((job) => job.action === "chat" && job.case_id === state.activeAnalysis?.caseId && job.sample_sha256 === state.activeAnalysis?.sha256 && ["queued", "running"].includes(job.state));
  });
  document.addEventListener("keydown", (event) => {
    if (event.target.id === "chat-input" && event.key === "Enter" && !event.shiftKey) {
      event.preventDefault();
      if (state.activeAnalysis) sendChat(state.activeAnalysis.sha256);
    }
  });
  $("#library-search").addEventListener("input", renderSamples);
  $("#library-filter").addEventListener("change", renderSamples);
  bindAnalysisDropZones();
  bindForms();
  $("#model-search").addEventListener("input", renderModelPicker);
  window.addEventListener("hashchange", async () => {
    routeFromHash();
    if (state.caseId && (state.route === "case" || (state.route === "analysis" && state.activeAnalysis))) {
      try { await refreshCase(); } catch (error) { toast("Анализ не найден", "error", error.message); }
    }
    renderRoute();
  });
  routeFromHash();
  if (!state.token) { showAuth(); renderRoute(); return; }
  await Promise.all([refreshAll({quiet:false}), loadModels()]);
  await loadUIPreferences();
  state.initialized = true;
  setInterval(() => { if (!document.hidden) refreshAll(); }, 4000);
}

initialize();
