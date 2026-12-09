"use strict";

const TOKEN_KEY = `malre-token-${location.host}`;
const ACTIVE_KEY = `marlen-active-analysis-${location.host}`;
const MODEL_KEY = `marlen-selected-model-${location.host}`;
const PERMISSION_MODE_KEY = `marlen-permission-mode-${location.host}`;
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
let storedAnalysis = null;
let storedModel = null;
try { storedAnalysis = JSON.parse(sessionStorage.getItem(ACTIVE_KEY) || "null"); } catch (_) { /* invalid or unavailable storage */ }
try { storedModel = JSON.parse(localStorage.getItem(MODEL_KEY) || "null"); } catch (_) { /* invalid or unavailable storage */ }

const state = {
  token: initialToken,
  route: "analysis",
  caseId: storedAnalysis?.caseId || "",
  activeAnalysis: storedAnalysis,
  overview: null,
  cases: [],
  samples: [],
  models: [],
  defaultModel: null,
  selectedModel: storedModel,
  permissionMode: storedPermissionMode,
  reportPreview: null,
  reportObjectUrls: [],
  reportZoom: 2,
  attributionSHA: "",
  attributionCaseID: "",
  attributionLoading: false,
  jobs: [],
  currentCase: null,
  caseDataSignature: "",
  caseRenderedSignature: "",
  dashboardSignature: "",
  casesSignature: "",
  samplesSignature: "",
  remnuxSignature: "",
  refreshing: false,
  autoIntake: false,
  chatDraft: "",
  chatSending: false,
  pendingPermissionIDs: new Set(),
  pendingPermissionRequests: [],
  scrollToPendingPermission: false,
  knownJobStates: new Map(),
  initialized: false,
};

let jobStreamKey = "";
let jobStreamController = null;
let jobStreamReconnect = null;

const ROUTES = {
  dashboard: ["CONTROL CENTER", "Обзор", "Состояние harness и последние исследования"],
  analysis: ["ANALYSIS", "Анализ", "Создание исследования перетаскиванием файла"],
  samples: ["SAMPLE LIBRARY", "Образцы", "Файлы и отчёты внутри workspace"],
  case: ["ANALYSIS WORKSPACE", "Анализ", "Исследование образцов"],
  sandbox: ["ISOLATED RUNTIME", "Sandbox", "Состояние изолированной среды"],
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
  return Number.isNaN(date.getTime()) ? String(value) : date.toLocaleString("ru-RU", { day:"2-digit", month:"2-digit", hour:"2-digit", minute:"2-digit", second:"2-digit" });
};
const badge = (value, label = "") => `<span class="badge ${escapeHtml(value || "unknown")}">${escapeHtml(label || value || "unknown")}</span>`;
const emptyState = (title, text) => `<div class="empty-state"><strong>${escapeHtml(title)}</strong>${escapeHtml(text)}</div>`;
const jobLabel = (action) => ({pipeline:"Triage + статический + AI",triage:"Static triage",iocs:"IOC extraction",dynamic:"Динамический анализ в Sandbox",card:"Карточка",chat:"Сообщение AI",verify:"Verify",summary:"Сводка","remnux-check":"Sandbox check","remnux-prepare":"Sandbox prepare"})[action] || action;

function showAuth() {
  const dialog = $("#auth-dialog");
  if (!dialog.open) dialog.showModal();
}

function toast(message, type = "info", detail = "") {
  const item = document.createElement("div");
  item.className = `toast ${type}`;
  const text = document.createElement("span");
  text.textContent = message;
  item.append(text);
  if (detail) {
    const small = document.createElement("small");
    small.textContent = detail;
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
  try {
    if (value) sessionStorage.setItem(ACTIVE_KEY, JSON.stringify(value));
    else sessionStorage.removeItem(ACTIVE_KEY);
  } catch (_) { /* storage is optional */ }
  startJobStream();
}

function selectedModel() {
  return state.selectedModel || state.defaultModel || {id:"k3.1-pro-highspeed", providerID:"kimi-code-plan-cn", variant:"high"};
}

function selectModel(model, variant = "") {
  state.selectedModel = {id:model.id, providerID:model.providerID, variant};
  try { localStorage.setItem(MODEL_KEY, JSON.stringify(state.selectedModel)); } catch (_) { /* optional */ }
  $("#model-dialog").close();
  renderModelPicker();
  renderVariantPicker();
}

function renderModelPicker() {
  const button = $("#analysis-model");
  if (!button) return;
  const current = selectedModel();
  const available = state.models.find((model) => model.id === current.id && model.providerID === current.providerID);
  button.innerHTML = `<span class="model-current-name">${escapeHtml(available?.name || current.id)}</span><span class="model-chevron">⌄</span>`;
  button.title = "Модель для следующего сообщения или AI-анализа";
  $("#model-status").textContent = state.models.length ? "OpenCode SDK" : "Список моделей недоступен";
  const query = ($("#model-search")?.value || "").trim().toLowerCase();
  const filtered = state.models.filter((model) => `${model.name} ${model.id} ${model.providerID}`.toLowerCase().includes(query));
  const providers = [...new Set(filtered.map((model) => model.providerID))].sort();
  const unavailable = !available && current.id ? `<div class="warning-block"><strong>${escapeHtml(current.id)}</strong><p>Выбранная модель сейчас отсутствует в списке. Она не была заменена автоматически.</p></div>` : "";
  $("#model-list").innerHTML = unavailable + (providers.length ? providers.map((provider) => `
    <section class="model-provider"><h3>${escapeHtml(provider)}</h3>${filtered.filter((model) => model.providerID === provider).map((model) => {
      const index = state.models.indexOf(model);
      const variants = model.variants?.length ? model.variants : [""];
      const activeModel = current.id === model.id && current.providerID === model.providerID;
      return `<div class="model-row ${activeModel ? "selected" : ""}"><button class="model-choice" data-model-index="${index}" data-model-variant=""><span>${escapeHtml(model.name)}</span><small>${escapeHtml(model.id)}</small></button><div class="model-variants">${variants.map((variant) => `<button class="model-variant ${activeModel && current.variant === variant ? "active" : ""}" data-model-index="${index}" data-model-variant="${escapeHtml(variant)}">${escapeHtml(variant || "default")}</button>`).join("")}</div></div>`;
    }).join("")}</section>`).join("") : '<div class="empty-state">Нет моделей по текущему фильтру</div>');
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
  const button = $("#analysis-variant");
  if (!button) return;
  const current = selectedModel();
  const available = state.models.find((model) => model.id === current.id && model.providerID === current.providerID);
  const variants = available?.variants?.length ? available.variants : [""];
  button.innerHTML = `<span>${escapeHtml(current.variant || "default")}</span><span class="model-chevron">⌄</span>`;
  button.disabled = !available;
  button.title = available ? "Уровень рассуждений" : "Выбранная модель отсутствует в списке";
  $("#variant-list").innerHTML = available ? variants.map((variant) => `<button class="variant-choice ${current.variant === variant ? "active" : ""}" data-variant="${escapeHtml(variant)}"><strong>${escapeHtml(variant || "default")}</strong><small>${variant ? "Уровень reasoning выбранной модели" : "Без отдельного variant"}</small></button>`).join("") : '<div class="warning-block">Для выбранной модели нет доступных variants. Модель не была заменена.</div>';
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
    renderModelPicker();
    renderVariantPicker();
  } catch (error) {
    if ($("#model-status")) $("#model-status").textContent = error.message;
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
  } else {
    const requested = value === "cases" ? "analysis" : value === "remnux" ? "sandbox" : value === "jobs" ? "analysis" : value;
    state.route = ROUTES[requested] ? requested : "analysis";
    if (state.route !== "case") state.caseId = "";
  }
}

function navigate(route, caseId = "") {
  if (route === "case") location.hash = `case/${encodeURIComponent(caseId)}`;
  else if (route === "analysis" && state.activeAnalysis?.caseId && state.activeAnalysis?.sha256) {
    location.hash = `analysis/${encodeURIComponent(state.activeAnalysis.caseId)}/${encodeURIComponent(state.activeAnalysis.sha256)}`;
  } else location.hash = route;
}

function renderRoute() {
  for (const name of Object.keys(ROUTES)) {
    const section = $(`#route-${name}`);
    if (section) section.hidden = name !== state.route;
  }
  $$(".nav-item").forEach((button) => button.classList.toggle("active", button.dataset.route === (state.route === "case" ? "analysis" : state.route)));
  const [eyebrow, title, subtitle] = state.route === "case" && state.currentCase
    ? ["ANALYSIS WORKSPACE", state.caseId, state.currentCase.case.title || "Исследование образцов"]
    : ROUTES[state.route] || ROUTES.dashboard;
  $("#page-eyebrow").textContent = eyebrow;
  $("#page-title").textContent = title;
  $("#page-subtitle").textContent = subtitle;
  renderDashboard();
  renderAnalysis();
  renderSamples();
  renderCase();
  renderRemnux();
}

function caseRows(cases, limit = 0) {
  const records = limit ? cases.slice(0, limit) : cases;
  if (!records.length) return emptyState("Анализов пока нет", "Перетащите файл на вкладку «Анализ» для начала исследования.");
  return `<table><thead><tr><th>Анализ</th><th>Название</th><th>Статус</th><th>Образцы</th><th>Обновлён</th><th></th></tr></thead><tbody>${records.map((record) => `
    <tr><td><strong class="mono">${escapeHtml(record.case_id)}</strong></td><td>${escapeHtml(record.title || "—")}</td><td>${badge(record.status)}</td><td class="mono">${record.sample_count ?? 0}</td><td>${formatDate(record.updated_utc)}</td><td><button class="button small ghost" data-open-case="${escapeHtml(record.case_id)}">Открыть →</button></td></tr>`).join("")}</tbody></table>`;
}

function renderDashboard() {
  if (!state.overview) return;
  const signature = JSON.stringify([state.overview.metrics, state.cases.slice(0, 5)]);
  if (state.dashboardSignature === signature) return;
  state.dashboardSignature = signature;
  const metrics = state.overview.metrics;
  $("#metric-cases").textContent = metrics.case_count;
  $("#metric-samples").textContent = metrics.sample_count;
  $("#metric-runs").textContent = metrics.dynamic_runs;
  $("#dashboard-cases").innerHTML = caseRows(state.cases, 5);
  const verdicts = metrics.verdicts || {};
  const maximum = Math.max(1, ...Object.values(verdicts));
  $("#verdict-chart").innerHTML = ["malicious", "suspicious", "legitimate"].map((name) => `
    <div class="verdict-row"><span>${name}</span><div class="verdict-track"><progress class="verdict-progress ${name}" max="${maximum}" value="${verdicts[name] || 0}"></progress></div><strong class="mono">${verdicts[name] || 0}</strong></div>`).join("");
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

function groupAIEvents(events) {
  const groups = [];
  const tools = new Map();
  const permissions = new Map();
  let reasoning = null;
  let answer = null;
  for (const event of events) {
    const type = event.type || "event";
    const data = event.data || {};
    if (type === "session.user") {
      groups.push({kind:"user", text:event.text || ""});
      reasoning = null;
      answer = null;
      continue;
    }
    if (type === "session.reasoning.started") {
      reasoning = null;
      answer = null;
      continue;
    }
    if (type === "session.reasoning.delta") {
      if (!reasoning) { reasoning = {kind:"reasoning", text:"", active:true}; groups.push(reasoning); }
      reasoning.text += event.text || data.delta || "";
      answer = null;
      continue;
    }
    if (type === "session.reasoning.ended") {
      if (!reasoning && data.text) { reasoning = {kind:"reasoning", text:data.text, active:false}; groups.push(reasoning); }
      if (reasoning && data.text) reasoning.text = data.text;
      if (reasoning) reasoning.active = false;
      reasoning = null;
      continue;
    }
    if (type === "session.text.started") {
      answer = null;
      continue;
    }
    if (type === "session.text.delta") {
      if (!answer) { answer = {kind:"answer", text:""}; groups.push(answer); }
      answer.text += event.text || data.delta || "";
      continue;
    }
    if (type === "session.text.ended") {
      if (!answer) { answer = {kind:"answer", text:data.text || event.text || ""}; groups.push(answer); }
      if (data.text || event.text) answer.text = data.text || event.text;
      answer = null;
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
      }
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
      return `<div class="ai-final-response markdown-body">${value.reason ? renderMarkdown(value.reason) : ""}${value.summary ? `<div class="muted markdown-body">${renderMarkdown(value.summary)}</div>` : ""}${value.limitations?.length ? `<details class="ai-response-limitations"><summary>Ограничения анализа</summary><ul>${value.limitations.map((item) => `<li>${markdownInline(item)}</li>`).join("")}</ul></details>` : ""}</div>`;
    }
  } catch (_) { /* plain text response */ }
  return `<div class="ai-answer-text markdown-body">${renderMarkdown(text)}</div>`;
}

function aiDetailText(value) {
  const text = String(value || "");
  return text.length > 16000 ? `${text.slice(0, 16000)}\n… вывод сокращён` : text;
}

function renderAIGroup(group, index, keyPrefix = "live", jobID = "") {
  if (group.kind === "user") return `<div class="ai-user-message"><span>Вы</span><p>${escapeHtml(group.text)}</p></div>`;
  if (group.kind === "reasoning") {
    return `<details class="ai-reasoning" data-ai-detail="${escapeHtml(keyPrefix)}-reasoning-${index}" ${group.active ? "open" : ""}><summary><span class="thinking-icon ${group.active ? "active" : ""}">◌</span> ${group.active ? "Модель рассуждает…" : "Ход рассуждений"}</summary><div class="ai-reasoning-text">${escapeHtml(group.text)}</div></details>`;
  }
  if (group.kind === "answer") return renderAIResponse(group.text);
  if (group.kind === "permission") {
    const metadata = group.metadata || {};
    const pending = group.status === "pending";
    const python = group.action === "marlen_python_approve";
    const hostMCP = /^(rea_|ghidra_|ghidra-mcp_)/.test(group.action);
    const title = python ? "Python в REMnux" : hostMCP ? "Действие на хосте" : "Действие в REMnux";
    const description = python ? "Код выполнится только в REMnux после network lockdown. На хосте он не запускается." : hostMCP ? "Статический инструмент работает на хосте. Проверьте файлы и параметры перед разрешением." : "Действие выполняется в изолированной REMnux VM.";
    const safeMetadata = Object.fromEntries(Object.entries(metadata).filter(([key]) => !key.endsWith("_sha256") && key !== "source_preview"));
    const resources = group.resources.map((value) => String(value).replace(/\b[a-f0-9]{64}\b/gi, "…"));
    const detail = metadata.source_preview ? `<details data-ai-detail="${escapeHtml(keyPrefix)}-permission-${escapeHtml(group.id)}"><summary>Исходник</summary><pre>${escapeHtml(metadata.source_preview)}</pre></details>` : `<details data-ai-detail="${escapeHtml(keyPrefix)}-permission-${escapeHtml(group.id)}"><summary>Параметры</summary><pre>${escapeHtml(aiDetailText(JSON.stringify({resources, ...safeMetadata}, null, 2)))}</pre></details>`;
    return `<div class="ai-permission"><div class="ai-permission-title"><strong>${escapeHtml(title)}</strong>${badge(pending ? "queued" : "completed", pending ? "нужно разрешение" : group.status === "once" ? "разрешено" : "отклонено")}</div><p>${escapeHtml(description)}</p><code>${escapeHtml(group.action)}</code>${detail}${pending ? `<div class="ai-permission-actions"><button class="button primary small" data-permission-job="${escapeHtml(jobID)}" data-permission-request="${escapeHtml(group.id)}" data-permission-decision="once">Разрешить один раз</button><button class="button ghost small" data-permission-job="${escapeHtml(jobID)}" data-permission-request="${escapeHtml(group.id)}" data-permission-decision="reject">Отклонить</button></div>` : ""}</div>`;
  }
  if (group.kind === "report") {
    if (group.status === "running") {
      return `<div class="ai-report-status running"><span class="thinking-icon active">◌</span><strong>${escapeHtml(group.text || "Собираю отчёт…")}</strong></div>`;
    }
    if (group.status === "failed") {
      return `<div class="ai-report-status error"><strong>${escapeHtml(group.text || "Не удалось собрать отчёт")}</strong>${group.error ? `<p>${escapeHtml(group.error)}</p>` : ""}</div>`;
    }
    const paths = group.paths || {};
    return `<div class="ai-report-ready"><div><strong>${escapeHtml(group.text || "Отчёт готов")}</strong><p>PDF и редактируемые материалы сохранены в папке анализа.</p></div><div class="ai-report-actions">${paths.pdf ? artifactButton(group.caseID || state.caseId, paths.pdf, "Открыть отчёт", true) : ""}${paths.docx ? artifactButton(group.caseID || state.caseId, paths.docx, "DOCX") : ""}</div></div>`;
  }
  if (group.kind === "tool") {
    const statusLabel = {running:"выполняется", completed:"готово", failed:"ошибка"}[group.status] || group.status;
    return `<details class="ai-tool-call" data-ai-detail="${escapeHtml(keyPrefix)}-tool-${escapeHtml(group.id)}" ${group.status === "running" ? "open" : ""}><summary><span class="tool-call-name">⚙ ${escapeHtml(group.name)}</span>${badge(group.status, statusLabel)}</summary><div class="ai-tool-detail">${group.input ? `<div class="tool-detail-label">Входные данные</div><pre>${escapeHtml(aiDetailText(group.input))}</pre>` : ""}${group.result ? `<div class="tool-detail-label">Результат</div><pre>${escapeHtml(aiDetailText(group.result))}</pre>` : ""}</div></details>`;
  }
  if (group.kind === "status" && group.stage) {
    const running = group.status === "running";
    const failed = group.status === "failed";
    return `<div class="ai-status-line ${failed ? "error" : ""}"><span class="thinking-icon ${running ? "active" : ""}">${running ? "◌" : failed ? "!" : "✓"}</span><span>${escapeHtml(group.text)}</span></div>`;
  }
  const labels = {"session.execution.started":"Анализ запущен", "session.execution.succeeded":"Анализ завершён", "session.execution.failed":"Ошибка анализа", "session.execution.interrupted":"Анализ прерван", "permission.asked":"Запрос разрешения", "session.status":"Статус"};
  return `<div class="ai-status-line ${group.type?.endsWith("failed") ? "error" : ""}"><span>•</span><strong>${escapeHtml(labels[group.type] || group.type || "Статус")}</strong>${group.text ? `<span>${escapeHtml(group.text)}</span>` : ""}</div>`;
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
    if (group.kind === "answer" || group.kind === "report") responseStarted = true;
    (responseStarted ? after : before).push(html);
  });
  const detailMarkup = details.length ? `<details class="ai-work-details" data-ai-detail="chat-${escapeHtml(job.id)}-work" data-ai-active="${running ? "true" : "false"}" ${running ? "open" : ""}><summary><span class="thinking-icon ${running ? "active" : ""}">${running ? "◌" : "⚙"}</span><span>${running ? "Модель работает…" : "Детали работы"}</span></summary><div class="ai-work-content">${details.join("")}</div></details>` : "";
  return [...before, detailMarkup, ...after].join("");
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
  const statusLabel = chatActive ? "отвечаю" : analysisActive ? "анализирую файл" : sessionID ? "готов к вопросам" : "подготовка";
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
      const stage = !analyses.static_triage ? "Базовый triage: формат, entropy и PE metadata" : !analyses.auto_iocs ? "Извлечение ограниченного списка IOC" : sample.original_name.toLowerCase().endsWith(".zip") && !analyses.archive_analysis ? "Безопасная распаковка ZIP в REMnux" : "Подготовка AI-сессии";
      preparation = `<div class="ai-system-message"><span class="thinking-icon ${["queued", "running"].includes(job.state) ? "active" : ""}">◌</span><div><strong>Стартовые scripts</strong><p>${stage} — модель получит только компактные Evidence, без чтения больших файлов.</p></div></div>`;
    }
    const title = job.action === "chat" ? "Сообщение" : job.action === "dynamic" ? "AI после Sandbox" : "Стартовый анализ";
    return `<article class="ai-chat-turn"><div class="ai-chat-turn-meta">${title} · ${formatDate(job.created_utc)}</div>${preparation}${renderAIChatGroups(groups, job)}${job.error ? `<div class="ai-status-line error"><span>•</span><strong>Ошибка</strong><span>${escapeHtml(job.error.message)}</span></div>` : ""}</article>`;
  }).join("");
  state.pendingPermissionIDs = currentPermissionIDs;
  state.pendingPermissionRequests = pendingPermissions.map(({group, job}) => ({jobID:job.id, requestID:group.id}));
  const pendingMarkup = pendingPermissions.length ? `<div class="ai-pending-permissions"><div class="ai-pending-permissions-title"><div><strong>Нужны разрешения (${pendingPermissions.length})</strong><p>Все ожидающие действия собраны здесь, в конце чата.</p></div><div class="ai-approve-all"><button class="button primary small" data-permission-all>Разрешить все (${pendingPermissions.length})</button><p>Одноразово разрешить перечисленные статические действия и работу в REMnux; файлы на хосте не запускаются.</p></div></div>${pendingPermissions.map(({group, job, index}) => renderAIGroup(group, index, `pending-${job.id}`, job.id)).join("")}</div>` : "";
  return `<section class="ai-chat"><div class="ai-chat-header"><div><h3>Чат с нейронкой</h3><p>Модель и variant сохраняются. Стартовые Evidence уже в prompt; дальше доступны разрешённые tools.</p></div>${badge(active ? "running" : sessionID ? "ready" : "waiting", statusLabel)}</div><div class="ai-chat-messages" id="ai-chat-messages">${messages || '<div class="ai-system-message"><span class="thinking-icon active">◌</span><div><strong>Файл добавлен</strong><p>Сначала scripts соберут небольшой triage/IOC Evidence, затем здесь начнётся AI-анализ.</p></div></div>'}${pendingMarkup}</div><div class="ai-chat-compose"><div class="ai-chat-input-wrap"><textarea id="chat-input" rows="3" maxlength="8000" placeholder="${analysisActive ? "Дождитесь завершения анализа…" : sessionID ? "Спросите о файле…" : "Чат откроется после подготовки"}" ${!sessionID || active || state.chatSending ? "disabled" : ""}>${escapeHtml(state.chatDraft)}</textarea><button class="chat-send-button" data-chat-send="${escapeHtml(sample.sha256)}" aria-label="Отправить сообщение" title="Отправить" ${!sessionID || active || state.chatSending || !state.chatDraft.trim() ? "disabled" : ""}>↑</button></div><div class="ai-chat-composer-footer"><div class="ai-chat-model-controls"><button id="analysis-model" class="chat-model-button" type="button" data-action="model" aria-haspopup="dialog" aria-label="Модель для AI-анализа">Модель</button><button id="analysis-variant" class="chat-model-button" type="button" data-action="variant" aria-haspopup="dialog" aria-label="Уровень рассуждений">reasoning</button><label class="permission-mode-control" title="Ask always — спрашивать о REMnux и host MCP; Ask if needed — REMnux без запросов, host MCP спрашивать; Never ask — REMnux без запросов, host MCP блокировать"><span>Разрешения</span><select id="permission-mode" data-permission-mode aria-label="Режим permission-запросов"><option value="always" ${state.permissionMode === "always" ? "selected" : ""}>Ask always</option><option value="needed" ${state.permissionMode === "needed" ? "selected" : ""}>Ask if needed</option><option value="never" ${state.permissionMode === "never" ? "selected" : ""}>Never ask</option></select></label></div><span id="model-status"></span><span class="ai-chat-hint">Enter — отправить · Shift+Enter — новая строка</span></div></div><button id="chat-scroll-bottom" class="chat-scroll-bottom" data-chat-scroll-bottom aria-label="К последнему сообщению" title="К последнему сообщению" hidden>↓</button></section>`;
}

function analysisTracker(sample, caseRecord, jobs) {
  const analyses = sample.analyses || {};
  const report = analyses.sample_card?.paths || sample.report_paths || {};
  const aiAnalysis = analyses.ai_analysis;
  const activeJob = jobs.some((job) => job.action !== "chat" && ["queued", "running"].includes(job.state));
  return `<div class="analysis-focus chat-focus">
    <div class="analysis-file-line"><span class="file-icon">▤</span><div><h2>${escapeHtml(sample.original_name)}</h2><p>Дешёвые scripts → компактный стартовый Evidence → чат с tools</p>${aiAnalysis ? `<div class="ai-verdict">AI: ${escapeHtml(aiAnalysis.verdict)} · ${escapeHtml(aiAnalysis.confidence)} · ${escapeHtml(aiAnalysis.model?.name || aiAnalysis.model?.id || "OpenCode")}</div>` : ""}</div></div>
    <div class="analysis-primary-actions">
      ${report.pdf ? `<button class="button small ghost" data-artifact-case="${escapeHtml(caseRecord.case_id)}" data-artifact-path="${escapeHtml(report.pdf)}" data-inline="1">Отчёт</button><button class="button small ghost" data-artifact-case="${escapeHtml(caseRecord.case_id)}" data-artifact-path="${escapeHtml(report.pdf)}" data-inline="0">PDF</button>` : ""}
      ${report.docx ? `<button class="button small ghost" data-artifact-case="${escapeHtml(caseRecord.case_id)}" data-artifact-path="${escapeHtml(report.docx)}" data-inline="0">DOCX</button>` : ""}
      <button class="button small ghost" data-attribution="${escapeHtml(sample.sha256)}">Атрибуция</button>
      <button class="text-button" data-analysis="pipeline" data-sha="${escapeHtml(sample.sha256)}" ${activeJob ? "disabled" : ""}>${aiAnalysis ? "Новый AI-анализ" : "Запустить AI-анализ"}</button>
    </div>
    ${aiChatMarkup(sample, jobs)}
  </div>`;
}

function renderAnalysis() {
  if (!state.overview) return;
  if (!state.activeAnalysis && state.samples.length) {
    const latest = state.samples[0];
    setActiveAnalysis({caseId:latest.case_id, sha256:latest.sha256});
  }
  const signature = JSON.stringify([state.cases, state.activeAnalysis, state.caseDataSignature, state.jobs]);
  if (state.casesSignature === signature) return;
  state.casesSignature = signature;
  if (state.activeAnalysis && state.currentCase?.case) {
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
  if (!state.cases.length) {
    $("#cases-list").innerHTML = emptyState("Анализов пока нет", "Перетащите файл на эту страницу или на вкладку «Анализ» — ID создастся автоматически.");
    return;
  }
  $("#cases-list").innerHTML = state.cases.map((record) => `
    <article class="case-card" tabindex="0" role="button" data-open-case="${escapeHtml(record.case_id)}" aria-label="Открыть ${escapeHtml(record.case_id)}">
      <div class="case-card-top"><span class="eyebrow">INVESTIGATION</span>${badge(record.status)}</div>
      <h3>${escapeHtml(record.case_id)}</h3><p>${escapeHtml(record.title || "Без названия")}</p>
      <div class="case-card-footer"><span>${record.sample_count || 0} samples</span><span>${formatDate(record.updated_utc)}</span><span>→</span></div>
    </article>`).join("");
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
  $("#library-stats").innerHTML = `<span class="mono">Образцов: ${state.samples.length} · PDF: ${reportCount}</span>`;
  if (!filtered.length) {
    $("#samples-library").innerHTML = emptyState(state.samples.length ? "Ничего не найдено" : "Библиотека пуста", state.samples.length ? "Измените поиск или фильтр." : "Перетащите файл на вкладку «Анализ» — образец появится здесь.");
    return;
  }
  $("#samples-library").innerHTML = filtered.map((sample) => {
    const reports = sample.report_paths || {};
    return `<article class="library-card">
      <div class="sample-header"><div class="sample-title"><div class="sample-fingerprint">⬡</div><div><h3>${escapeHtml(sample.original_name)}</h3><p>${escapeHtml(sample.case_title || sample.case_id)}</p></div></div>${badge(sample.verdict)}</div>
      <div class="hash-row"><span class="hash-value">${escapeHtml(sample.sha256)}</span><button class="copy-button" data-copy="${escapeHtml(sample.sha256)}" title="Копировать SHA-256">⧉</button></div>
      <div class="sample-meta"><span>Размер <strong>${formatBytes(sample.size)}</strong></span><span>Intake <strong>${formatDate(sample.acquired_utc)}</strong></span><span>Дин. анализ <strong>${sample.dynamic_runs?.length || 0}</strong></span></div>
      <div class="library-path"><span>Файл</span><code>${escapeHtml(sample.workspace_sample_path)}</code></div>
      ${sample.workspace_report_path ? `<div class="library-path"><span>Отчёт</span><code>${escapeHtml(sample.workspace_report_path)}</code></div>` : ""}
      <div class="sample-actions"><button class="button small primary" data-open-case="${escapeHtml(sample.case_id)}" data-open-sample="${escapeHtml(sample.sha256)}">Открыть анализ</button><button class="button small ghost" data-attribution="${escapeHtml(sample.sha256)}" data-attribution-case="${escapeHtml(sample.case_id)}">Атрибуция</button>${reports.pdf ? artifactButton(sample.case_id, reports.pdf, "PDF ↗", true) : ""}${reports.docx ? artifactButton(sample.case_id, reports.docx, "DOCX") : ""}${reports.markdown ? artifactButton(sample.case_id, reports.markdown, "Markdown") : ""}${reports.json ? artifactButton(sample.case_id, reports.json, "JSON") : ""}</div>
    </article>`;
  }).join("");
}

function artifactButton(caseId, path, label = "Evidence", inline = false) {
  if (!path) return "";
  return `<button class="button small ghost" data-artifact-case="${escapeHtml(caseId)}" data-artifact-path="${escapeHtml(path)}" data-inline="${inline ? "1" : "0"}">${escapeHtml(label)}</button>`;
}

function sampleMarkup(sample, caseId, active) {
  const analyses = sample.analyses || {};
  const card = analyses.sample_card;
  const verdict = sample.verdict || "unknown";
  const runs = sample.dynamic_runs || [];
  const disabled = active ? "disabled" : "";
  return `<article class="sample-card" data-sample="${escapeHtml(sample.sha256)}">
    <div class="sample-header"><div class="sample-title"><div class="sample-fingerprint">⬡</div><div><h3>${escapeHtml(sample.original_name || "unnamed")}</h3><p>${escapeHtml(sample.source_description || "Registered sample")}</p></div></div>${badge(verdict)}</div>
    <div class="hash-row"><span class="hash-value">${escapeHtml(sample.sha256)}</span><button class="copy-button" data-copy="${escapeHtml(sample.sha256)}" title="Копировать SHA-256">⧉</button></div>
    <div class="sample-meta"><span>Размер <strong>${formatBytes(sample.size)}</strong></span><span>Intake <strong>${formatDate(sample.acquired_utc)}</strong></span><span>Confidence <strong>${escapeHtml(sample.verdict_confidence || "low")}</strong></span><span>Analysis <strong>${escapeHtml(Object.keys(analyses).join(", ") || "—")}</strong></span></div>
    <div class="sample-actions">
      <button class="button small primary" data-analysis="triage" data-sha="${escapeHtml(sample.sha256)}" ${disabled}>Static triage</button>
      <button class="button small ghost" data-analysis="iocs" data-sha="${escapeHtml(sample.sha256)}" ${disabled}>IOC strings</button>
      <button class="button small ghost" data-dynamic="${escapeHtml(sample.sha256)}" ${disabled}>Динамический анализ</button>
      <button class="button small ghost" data-card="${escapeHtml(sample.sha256)}" ${disabled}>Verdict / карточка</button>
      ${card?.paths?.pdf ? artifactButton(caseId, card.paths.pdf, "PDF ↗", true) : ""}
      ${analyses.static_triage?.path ? artifactButton(caseId, analyses.static_triage.path, "triage.json") : ""}
    </div>
    ${runs.length ? `<div class="run-list"><div class="mini-label">ДИНАМИЧЕСКИЙ АНАЛИЗ</div>${runs.slice(-4).reverse().map((run) => `<div class="run-item"><span class="mono">${escapeHtml(run.run_id)}</span>${badge(run.status)}${artifactButton(caseId, run.result_path, "result.json")}</div>`).join("")}</div>` : ""}
  </article>`;
}

function renderCase() {
  if (state.route !== "case") return;
  if (state.currentCase && state.caseRenderedSignature === state.caseDataSignature && $("#case-detail").children.length) return;
  if (!state.currentCase) {
    $("#case-detail").innerHTML = emptyState("Загрузка анализа…", "Получаем метаданные из workspace.");
    return;
  }
  const detail = state.currentCase;
  const record = detail.case;
  const samples = record.samples || [];
  const active = detail.active_job_count > 0;
  const statuses = ["open", "in_progress", "closed", "archived"];
  $("#case-detail").innerHTML = `
    <button class="text-button case-back" data-route="analysis">← Все анализы</button>
    <div class="case-header"><div><div class="eyebrow accent">ANALYSIS WORKSPACE</div><h2>${escapeHtml(record.case_id)}</h2><p>${escapeHtml(record.title || "Без названия")}</p><p>Analyst: ${escapeHtml(record.analyst || "—")} · Created: ${formatDate(record.created_utc)}</p></div>
      <div class="case-actions">${badge(record.status)}<select data-case-status aria-label="Статус анализа">${statuses.map((status) => `<option value="${status}" ${status === record.status ? "selected" : ""}>${status}</option>`).join("")}</select><button class="button small ghost" data-case-action="verify" ${active ? "disabled" : ""}>Verify</button><button class="button small ghost" data-case-action="summary" ${active ? "disabled" : ""}>Summary</button></div></div>
    ${active ? `<div class="notice">Выполняется задача анализа. Mutating actions временно заблокированы для защиты manifest.</div>` : ""}
    <div class="upload-zone" id="upload-zone" tabindex="0" role="button"><strong>Перетащите образец сюда</strong><span>или нажмите для выбора · intake через quarantine · максимум 256 MiB</span><small id="upload-progress"></small><input id="sample-file" type="file" hidden></div>
    <div class="panel"><div class="panel-header"><div><h3>Образцы <span class="mono">${samples.length}</span></h3><p>Static analysis не исполняет файл на хосте</p></div></div>
      <div class="sample-list">${samples.length ? samples.map((sample) => sampleMarkup(sample, record.case_id, active)).join("") : emptyState("Нет образцов", "Загрузите первый файл через область выше.")}</div></div>
    <div class="panel timeline"><div class="panel-header"><div><h3>Timeline</h3><p>Последние события chain-of-custody</p></div></div>${detail.timeline?.length ? `<div class="table-wrap"><table><thead><tr><th>UTC</th><th>Событие</th><th>Описание</th><th>Evidence</th></tr></thead><tbody>${detail.timeline.slice(-12).reverse().map((event) => `<tr><td class="mono">${formatDate(event.timestamp_utc)}</td><td>${escapeHtml(event.event_type)}</td><td>${escapeHtml(event.description)}</td><td class="mono">${escapeHtml(event.evidence_ref || "—")}</td></tr>`).join("")}</tbody></table></div>` : emptyState("Timeline пуст", "События появятся после intake и analysis.")}</div>`;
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
  $("#remnux-overview").innerHTML = `
    <div class="remnux-hero"><div class="remnux-symbol">◇</div><div><h3>remnux-noble-amd64-virtualbox</h3><p>SSH 127.0.0.1:2222 · Native ELF + Speakeasy PE</p></div><div>${badge(isolation)}</div></div>
    <div class="remnux-grid"><div>
      <article class="panel"><div class="panel-header"><div><h3>Backend status</h3><p>${check ? `Last check: ${formatDate(latestCheck.finished_utc)}` : "Нажмите «Проверить» для live status"}</p></div>${check ? badge(check.connected ? "completed" : "failed", check.connected ? "CONNECTED" : "OFFLINE") : ""}</div>
        <div class="sample-meta"><span>VM <strong>${escapeHtml(check?.vm_state || "unknown")}</strong></span><span>Sudo <strong>${check ? check.sudo_ok : "—"}</strong></span><span>Speakeasy <strong>${check ? check.speakeasy_ok : "—"}</strong></span><span>Lockdown service <strong>${service === undefined ? "—" : service}</strong></span></div>
        <div class="notice">${isolation === "enforced" ? "MALRE_OUTPUT активен. Новые внешние соединения sandbox user блокируются." : "Перед dynamic run выполните подготовку lockdown."}</div>
      </article>
      <article class="panel top-gap"><div class="panel-header"><div><h3>Инструменты VM</h3><p>Доступность через SSH</p></div></div>
        ${Object.keys(tools).length ? `<div class="tool-grid">${Object.entries(tools).map(([name, ok]) => `<div class="tool-item ${ok ? "ok" : "missing"}"><span>${escapeHtml(name)}</span></div>`).join("")}</div>` : emptyState("Нет live inventory", "Sandbox check получит список инструментов.")}
      </article>
    </div><aside>
      <article class="panel"><div class="panel-header"><div><h3>Runtimes</h3><p>Выбор по magic bytes</p></div></div><div class="runtime-list">
        <div class="runtime-item"><strong>ELF → NATIVE</strong><p>malre-sandbox, no_new_privs, timeout, strace и PCAP.</p></div>
        <div class="runtime-item"><strong>MZ / PE → SPEAKEASY</strong><p>Эмуляция Windows API. Не эквивалент native Windows.</p></div>
        <div class="runtime-item"><strong>OTHER → REFUSE</strong><p>Формат не запускается. Используйте static analysis.</p></div>
      </div></article>
      <article class="panel top-gap"><div class="panel-header"><div><h3>Baseline</h3><p>Точка восстановления</p></div></div><div class="notice">MALRE prepared 2026-12-03<br>Snapshot не восстанавливается автоматически.</div></article>
    </aside></div>`;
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
    if (!state.activeAnalysis && state.route === "analysis" && state.samples.length) {
      const latest = state.samples[0];
      setActiveAnalysis({caseId:latest.case_id, sha256:latest.sha256});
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
  const job = await api("/api/analysis", {method:"POST", json:{action, case_id:state.caseId, sample:sha, analyst, model:selectedModel(), archive_password:$("#archive-password")?.value || "infected", ...extra, permission_mode:state.permissionMode}});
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

function showDynamic(sha) {
  const sample = state.currentCase?.case?.samples?.find((item) => item.sha256 === sha) || state.samples.find((item) => item.sha256 === sha);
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

function attributionStatusLabel(status) {
  return {found:"найдено", not_found:"не найдено", requires_key:"нужен ключ", error:"ошибка"}[status] || status;
}

function renderAttributionRecord(record) {
  const results = $("#attribution-results");
  const aiButton = $("#attribution-ai");
  if (!record) {
    results.innerHTML = emptyState("Пока нет результатов", "Нажмите «Найти», чтобы проверить SHA-256 в открытых источниках.");
    aiButton.hidden = true;
    return;
  }
  const cards = (record.providers || []).map((provider) => {
    const fields = [
      ["Семейство", provider.family], ["Файл", provider.file_name], ["Тип", provider.file_type],
      ["Размер", provider.file_size], ["Продукт", provider.product], ["Источник", provider.source],
      ["Первое наблюдение", provider.first_seen], ["Последнее наблюдение", provider.last_seen],
      ["Trust", provider.trust], ["Confidence", provider.confidence],
    ].filter(([, value]) => value !== "" && value !== null && value !== undefined);
    const tags = (provider.tags || []).map((tag) => `<span class="attribution-tag">${escapeHtml(tag)}</span>`).join("");
    const iocs = (provider.iocs || []).map((ioc) => `<li><code>${escapeHtml(ioc.value_defanged)}</code><span>${escapeHtml([ioc.type, ioc.threat_type, ioc.confidence ? `${ioc.confidence}%` : ""].filter(Boolean).join(" · "))}</span></li>`).join("");
    return `<article class="attribution-provider ${escapeHtml(provider.status)}"><div class="attribution-provider-header"><strong>${escapeHtml(provider.provider)}</strong>${badge(provider.status === "found" ? "completed" : provider.status === "error" ? "failed" : "unknown", attributionStatusLabel(provider.status))}</div>${fields.length ? `<dl class="attribution-fields">${fields.map(([label, value]) => `<div><dt>${escapeHtml(label)}</dt><dd>${escapeHtml(value)}</dd></div>`).join("")}</dl>` : ""}${tags ? `<div class="attribution-tags">${tags}</div>` : ""}${provider.error ? `<p class="attribution-error">${escapeHtml(provider.error)}</p>` : ""}${iocs ? `<details class="attribution-iocs"><summary>Связанные IOC (${provider.iocs.length})</summary><ul>${iocs}</ul></details>` : ""}</article>`;
  }).join("");
  results.innerHTML = `<div class="attribution-summary"><strong>Совпадений: ${Number(record.matches || 0)}</strong><span>${formatDate(record.created_utc)}</span></div>${cards}`;
  aiButton.hidden = false;
  aiButton.disabled = state.jobs.some((job) => job.case_id === state.attributionCaseID && job.sample_sha256 === state.attributionSHA && job.action !== "chat" && ["queued", "running"].includes(job.state));
}

async function loadAttribution() {
  if (!state.attributionCaseID || !state.attributionSHA) return;
  try {
    const response = await api(`/api/attribution?case_id=${encodeURIComponent(state.attributionCaseID)}&sample=${encodeURIComponent(state.attributionSHA)}`);
    $("#attribution-key-status").textContent = response.auth_key_configured ? "Auth-Key сохранён в config/attribution.local.json (не попадает в Evidence и Git)." : "Ключ не настроен. MalwareBazaar и ThreatFox будут пропущены.";
    renderAttributionRecord(response.record);
  } catch (error) {
    toast("Не удалось загрузить атрибуцию", "error", error.message);
  }
}

async function showAttribution(sha, caseID = "") {
  state.attributionSHA = sha;
  state.attributionCaseID = caseID || state.activeAnalysis?.caseId || state.caseId;
  $("#attribution-sha").textContent = sha;
  $("#attribution-auth-key").value = "";
  $("#attribution-loading").hidden = true;
  $("#attribution-results").innerHTML = emptyState("Загрузка…", "Получаем сохранённые результаты.");
  $("#attribution-ai").hidden = true;
  $("#attribution-dialog").showModal();
  await loadAttribution();
}

async function searchAttribution() {
  if (state.attributionLoading || !state.attributionCaseID || !state.attributionSHA) return;
  state.attributionLoading = true;
  const button = $("[data-attribution-search]");
  button.disabled = true;
  $("#attribution-loading").hidden = false;
  try {
    const response = await api("/api/attribution", {method:"POST", json:{action:"search", case_id:state.attributionCaseID, sample:state.attributionSHA}});
    renderAttributionRecord(response.record);
    toast("Поиск завершён", "success", `Совпадений: ${response.record.matches}. Результаты сохранены для AI-анализа.`);
  } catch (error) {
    toast("Не удалось выполнить поиск", "error", error.message);
  } finally {
    state.attributionLoading = false;
    button.disabled = false;
    $("#attribution-loading").hidden = true;
  }
}

async function updateAttributionAI() {
  const caseID = state.attributionCaseID;
  const sha = state.attributionSHA;
  $("#attribution-dialog").close();
  await openAnalysis(caseID, sha);
  await submitAnalysis("pipeline", sha, {}, {navigateToJobs:false});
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
  image.alt = `Страница ${page} отчёта`;
  $("#report-pages").append(image);
  applyReportZoom();
}

async function loadReportDocument(caseId, path) {
  const dialog = $("#artifact-dialog");
  if (!dialog.open) dialog.showModal();
  clearReportObjectUrls();
  $("#report-pages").innerHTML = "";
  $("#report-page-label").textContent = "Загрузка страниц…";
  const first = await fetchReportPage(caseId, path, 1);
  state.reportPreview = {caseId, path, pageCount:first.pageCount};
  appendReportPage(first.blob, 1);
  $("#report-page-label").textContent = `${first.pageCount} страниц`;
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
  if (progress) progress.textContent = `Создание анализа из ${file.name}…`;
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
    if (progress) progress.textContent = error.message;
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
  if (progress) progress.textContent = `Загрузка ${file.name} (${formatBytes(file.size)})…`;
  try {
    const analyst = state.currentCase?.case?.analyst || "web-ui";
    const result = await api(`/api/cases/${encodeURIComponent(state.caseId)}/samples?filename=${encodeURIComponent(file.name)}&analyst=${encodeURIComponent(analyst)}&source=${encodeURIComponent("Web UI upload")}`, {
      method:"POST", headers:{"Content-Type":"application/octet-stream"}, body:file,
    });
    toast("Образец зарегистрирован", "success", result.sample.sha256);
    await refreshAll();
  } catch (error) {
    toast("Ошибка intake", "error", error.message);
    if (progress) progress.textContent = error.message;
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
  const route = event.target.closest("[data-route]");
  if (route) { navigate(route.dataset.route); return; }
  const opener = event.target.closest("[data-open-case]");
  if (opener) { await openAnalysis(opener.dataset.openCase, opener.dataset.openSample || ""); return; }
  const closer = event.target.closest("[data-close]");
  if (closer) { $(`#${closer.dataset.close}`).close(); return; }
  const action = event.target.closest("[data-action]");
  if (action?.dataset.action === "refresh") { await refreshAll({quiet:false}); return; }
  if (action?.dataset.action === "model") {
    renderModelPicker();
    $("#model-dialog").showModal();
    $("#model-search").focus();
    return;
  }
  if (action?.dataset.action === "variant") {
    renderVariantPicker();
    $("#variant-dialog").showModal();
    return;
  }
  if (action?.dataset.action === "workspace") {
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
  if (action?.dataset.action === "new-case") { $("#case-dialog").showModal(); return; }
  if (event.target.closest("[data-chat-scroll-bottom]")) { scrollChatToBottom(true); return; }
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
  if (event.target.closest("[data-attribution-ai]")) { await updateAttributionAI(); return; }
  if (event.target.closest("[data-attribution-search]")) { await searchAttribution(); return; }
  if (event.target.closest("[data-attribution-clear-key]")) {
    try {
      const response = await api("/api/attribution", {method:"POST", json:{action:"clear_key"}});
      $("#attribution-key-status").textContent = response.auth_key_configured ? "Используется ключ из MALRE_ABUSECH_AUTH_KEY." : "Локальный ключ удалён.";
      $("#attribution-auth-key").value = "";
    } catch (error) { toast("Не удалось удалить ключ", "error", error.message); }
    return;
  }
  const attribution = event.target.closest("[data-attribution]");
  if (attribution) { await showAttribution(attribution.dataset.attribution, attribution.dataset.attributionCase || ""); return; }
  const dynamic = event.target.closest("[data-dynamic]");
  if (dynamic) { showDynamic(dynamic.dataset.dynamic); return; }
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
  $("#attribution-key-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    const input = $("#attribution-auth-key");
    const submit = event.target.querySelector("[type=submit]");
    submit.disabled = true;
    try {
      await api("/api/attribution", {method:"POST", json:{action:"save_key", auth_key:input.value.trim()}});
      input.value = "";
      $("#attribution-key-status").textContent = "Auth-Key сохранён локально и не включается в Evidence или Git.";
      toast("Auth-Key сохранён", "success");
    } catch (error) { toast("Не удалось сохранить ключ", "error", error.message); }
    finally { submit.disabled = false; }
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
  $("#case-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    const submit = event.target.querySelector("[type=submit]");
    submit.disabled = true;
    try {
      const result = await api("/api/cases", {method:"POST", json:{title:$("#new-case-title").value, analyst:$("#new-case-analyst").value}});
      const caseId = result.case.case_id;
      $("#case-dialog").close();
      event.target.reset();
      toast("Анализ создан", "success", caseId);
      navigate("analysis");
      await refreshAll();
    } catch (error) { toast("Не удалось создать анализ", "error", error.message); }
    finally { submit.disabled = false; }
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
  state.initialized = true;
  setInterval(() => { if (!document.hidden) refreshAll(); }, 4000);
}

initialize();
