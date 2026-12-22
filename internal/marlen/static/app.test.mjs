import test from "node:test"
import assert from "node:assert/strict"
import { readFileSync } from "node:fs"
import vm from "node:vm"

const source = readFileSync(new URL("./app.js", import.meta.url), "utf8")
const i18nSource = readFileSync(new URL("./i18n.js", import.meta.url), "utf8")
const htmlSource = readFileSync(new URL("./index.html", import.meta.url), "utf8")

function loadFunction(context, name) {
  const match = source.match(new RegExp(`function ${name}\\([^)]*\\) \\{[\\s\\S]*?\\n\\}`))
  assert.ok(match, `function ${name} was not found`)
  vm.runInContext(match[0], context)
}

function contextWithGroups() {
  const context = {t:(value) => value, tMessage:(value) => value}
  vm.createContext(context)
  loadFunction(context, "groupAIEvents")
  return context
}

test("text and reasoning from different OpenCode sessions never interleave", () => {
  const context = contextWithGroups()
  const groups = context.groupAIEvents([
    {type:"session.text.delta", text:"A1", data:{sessionID:"ses_a",assistantMessageID:"m1",ordinal:0,delta:"A1"}},
    {type:"session.text.delta", text:"B1", data:{sessionID:"ses_b",assistantMessageID:"m2",ordinal:0,delta:"B1"}},
    {type:"session.text.delta", text:"A2", data:{sessionID:"ses_a",assistantMessageID:"m1",ordinal:0,delta:"A2"}},
    {type:"session.text.delta", text:"B2", data:{sessionID:"ses_b",assistantMessageID:"m2",ordinal:0,delta:"B2"}},
    {type:"session.reasoning.delta", text:"RA1", data:{sessionID:"ses_a",assistantMessageID:"m1",ordinal:0,delta:"RA1"}},
    {type:"session.reasoning.delta", text:"RB1", data:{sessionID:"ses_b",assistantMessageID:"m2",ordinal:0,delta:"RB1"}},
    {type:"session.reasoning.delta", text:"RA2", data:{sessionID:"ses_a",assistantMessageID:"m1",ordinal:0,delta:"RA2"}},
  ])
  const answers = groups.filter((group) => group.kind === "answer")
  assert.equal(answers.length, 2)
  assert.equal(answers[0].text, "A1A2")
  assert.equal(answers[1].text, "B1B2")
  const reasoning = groups.filter((group) => group.kind === "reasoning")
  assert.equal(reasoning.length, 2)
  assert.equal(reasoning[0].text, "RA1RA2")
  assert.equal(reasoning[1].text, "RB1")
})

test("completed job falls back to its stored verdict when the terminal event is missing", () => {
  const context = contextWithGroups()
  context.escapeHtml = (value) => String(value)
  context.renderAIGroup = (group) => group.kind === "analysis-result" ? `<div>Итог анализа: ${group.result.verdict} · ${group.result.confidence}</div>` : `<div>${group.kind}</div>`
  loadFunction(context, "renderAIChatGroups")
  const html = context.renderAIChatGroups([{kind:"reasoning", text:"technical"}], {
    id:"job", state:"completed",
    result:{stage:"report", verdict:"suspicious", confidence:"low", reason:"synthetic reason"},
  })
  assert.ok(html.includes("Итог анализа: suspicious · low"))
})

test("primary response is rendered before technical details", () => {
  const context = contextWithGroups()
  context.escapeHtml = (value) => String(value)
  context.renderAIGroup = (group) => `<div>${group.kind}</div>`
  loadFunction(context, "renderAIChatGroups")
  const html = context.renderAIChatGroups([
    {kind:"reasoning", text:"technical"},
    {kind:"answer", text:"primary"},
  ], {id:"job", state:"completed"})
  assert.ok(html.indexOf("<div>answer</div>") < html.indexOf("ai-work-details"))
})

test("English dictionary covers every direct UI translation key", () => {
  const context = {window:{}}
  vm.createContext(context)
  vm.runInContext(i18nSource, context)
  const keys = [...source.matchAll(/\b(?:t|tMessage)\("([^"]+)"\)/g)].map((match) => match[1])
  const missing = [...new Set(keys)].filter((key) => !Object.hasOwn(context.window.MARLEN_I18N.english, key))
  assert.deepEqual(missing, [])
})

test("RU/EN translation is reversible and does not alter unknown evidence text", () => {
  const context = {window:{}}
  vm.createContext(context)
  vm.runInContext(i18nSource, context)
  const translate = context.window.MARLEN_I18N.translate
  assert.equal(translate("en", "Анализы"), "Analyses")
  assert.equal(translate("en", "Тема: тёмная"), "Theme: dark")
  assert.equal(translate("ru", "Анализы"), "Анализы")
  assert.equal(translate("en", "User supplied evidence without a UI key"), "User supplied evidence without a UI key")
  assert.equal(translate("en", "Перетащите файл в область выше — анализ создастся автоматически."), "Drag a file into the area above — an analysis will be created automatically.")
  const warning = "ВНИМАНИЕ зашифрованный объект может содержать вирусы не открывать если отправитель неизвестен RE · CASE-TEST"
  assert.equal(translate("en", warning), "WARNING The encrypted object may contain viruses. Do not open it if the sender is unknown RE · CASE-TEST")
  const translateExact = context.window.MARLEN_I18N.translateExact
  assert.equal(translateExact("en", "Проверяю SHA-256 в VirusTotal"), "Checking SHA-256 in VirusTotal")
  assert.equal(translateExact("en", "Анализы — user supplied sample name"), "Анализы — user supplied sample name")
  assert.equal(translateExact("ru", "Анализы"), "Анализы")
  assert.match(source, /delete-case-title.*\$\{t\(title\)\}/)
})

test("analysis cards translate UI labels without changing untrusted content", () => {
  const context = contextWithGroups()
  const i18nContext = {window:{}}
  vm.createContext(i18nContext)
  vm.runInContext(i18nSource, i18nContext)
  context.t = (value) => i18nContext.window.MARLEN_I18N.translate("en", value)
  context.tMessage = (value) => i18nContext.window.MARLEN_I18N.translateExact("en", value)
  context.escapeHtml = (value) => String(value)
  context.badge = (value, label = "") => `<span>${label ? context.t(label) : value}</span>`
  context.formatBytes = (value) => `${value} B`
  context.artifactButton = (_caseID, _path, label) => `<button>${context.t(label)}</button>`
  context.state = {caseId:"CASE-TEST"}
  loadFunction(context, "aiDetailText")
  loadFunction(context, "renderAIGroup")

  const permission = context.renderAIGroup({
    kind:"permission", id:"perm", action:"marlen_python_approve", resources:[], status:"pending",
    metadata:{source_preview:"# Анализы — user supplied code"},
  }, 0)
  assert.ok(permission.includes("Python in REMnux"))
  assert.ok(permission.includes("Allow once"))
  assert.ok(permission.includes("# Анализы — user supplied code"))

  const virusTotal = context.renderAIGroup({
    kind:"virustotal", status:"completed", text:"VirusTotal: 2/70 детектов",
    record:{status:"found", detections:{detected:2, total:70}, file_name:"Анализы-sample.bin"},
  }, 0)
  assert.ok(virusTotal.includes("VirusTotal: 2/70 detections"))
  assert.ok(virusTotal.includes("Detections"))
  assert.ok(virusTotal.includes("Анализы-sample.bin"))

  const dynamic = context.renderAIGroup({
    kind:"dynamic-result", text:"Динамический анализ завершён: completed",
    run:{
      run_id:"run", status:"completed", execution_attempted:true, sample_executed:false,
      execution:{timeout_seconds:60}, remote_cleanup:true,
      artifacts:[{name:"Анализы-sample.bin", path:"artifact", size:1}],
      limitations:["Анализы — model supplied limitation"],
    },
  }, 0)
  assert.ok(dynamic.includes("Dynamic analysis completed: completed"))
  assert.ok(dynamic.includes("Execution attempted"))
  assert.ok(dynamic.includes("Evidence and detailed logs"))
  assert.ok(dynamic.includes("Анализы-sample.bin"))
  assert.ok(dynamic.includes("Анализы — model supplied limitation"))
  assert.ok(!dynamic.includes("Очистка VM"))
})

test("static settings and data-i18n strings are complete", () => {
  const context = {window:{}}
  vm.createContext(context)
  vm.runInContext(i18nSource, context)
  assert.match(htmlSource, /id="settings-toggle"[^>]*data-action="settings"/)
  assert.match(htmlSource, /id="settings-dialog"/)
  const keys = [...htmlSource.matchAll(/data-i18n(?:-placeholder|-title|-aria-label)?="([^"]+)"/g)].map((match) => match[1])
  const missing = [...new Set(keys)].filter((key) => !Object.hasOwn(context.window.MARLEN_I18N.english, key))
  assert.deepEqual(missing, [])
})
