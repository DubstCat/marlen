import test from "node:test"
import assert from "node:assert/strict"
import { readFileSync } from "node:fs"
import vm from "node:vm"

const source = readFileSync(new URL("./app.js", import.meta.url), "utf8")

function loadFunction(context, name) {
  const match = source.match(new RegExp(`function ${name}\\([^)]*\\) \\{[\\s\\S]*?\\n\\}`))
  assert.ok(match, `function ${name} was not found`)
  vm.runInContext(match[0], context)
}

function contextWithGroups() {
  const context = {}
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
