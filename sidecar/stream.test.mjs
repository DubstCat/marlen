import test from "node:test"
import assert from "node:assert/strict"
import { analyzeStream } from "./index.mjs"

const sessionID = "ses_stream_test"
const directory = process.cwd()
const sampleSHA256 = "a".repeat(64)

function session(overrides = {}) {
  return {
    id: sessionID,
    agent: "marlen",
    metadata: { marlen: true, sampleSHA256, marlenToolset: 3, marlenPermissionMode: "always" },
    location: { directory },
    model: { id: "test-model", providerID: "test-provider", variant: "high" },
    time: { created: 1, updated: 1, busy: 100 },
    ...overrides,
  }
}

function input() {
  return {
    prompt: "synthetic test prompt",
    sessionID,
    directory,
    sampleSHA256,
    timeoutMs: 10_000,
  }
}

function disconnectedClient({ providerFailure = false } = {}) {
  const state = { promptCalls: 0, inboxID: "" }
  let promptReady
  const promptSeen = new Promise((resolve) => { promptReady = resolve })
  const client = {
    session: {
      get: async () => session(),
      update: async () => {},
      prompt: async (value) => {
        state.promptCalls++
        state.inboxID = value.id
        promptReady()
        return { id: value.id, delivery: value.delivery }
      },
    },
    event: {
      subscribe: async function* () {
        yield { type: "server.connected" }
        await promptSeen
        yield { type: "session.inbox.delivered", data: { sessionID, inboxID: state.inboxID } }
        if (providerFailure) {
          yield { type: "session.execution.failed", data: { sessionID, error: { message: "synthetic provider failure" } } }
          return
        }
        throw new Error("terminated")
      },
    },
    message: { list: async () => ({ data: [] }) },
  }
  return { client, state }
}

function recoveredClient({ completed = false, text = "recovered answer", onSubscribe = () => {}, inboxID = "msg_test" } = {}) {
  return {
    session: {
      get: async () => session({
        outcome: completed ? "succeeded" : undefined,
        time: { created: 1, updated: 200, busy: 200, ...(completed ? { idle: 200 } : {}) },
      }),
      inbox: { list: async () => [] },
    },
    event: {
      subscribe: async function* () {
        onSubscribe()
        yield { type: "session.execution.succeeded", data: { sessionID } }
      },
    },
    message: {
      list: async () => ({
        data: [
          { id: inboxID, type: "user", text: "synthetic test prompt" },
          { id: "assistant_test", type: "assistant", content: [{ type: "text", text }] },
        ],
      }),
    },
  }
}

test("event stream reconnects without submitting the prompt twice", async () => {
  const initial = disconnectedClient()
  const events = []
  let reconnectCalls = 0
  const result = await analyzeStream(initial.client, input(), {
    reconnectClient: async () => {
      reconnectCalls++
      return recoveredClient({ inboxID: initial.state.inboxID })
    },
    retryDelayMs: 0,
    emit: (event) => events.push(event),
  })
  assert.equal(result.text, "recovered answer")
  assert.equal(result.sessionID, sessionID)
  assert.equal(initial.state.promptCalls, 1)
  assert.equal(reconnectCalls, 1)
  assert.ok(events.some((event) => event.data?.recovery === "event-stream"))
})

test("completed response is recovered from history after a lost terminal event", async () => {
  const initial = disconnectedClient()
  let subscribeCalls = 0
  const result = await analyzeStream(initial.client, input(), {
    reconnectClient: async () => recoveredClient({
      completed: true,
      text: "canonical saved response",
      inboxID: initial.state.inboxID,
      onSubscribe: () => { subscribeCalls++ },
    }),
    retryDelayMs: 0,
    emit: () => {},
  })
  assert.equal(result.text, "canonical saved response")
  assert.equal(initial.state.promptCalls, 1)
  assert.equal(subscribeCalls, 0)
})

test("terminal provider failures are not retried as disconnects", async () => {
  const initial = disconnectedClient({ providerFailure: true })
  let reconnectCalls = 0
  await assert.rejects(
    analyzeStream(initial.client, input(), {
      reconnectClient: async () => {
        reconnectCalls++
        return recoveredClient()
      },
      retryDelayMs: 0,
      emit: () => {},
    }),
    /synthetic provider failure/,
  )
  assert.equal(initial.state.promptCalls, 1)
  assert.equal(reconnectCalls, 0)
})
