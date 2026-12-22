import test from "node:test"
import assert from "node:assert/strict"
import { mkdtemp, mkdir, writeFile, rm } from "node:fs/promises"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { derivedSampleAllowed, replyPermission } from "./index.mjs"

const rootSHA256 = "a".repeat(64)
const derivedSHA256 = "b".repeat(64)

test("derived Python input requires membership evidence and a downloaded local path", async (t) => {
  const directory = await mkdtemp(join(tmpdir(), "marlen-derived-test-"))
  t.after(() => rm(directory, { recursive: true, force: true }))
  const evidence = join(directory, "cases", "CASE-TEST", "artifacts", "static", rootSHA256)
  await mkdir(evidence, { recursive: true })
  await writeFile(join(evidence, "archive-analysis.json"), JSON.stringify({
    derived_members: [{ sha256: derivedSHA256, local_path: "artifacts/static/root/archive/derived/derived-000001.bin" }],
  }))

  assert.equal(await derivedSampleAllowed(directory, "CASE-TEST", rootSHA256, derivedSHA256), true)
  assert.equal(await derivedSampleAllowed(directory, "CASE-TEST", rootSHA256, "c".repeat(64)), false)
  assert.equal(await derivedSampleAllowed(directory, "CASE-TEST", "d".repeat(64), derivedSHA256), false)
  assert.equal(await derivedSampleAllowed(directory, "../CASE-TEST", rootSHA256, derivedSHA256), false)

  await writeFile(join(evidence, "recursive-analysis.json"), JSON.stringify({
    nodes: [{ sha256: derivedSHA256, local_path: null }],
  }))
  await rm(join(evidence, "archive-analysis.json"))
  assert.equal(await derivedSampleAllowed(directory, "CASE-TEST", rootSHA256, derivedSHA256), false)
})

test("permission reply accepts a proven derived sample without changing its hash binding", async (t) => {
  const directory = await mkdtemp(join(tmpdir(), "marlen-derived-reply-test-"))
  t.after(() => rm(directory, { recursive: true, force: true }))
  const evidence = join(directory, "cases", "CASE-TEST", "artifacts", "static", rootSHA256)
  await mkdir(evidence, { recursive: true })
  await writeFile(join(evidence, "archive-analysis.json"), JSON.stringify({
    derived_members: [{ sha256: derivedSHA256, local_path: "artifacts/static/root/archive/derived/derived-000001.bin" }],
  }))
  const replies = []
  const client = {
    session: { get: async () => ({ id: "session-test", metadata: { marlen: true, sampleSHA256: rootSHA256 }, location: { directory } }) },
    permission: {
      get: async () => ({ id: "permission-test", action: "marlen_python_approve", metadata: { case_id: "CASE-TEST", sample_sha256: derivedSHA256 } }),
      reply: async (value) => { replies.push(value) },
    },
  }
  const result = await replyPermission(client, {
    sessionID: "session-test", requestID: "permission-test", directory,
    caseID: "CASE-TEST", sampleSHA256: rootSHA256, decision: "once",
  })
  assert.equal(result.replied, true)
  assert.equal(result.requestID, "permission-test")
  assert.deepEqual(replies, [{ sessionID: "session-test", requestID: "permission-test", decision: "once" }])
})
