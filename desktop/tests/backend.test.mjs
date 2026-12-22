import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

const main = readFileSync(new URL("../main.cjs", import.meta.url), "utf8");
const builder = readFileSync(new URL("../electron-builder.yml", import.meta.url), "utf8");
const buildScript = readFileSync(new URL("../scripts/build-backend.mjs", import.meta.url), "utf8");

test("desktop renderer is sandboxed and does not expose Node", () => {
  assert.match(main, /nodeIntegration: false/);
  assert.match(main, /contextIsolation: true/);
  assert.match(main, /sandbox: true/);
  assert.match(main, /webSecurity: true/);
  assert.doesNotMatch(main, /disable-web-security/);
});

test("desktop backend is loopback-only and external navigation is denied", () => {
  assert.match(main, /hostname !== "127\.0\.0\.1"/);
  assert.match(main, /setWindowOpenHandler\(\(\) => \(\{ action: "deny" \}\)\)/);
  assert.match(main, /new URL\(target\)\.origin !== backendOrigin/);
  assert.match(main, /setPermissionRequestHandler\(.*callback\(false\)\)/s);
});

test("backend secrets are not written to desktop logs", () => {
  assert.doesNotMatch(main, /console\.log\(.*token/i);
  assert.match(main, /console\.error\("MARLEN backend reported an error"\)/);
});

test("packaged runtime is external and sensitive workspace data is excluded", () => {
  assert.match(main, /process\.resourcesPath, "runtime"/);
  assert.match(builder, /extraResources:[\s\S]*to: runtime/);
  for (const excluded of ["cases", "logs", "quarantine", "config/*.local.json"]) {
    assert.ok(builder.includes(`!${excluded}`), `missing AppImage exclusion: ${excluded}`);
  }
});

test("desktop build preserves and validates the sidecar distribution", () => {
  assert.match(buildScript, /dist\/promise\/index\.js/);
  assert.match(buildScript, /dist\/promise\/service\.js/);
  assert.doesNotMatch(buildScript, /ignored = new Set\(\[[^\]]*"dist"/);
});

test("desktop runtime ships the YARA sources and baseline rules", () => {
  assert.match(buildScript, /"config\/yara-sources\.json"/);
  assert.match(buildScript, /"yara"/);
});
