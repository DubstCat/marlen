import { createHash } from "node:crypto";
import { spawnSync } from "node:child_process";
import { cp, mkdir, readFile, readlink, readdir, rm, symlink, writeFile } from "node:fs/promises";
import { existsSync } from "node:fs";
import path from "node:path";

const projectRoot = path.resolve(import.meta.dirname, "../..");
const resources = path.join(projectRoot, "desktop", "resources");
const cacheDirectory = path.join(projectRoot, "desktop", ".cache");
const cacheFile = path.join(cacheDirectory, "backend-build.json");
const runtimeManifestPath = path.join(projectRoot, "packaging", "runtime-manifest.json");
const constraintsPath = path.join(projectRoot, "packaging", "runtime-constraints.txt");
const bundlePython = process.argv.includes("--bundle-python") || process.env.MARLEN_DESKTOP_BUNDLE_PYTHON === "1";
const bundlePlugin = process.env.MARLEN_DESKTOP_BUNDLE_PLUGIN === "1";

if (process.platform !== "linux") {
  throw new Error("The Electron desktop packager currently targets Linux. Use tools/build_installer.py --target windows for the native Windows installer.");
}

const runtimeManifest = JSON.parse(await readFile(runtimeManifestPath, "utf8"));
if (runtimeManifest.schema_version !== 1) throw new Error("Unsupported runtime manifest schema");

function run(command, args, options = {}) {
  const result = spawnSync(command, args, {
    cwd: projectRoot,
    encoding: "utf8",
    timeout: 900_000,
    ...options,
  });
  if (result.error) throw result.error;
  if (result.status !== 0) throw new Error(`${command} failed (${result.status}): ${result.stderr || result.stdout || "no output"}`);
  return result;
}

function ignoredApplicationPath(sourcePath) {
  const name = path.basename(sourcePath);
  return name === ".git" || name === "__pycache__" || name === "vendor" || name.endsWith(".egg-info") || name.endsWith(".pyc");
}

function productionNodeFilter(root) {
  return (sourcePath) => {
    const relative = path.relative(root, sourcePath).split(path.sep).join("/");
    if (!relative) return true;
    if (/^effect\/(src|ai-docs)(\/|$)/.test(relative)) return false;
    if (/^effect\/(AGENTS|CLAUDE)\.md$/.test(relative)) return false;
    if (/\.(map|tsbuildinfo)$/.test(relative)) return false;
    if (/\.d\.[cm]?ts$/.test(relative)) return false;
    return !ignoredApplicationPath(sourcePath);
  };
}

async function hashPath(hash, absolute) {
  const entries = await readdir(absolute, { withFileTypes: true }).catch(() => null);
  if (entries) {
    for (const entry of entries.sort((left, right) => left.name.localeCompare(right.name))) {
      const child = path.join(absolute, entry.name);
      if (ignoredApplicationPath(child)) continue;
      hash.update(entry.name);
      await hashPath(hash, child);
    }
    return;
  }
  const link = await readlink(absolute).catch(() => null);
  if (link !== null) {
    hash.update(`link:${link}`);
    return;
  }
  const data = await readFile(absolute);
  hash.update(data);
}

async function buildSignature(pythonInfo) {
  const hash = createHash("sha256");
  hash.update(`desktop-v2:${process.platform}:${process.arch}:python=${bundlePython}:plugin=${bundlePlugin}`);
  for (const relative of [await readFile(runtimeManifestPath, "utf8"), await readFile(constraintsPath, "utf8"), await readFile(import.meta.filename, "utf8")]) {
    hash.update(relative);
  }
  for (const relative of [...runtimeManifest.files, ...runtimeManifest.trees]) {
    hash.update(relative);
    await hashPath(hash, path.join(projectRoot, relative));
  }
  for (const relative of [
    "sidecar/node_modules/@opencode/client/package.json",
    "sidecar/node_modules/effect/package.json",
    "plugins/marlen/node_modules/@opencode/plugin/package.json",
  ]) {
    const absolute = path.join(projectRoot, relative);
    if (existsSync(absolute)) hash.update(await readFile(absolute));
  }
  if (pythonInfo) hash.update(JSON.stringify(pythonInfo));
  return hash.digest("hex");
}

function inspectPython(sourcePython) {
  const result = run(sourcePython, ["-c", [
    "import json, os, sys, sysconfig",
    "library = os.path.realpath(os.path.join(sysconfig.get_config_var('LIBDIR'), sysconfig.get_config_var('LDLIBRARY')))",
    "print(json.dumps({'executable': sys._base_executable, 'stdlib': sysconfig.get_path('stdlib'), 'library': library, 'version': f'{sys.version_info.major}.{sys.version_info.minor}'}))",
  ].join("; ")], { timeout: 60_000 });
  return JSON.parse(result.stdout);
}

function pythonEnvironment(pythonTarget) {
  return {
    ...process.env,
    PYTHONHOME: pythonTarget,
    PYTHONDONTWRITEBYTECODE: "1",
    LD_LIBRARY_PATH: [path.join(pythonTarget, "lib"), process.env.LD_LIBRARY_PATH].filter(Boolean).join(path.delimiter),
  };
}

async function bundleCleanPython(pythonInfo) {
  const pythonTarget = path.join(resources, "python");
  const stdlibTarget = path.join(pythonTarget, "lib", `python${pythonInfo.version}`);
  const executableName = `python${pythonInfo.version}`;
  await cp(pythonInfo.stdlib, stdlibTarget, {
    recursive: true,
    filter: (sourcePath) => {
      const relative = path.relative(pythonInfo.stdlib, sourcePath);
      const first = relative.split(path.sep)[0];
      if (first === "site-packages" || first.startsWith("config-")) return false;
      if (["ensurepip", "idlelib", "test", "tkinter", "Tools", "turtledemo", "venv", "__phello__"].includes(first)) return false;
      return !ignoredApplicationPath(sourcePath);
    },
  });
  await mkdir(path.join(pythonTarget, "bin"), { recursive: true });
  await cp(pythonInfo.executable, path.join(pythonTarget, "bin", executableName));
  await cp(pythonInfo.library, path.join(pythonTarget, "lib", path.basename(pythonInfo.library)));
  for (const name of ["python", "python3"]) await symlink(executableName, path.join(pythonTarget, "bin", name));

  const sourcePython = process.env.MARLEN_DESKTOP_PYTHON || path.join(projectRoot, ".venv", "bin", "python");
  const requirementsResult = run(sourcePython, ["-c", [
    "import json, re",
    "text = open('pyproject.toml', encoding='utf-8').read()",
    "names = ('pe', 'remnux', 'report', 'docx')",
    "blocks = [re.search(r'(?m)^' + name + r' = \\[(.*?)\\]', text).group(1) for name in names]",
    "print(json.dumps([item for block in blocks for item in re.findall(r'\"([^\"]+)\"', block)]))",
  ].join("; ")], { timeout: 60_000 });
  const requirements = JSON.parse(requirementsResult.stdout);
  const sitePackages = path.join(stdlibTarget, "site-packages");
  await mkdir(sitePackages, { recursive: true });
  run(sourcePython, [
    "-m", "pip", "install", "--disable-pip-version-check", "--no-compile", "--no-warn-conflicts", "--only-binary=:all:",
    "--constraint", constraintsPath, "--target", sitePackages, ...requirements,
  ], { stdio: "inherit", timeout: 1_800_000 });
  await rm(path.join(sitePackages, "bin"), { recursive: true, force: true });
  const targetPython = path.join(pythonTarget, "bin", "python");
  run(targetPython, ["-c", "import docx, paramiko, pymupdf, reportlab; print('clean Python runtime imports OK')"], {
    env: pythonEnvironment(pythonTarget),
    timeout: 120_000,
  });
  for (const forbidden of ["onnxruntime", "numpy", "ruff"]) {
    if (existsSync(path.join(sitePackages, forbidden))) throw new Error(`Unexpected development/ML package in production runtime: ${forbidden}`);
  }
}

function validateOutputs() {
  const required = [
    "bin/marlen",
    "config/unpack-strategies.json",
    "sidecar/node_modules/@opencode/client/dist/promise/index.js",
    "sidecar/node_modules/@opencode/client/dist/promise/service.js",
  ];
  if (bundlePython) required.push("python/bin/python", "python/bin/python3");
  return required.every((relative) => existsSync(path.join(resources, relative)));
}

const defaultPython = path.join(projectRoot, ".venv", "bin", "python");
const sourcePython = process.env.MARLEN_DESKTOP_PYTHON || (existsSync(defaultPython) ? defaultPython : "python3");
const pythonInfo = bundlePython ? inspectPython(sourcePython) : null;
const signature = await buildSignature(pythonInfo);
if (existsSync(cacheFile) && validateOutputs()) {
  const cached = JSON.parse(await readFile(cacheFile, "utf8").catch(() => "{}"));
  if (cached.signature === signature) {
    console.log("MARLEN desktop backend is up to date; skipping staging");
    process.exit(0);
  }
}

await rm(resources, { recursive: true, force: true });
await mkdir(resources, { recursive: true });
const binary = path.join(resources, "bin", "marlen");
await mkdir(path.dirname(binary), { recursive: true });
run("go", ["build", "-trimpath", "-ldflags", "-s -w", "-o", binary, "./cmd/marlen"], {
  env: { ...process.env, CGO_ENABLED: "0" },
});

for (const relative of runtimeManifest.files) {
  const source = path.join(projectRoot, relative);
  if (!existsSync(source)) throw new Error(`Missing desktop runtime entry: ${relative}`);
  const destination = path.join(resources, relative);
  await mkdir(path.dirname(destination), { recursive: true });
  await cp(source, destination);
}
for (const relative of runtimeManifest.trees) {
  const source = path.join(projectRoot, relative);
  if (!existsSync(source)) throw new Error(`Missing desktop runtime tree: ${relative}`);
  await cp(source, path.join(resources, relative), {
    recursive: true,
    filter: (sourcePath) => !ignoredApplicationPath(sourcePath),
  });
}

const sidecarModules = path.join(projectRoot, "sidecar", "node_modules");
if (!existsSync(sidecarModules)) throw new Error("sidecar/node_modules is missing; run npm ci --prefix sidecar");
await cp(sidecarModules, path.join(resources, "sidecar", "node_modules"), {
  recursive: true,
  filter: productionNodeFilter(sidecarModules),
});
if (bundlePlugin) {
  const pluginModules = path.join(projectRoot, "plugins", "marlen", "node_modules");
  if (!existsSync(pluginModules)) throw new Error("plugins/marlen/node_modules is missing; run npm ci --prefix plugins/marlen");
  await cp(pluginModules, path.join(resources, "plugins", "marlen", "node_modules"), {
    recursive: true,
    filter: productionNodeFilter(pluginModules),
  });
}
if (bundlePython) await bundleCleanPython(pythonInfo);
if (!validateOutputs()) throw new Error("Desktop runtime validation failed after staging");

const packageJSON = async (relative) => JSON.parse(await readFile(path.join(projectRoot, relative), "utf8"));
const clientPackage = await packageJSON("sidecar/node_modules/@opencode/client/package.json");
const provenance = {
  schema_version: 1,
  application_runtime_manifest_sha256: createHash("sha256").update(await readFile(runtimeManifestPath)).digest("hex"),
  python_constraints_sha256: createHash("sha256").update(await readFile(constraintsPath)).digest("hex"),
  python: pythonInfo ? { version: pythonInfo.version, clean_production_install: true } : { bundled: false },
  opencode_client: clientPackage.version,
  opencode_plugin_bundled: bundlePlugin,
  node_sources_maps_and_declarations_pruned: true,
  secrets_included: false,
};
await writeFile(path.join(resources, "runtime-provenance.json"), JSON.stringify(provenance, null, 2) + "\n", { mode: 0o600 });
await mkdir(cacheDirectory, { recursive: true });
await writeFile(cacheFile, JSON.stringify({ signature, bundlePython, bundlePlugin }, null, 2) + "\n", { mode: 0o600 });
console.log("MARLEN desktop backend prepared" + (bundlePython ? " with clean production Python" : ""));
