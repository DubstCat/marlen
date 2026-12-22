import { spawnSync } from "node:child_process";
import { cp, mkdir, readdir, readlink, rm, symlink } from "node:fs/promises";
import { existsSync } from "node:fs";
import path from "node:path";

const projectRoot = path.resolve(import.meta.dirname, "../..");
const resources = path.join(projectRoot, "desktop", "resources");
const bundlePython = process.argv.includes("--bundle-python") || process.env.MARLEN_DESKTOP_BUNDLE_PYTHON === "1";

await rm(resources, { recursive: true, force: true });
await mkdir(resources, { recursive: true });
const binary = path.join(resources, "bin", "marlen");
await mkdir(path.dirname(binary), { recursive: true });
const build = spawnSync("go", ["build", "-o", binary, "./cmd/marlen"], { cwd: projectRoot, stdio: "inherit" });
if (build.status !== 0) throw new Error("go build failed for the MARLEN desktop backend");

const runtimeEntries = [
  "harness.py", "src", "sidecar", "plugins", "templates", "tools", "yara",
  "config/harness.json", "config/yara-sources.json", "Отчёт.docx", "Отчёт.pdf", "Карточка ВПО пустая.docx",
];
// Do not exclude directories named "dist": npm packages keep runtime code there.
const ignored = new Set([".git", "__pycache__", "cases", "logs", "quarantine"]);
for (const entry of runtimeEntries) {
  const source = path.join(projectRoot, entry);
  if (!existsSync(source)) throw new Error(`Missing desktop runtime entry: ${entry}`);
  await cp(source, path.join(resources, entry), {
    recursive: true,
    filter: (sourcePath) => !ignored.has(path.basename(sourcePath)) && !sourcePath.endsWith(".pyc"),
  });
}
for (const relative of ["package.json", "dist/promise/index.js", "dist/promise/service.js"]) {
  if (!existsSync(path.join(resources, "sidecar", "node_modules", "@opencode/client", relative))) {
    throw new Error(`Sidecar runtime is incomplete (${relative}); run npm ci --prefix sidecar first`);
  }
}

if (bundlePython) {
  const pythonTarget = path.join(resources, "python");
  const pythonSource = path.join(projectRoot, ".venv");
  const sourcePython = path.join(pythonSource, "bin", "python");
  if (!existsSync(sourcePython)) throw new Error(".venv is required for a self-contained AppImage");
  const infoResult = spawnSync(sourcePython, ["-c", [
    "import json, os, sys, sysconfig",
    "library = os.path.realpath(os.path.join(sysconfig.get_config_var('LIBDIR'), sysconfig.get_config_var('LDLIBRARY')))",
    "print(json.dumps({'executable': sys._base_executable, 'stdlib': sysconfig.get_path('stdlib'), 'library': library, 'version': f'{sys.version_info.major}.{sys.version_info.minor}'}))",
  ].join("; ")], { cwd: projectRoot, encoding: "utf8" });
  if (infoResult.status !== 0) throw new Error(`Unable to inspect the bundled Python runtime: ${infoResult.stderr}`);
  const pythonInfo = JSON.parse(infoResult.stdout);
  await cp(pythonSource, pythonTarget, {
    recursive: true,
    filter: (sourcePath) => path.basename(sourcePath) !== "__pycache__" && !sourcePath.endsWith(".pyc"),
  });
  await cp(pythonInfo.stdlib, path.join(pythonTarget, "lib", `python${pythonInfo.version}`), {
    recursive: true,
    filter: (sourcePath) => path.basename(sourcePath) !== "__pycache__" && !sourcePath.endsWith(".pyc"),
  });
  const executableName = `python${pythonInfo.version}`;
  for (const entry of await readdir(path.join(pythonTarget, "bin"))) {
    const target = path.join(pythonTarget, "bin", entry);
    const link = await readlink(target).catch(() => "");
    if (link && path.isAbsolute(link)) await rm(target, { force: true });
  }
  await rm(path.join(pythonTarget, "bin", executableName), { force: true });
  await cp(pythonInfo.executable, path.join(pythonTarget, "bin", executableName));
  await cp(pythonInfo.library, path.join(pythonTarget, "lib", path.basename(pythonInfo.library)));
  await rm(path.join(pythonTarget, "pyvenv.cfg"), { force: true });
  for (const name of ["python", "python3"]) {
    const target = path.join(pythonTarget, "bin", name);
    await rm(target, { force: true });
    await symlink(executableName, target);
  }
}
console.log("MARLEN desktop backend prepared" + (bundlePython ? " with bundled Python" : ""));
