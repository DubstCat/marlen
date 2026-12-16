"use strict";

const { app, BrowserWindow } = require("electron");
const { spawn } = require("node:child_process");
const { mkdirSync } = require("node:fs");
const path = require("node:path");

const projectRoot = path.resolve(__dirname, "..");
const resourcesRoot = app.isPackaged ? path.join(process.resourcesPath, "runtime") : path.join(__dirname, "resources");
const backendBinary = path.join(resourcesRoot, "bin", "marlen");
const workspace = process.env.MARLEN_WORKSPACE || (app.isPackaged ? path.join(app.getPath("home"), "MARLEN") : projectRoot);
const python = process.env.MARLEN_PYTHON || (app.isPackaged ? path.join(resourcesRoot, "python", "bin", "python") : path.join(projectRoot, ".venv", "bin", "python"));
const usesBundledPython = app.isPackaged && !process.env.MARLEN_PYTHON;

let backend = null;
let mainWindow = null;
let backendOrigin = "";
let quitting = false;
let stdout = "";

function createAnalysisWindow(url) {
  const parsed = new URL(url);
  if (parsed.protocol !== "http:" || parsed.hostname !== "127.0.0.1" || !parsed.port) {
    throw new Error("Refusing a non-loopback MARLEN backend address");
  }
  backendOrigin = parsed.origin;
  console.log(`MARLEN backend ready at ${backendOrigin}`);
  mainWindow = new BrowserWindow({
    width: 1280,
    height: 900,
    minWidth: 960,
    minHeight: 640,
    title: "MARLEN",
    backgroundColor: "#111827",
    autoHideMenuBar: true,
    webPreferences: {
      preload: path.join(__dirname, "preload.cjs"),
      nodeIntegration: false,
      contextIsolation: true,
      sandbox: true,
      webSecurity: true,
      allowRunningInsecureContent: false,
    },
  });
  mainWindow.webContents.setWindowOpenHandler(() => ({ action: "deny" }));
  mainWindow.webContents.on("will-navigate", (event, target) => {
    if (new URL(target).origin !== backendOrigin) event.preventDefault();
  });
  mainWindow.webContents.session.setPermissionRequestHandler((_contents, _permission, callback) => callback(false));
  mainWindow.webContents.session.on("will-download", (_event, item) => {
    item.setSavePath(path.join(app.getPath("downloads"), item.getFilename()));
  });
  mainWindow.on("closed", () => { mainWindow = null; });
  mainWindow.loadURL(url);
}

function startBackend() {
  const configHome = process.env.MARLEN_CONFIG_HOME || (app.isPackaged ? path.join(app.getPath("userData"), "config") : "");
  if (configHome) mkdirSync(configHome, { recursive: true, mode: 0o700 });
  backend = spawn(backendBinary, ["--host", "127.0.0.1", "--port", "0", "--no-browser"], {
    cwd: resourcesRoot,
    env: {
      ...process.env,
      MARLEN_APP_ROOT: resourcesRoot,
      MARLEN_WORKSPACE: workspace,
      MARLEN_PYTHON: python,
      ...(usesBundledPython ? {
        PYTHONHOME: path.join(resourcesRoot, "python"),
        LD_LIBRARY_PATH: [path.join(resourcesRoot, "python", "lib"), process.env.LD_LIBRARY_PATH].filter(Boolean).join(path.delimiter),
      } : {}),
      ...(configHome ? { MARLEN_CONFIG_HOME: configHome } : {}),
    },
    stdio: ["ignore", "pipe", "pipe"],
  });
  backend.stdout.setEncoding("utf8");
  backend.stdout.on("data", (chunk) => {
    stdout += chunk;
    if (stdout.length > 65536) stdout = stdout.slice(-65536);
    const match = stdout.match(/http:\/\/127\.0\.0\.1:\d+\/\?token=[a-f0-9]+/);
    if (match && !mainWindow) createAnalysisWindow(match[0]);
  });
  backend.stderr.setEncoding("utf8");
  backend.stderr.on("data", (chunk) => {
    // Backend output can contain secrets; do not log it from the desktop shell.
    console.error("MARLEN backend reported an error");
  });
  backend.once("error", (error) => {
    console.error(`Unable to start MARLEN backend: ${error.message}`);
  });
  backend.once("exit", (code) => {
    if (!quitting && code !== 0) console.error(`MARLEN backend stopped unexpectedly (${code ?? "unknown"})`);
    backend = null;
  });
}

function stopBackend() {
  return new Promise((resolve) => {
    if (!backend) { resolve(); return; }
    const process = backend;
    backend = null;
    process.once("exit", resolve);
    process.kill("SIGTERM");
    setTimeout(() => {
      if (process.exitCode === null && process.signalCode === null) process.kill("SIGKILL");
      resolve();
    }, 3000).unref();
  });
}

const singleInstance = app.requestSingleInstanceLock();
if (!singleInstance) {
  app.quit();
} else {
  app.on("second-instance", () => {
    if (mainWindow) {
      if (mainWindow.isMinimized()) mainWindow.restore();
      mainWindow.focus();
    }
  });
  app.whenReady().then(startBackend);
}

app.on("window-all-closed", () => app.quit());
app.on("before-quit", (event) => {
  if (quitting) return;
  quitting = true;
  event.preventDefault();
  stopBackend().finally(() => app.exit(0));
});
