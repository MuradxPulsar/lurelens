const { app, BrowserWindow, shell } = require("electron");
const { spawn, execFileSync } = require("node:child_process");
const http = require("node:http");
const path = require("node:path");
const fs = require("node:fs");

const ENGINE_URL = "http://127.0.0.1:8742";
let engineProc = null;
let mainWindow = null;

function resolveEngineLaunch() {
  if (app.isPackaged) {
    return {
      cmd: path.join(process.resourcesPath, "engine", "lurelens-engine.exe"),
      args: [],
      cwd: path.join(process.resourcesPath, "engine"),
    };
  }
  const bundledExe = path.join(__dirname, "..", "dist-engine", "lurelens-engine.exe");
  if (fs.existsSync(bundledExe)) {
    return { cmd: bundledExe, args: [], cwd: path.dirname(bundledExe) };
  }
  const pyExe = path.join(__dirname, "..", ".venv", "Scripts", "python.exe");
  const mainPy = path.join(__dirname, "..", "backend", "main.py");
  return { cmd: pyExe, args: [mainPy], cwd: path.join(__dirname, "..") };
}

function checkHealth() {
  return new Promise((resolve) => {
    const req = http.get(`${ENGINE_URL}/api/v1/health`, { timeout: 1000 }, (res) => {
      resolve(res.statusCode === 200);
    });
    req.on("error", () => resolve(false));
    req.on("timeout", () => {
      req.destroy();
      resolve(false);
    });
  });
}

async function waitForEngine(timeoutMs = 18000) {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    if (await checkHealth()) return true;
    await new Promise((r) => setTimeout(r, 250));
  }
  return false;
}

function startEngine() {
  const { cmd, args, cwd } = resolveEngineLaunch();
  engineProc = spawn(cmd, args, {
    cwd,
    windowsHide: true,
    stdio: "ignore",
  });
  engineProc.on("exit", () => {
    engineProc = null;
  });
}

function stopEngine() {
  if (!engineProc || !engineProc.pid) return;
  const pid = engineProc.pid;
  engineProc = null;
  if (process.platform === "win32") {
    try {
      execFileSync("taskkill", ["/pid", String(pid), "/T", "/F"], { windowsHide: true });
    } catch {
      // ignore already exited
    }
  } else {
    try {
      process.kill(pid, "SIGTERM");
    } catch {
      // ignore
    }
  }
}

function createWindow() {
  mainWindow = new BrowserWindow({
    width: 1380,
    height: 880,
    minWidth: 1100,
    minHeight: 700,
    title: "LureLens by CaspCore",
    backgroundColor: "#0B0E14",
    autoHideMenuBar: true,
    icon: path.join(__dirname, "icon.ico"),
    webPreferences: {
      preload: path.join(__dirname, "preload.js"),
      contextIsolation: true,
      nodeIntegration: false,
    },
  });

  mainWindow.webContents.setWindowOpenHandler(({ url }) => {
    if (url.startsWith("http://127.0.0.1:8742")) {
      return { action: "allow" };
    }
    shell.openExternal(url);
    return { action: "deny" };
  });

  mainWindow.loadURL(ENGINE_URL);
}

const gotLock = app.requestSingleInstanceLock();
if (!gotLock) {
  app.quit();
} else {
  app.on("second-instance", () => {
    if (mainWindow) {
      if (mainWindow.isMinimized()) mainWindow.restore();
      mainWindow.focus();
    }
  });

  app.whenReady().then(async () => {
    const alreadyUp = await checkHealth();
    if (!alreadyUp) {
      startEngine();
      await waitForEngine();
    }
    createWindow();
  });

  app.on("before-quit", () => {
    stopEngine();
  });

  app.on("window-all-closed", () => {
    stopEngine();
    app.quit();
  });
}
