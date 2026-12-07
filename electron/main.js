const { app, BrowserWindow, shell } = require("electron");
const { spawn, execFileSync } = require("node:child_process");
const http = require("node:http");
const os = require("node:os");
const path = require("node:path");
const fs = require("node:fs");

const ENGINE_URL = "http://127.0.0.1:8742";
let engineProc = null;
let engineExitInfo = null;
let engineStderrTail = "";
let mainWindow = null;

function getDataDir() {
  const localAppData = process.env.LOCALAPPDATA || path.join(os.homedir(), "AppData", "Local");
  return path.join(localAppData, "LureLens");
}

function logDesktop(message) {
  try {
    const dir = getDataDir();
    fs.mkdirSync(dir, { recursive: true });
    const line = `[${new Date().toISOString()}] ${message}\n`;
    fs.appendFileSync(path.join(dir, "desktop.log"), line, "utf8");
  } catch {
    // ignore logging failure
  }
}

function resolveEngineLaunch() {
  if (app.isPackaged) {
    const onedirExe = path.join(process.resourcesPath, "engine", "lurelens-engine.exe");
    return {
      cmd: onedirExe,
      args: [],
      cwd: path.join(process.resourcesPath, "engine"),
    };
  }
  const onedirDevExe = path.join(__dirname, "..", "dist-engine", "lurelens-engine", "lurelens-engine.exe");
  if (fs.existsSync(onedirDevExe)) {
    return { cmd: onedirDevExe, args: [], cwd: path.dirname(onedirDevExe) };
  }
  const onefileDevExe = path.join(__dirname, "..", "dist-engine", "lurelens-engine.exe");
  if (fs.existsSync(onefileDevExe)) {
    return { cmd: onefileDevExe, args: [], cwd: path.dirname(onefileDevExe) };
  }
  const pyExe = path.join(__dirname, "..", ".venv", "Scripts", "python.exe");
  const mainPy = path.join(__dirname, "..", "backend", "main.py");
  return { cmd: pyExe, args: [mainPy], cwd: path.join(__dirname, "..") };
}

function checkHealth() {
  return new Promise((resolve) => {
    const req = http.get(
      {
        hostname: "127.0.0.1",
        port: 8742,
        path: "/api/v1/health",
        timeout: 500,
        agent: false,
      },
      (res) => {
        res.resume();
        resolve(res.statusCode === 200);
      }
    );
    req.on("error", () => resolve(false));
    req.on("timeout", () => {
      req.destroy();
      resolve(false);
    });
  });
}

async function waitForEngine(timeoutMs = 30000) {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    if (await checkHealth()) {
      logDesktop("Engine health check passed");
      return true;
    }
    if (engineExitInfo) {
      logDesktop(`Engine exited early while waiting: ${JSON.stringify(engineExitInfo)}`);
      return false;
    }
    await new Promise((r) => setTimeout(r, 200));
  }
  logDesktop(`Engine health check timed out after ${timeoutMs}ms`);
  return false;
}

function startEngine() {
  const { cmd, args, cwd } = resolveEngineLaunch();
  engineExitInfo = null;
  engineStderrTail = "";
  logDesktop(`Starting engine: cmd=${cmd} args=${JSON.stringify(args)} cwd=${cwd}`);

  if (!fs.existsSync(cmd)) {
    const msg = `Engine executable not found: ${cmd}`;
    logDesktop(msg);
    engineExitInfo = { code: -1, signal: null, error: msg };
    return;
  }

  engineProc = spawn(cmd, args, {
    cwd,
    windowsHide: true,
    stdio: ["ignore", "pipe", "pipe"],
  });

  if (engineProc.stderr) {
    engineProc.stderr.on("data", (chunk) => {
      const text = chunk.toString("utf8");
      engineStderrTail = (engineStderrTail + text).slice(-2000);
      logDesktop(`engine stderr: ${text.trimEnd()}`);
    });
  }
  if (engineProc.stdout) {
    engineProc.stdout.on("data", (chunk) => {
      logDesktop(`engine stdout: ${chunk.toString("utf8").trimEnd()}`);
    });
  }
  engineProc.on("error", (err) => {
    logDesktop(`Engine spawn error: ${err.message}`);
    engineExitInfo = { code: -1, signal: null, error: err.message };
    engineProc = null;
  });
  engineProc.on("exit", (code, signal) => {
    logDesktop(`Engine process exited: code=${code} signal=${signal}`);
    engineExitInfo = { code, signal };
    engineProc = null;
  });
}

function stopEngine() {
  if (!engineProc || !engineProc.pid) return;
  const pid = engineProc.pid;
  engineProc = null;
  logDesktop(`Stopping engine pid=${pid}`);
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

function showStartupError(detailText) {
  if (!mainWindow || mainWindow.isDestroyed()) return;
  const dataDir = getDataDir();
  const logsInfo = `${path.join(dataDir, "engine.log")}\n${path.join(dataDir, "desktop.log")}`;
  const payload = JSON.stringify({
    detail: detailText,
    logs: logsInfo,
  });
  mainWindow.webContents
    .executeJavaScript(
      `(() => {
        const data = ${payload};
        const statusRow = document.getElementById("status-row");
        const errorBox = document.getElementById("error-box");
        const errorDetail = document.getElementById("error-detail");
        const errorLogs = document.getElementById("error-logs");
        if (statusRow) statusRow.style.display = "none";
        if (errorDetail) errorDetail.textContent = data.detail;
        if (errorLogs) errorLogs.textContent = data.logs;
        if (errorBox) errorBox.classList.add("visible");
      })();`
    )
    .catch((err) => logDesktop(`Failed to update loading UI error state: ${err.message}`));
}

function createWindow() {
  mainWindow = new BrowserWindow({
    width: 1380,
    height: 880,
    minWidth: 1100,
    minHeight: 700,
    show: true,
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
    if (url.startsWith(ENGINE_URL)) {
      return { action: "allow" };
    }
    shell.openExternal(url);
    return { action: "deny" };
  });

  let failLoadRetries = 0;
  mainWindow.webContents.on("did-fail-load", (_event, errorCode, errorDescription, validatedURL, isMainFrame) => {
    if (!isMainFrame || !validatedURL.startsWith(ENGINE_URL)) return;
    logDesktop(`did-fail-load (${failLoadRetries + 1}/10): code=${errorCode} desc=${errorDescription} url=${validatedURL}`);
    if (failLoadRetries < 10 && mainWindow && !mainWindow.isDestroyed()) {
      failLoadRetries += 1;
      setTimeout(() => {
        if (mainWindow && !mainWindow.isDestroyed()) {
          mainWindow.loadURL(ENGINE_URL).catch(() => {});
        }
      }, 800);
    }
  });

  mainWindow.on("closed", () => {
    mainWindow = null;
  });

  mainWindow.loadFile(path.join(__dirname, "loading.html"));
  mainWindow.focus();
  logDesktop("Main window created with loading.html");
}

const gotLock = app.requestSingleInstanceLock();
if (!gotLock) {
  app.quit();
} else {
  app.on("second-instance", () => {
    if (mainWindow && !mainWindow.isDestroyed()) {
      if (mainWindow.isMinimized()) mainWindow.restore();
      mainWindow.show();
      mainWindow.focus();
    }
  });

  app.whenReady().then(async () => {
    logDesktop(`App ready (packaged=${app.isPackaged}, version=${app.getVersion()})`);
    createWindow();

    const alreadyUp = await checkHealth();
    let ready = alreadyUp;
    if (!alreadyUp) {
      startEngine();
      ready = await waitForEngine(30000);
    } else {
      logDesktop("Existing LureLens engine detected on 127.0.0.1:8742");
    }

    if (ready && mainWindow && !mainWindow.isDestroyed()) {
      logDesktop(`Loading UI from ${ENGINE_URL}`);
      mainWindow.loadURL(ENGINE_URL);
    } else {
      const reason = engineExitInfo
        ? `Engine exited (code=${engineExitInfo.code}, signal=${engineExitInfo.signal || "none"}). ${engineExitInfo.error || engineStderrTail || ""}`.trim()
        : "Engine did not respond on http://127.0.0.1:8742 within 30 seconds.";
      showStartupError(reason);
    }
  });

  app.on("before-quit", () => {
    stopEngine();
  });

  app.on("window-all-closed", () => {
    stopEngine();
    app.quit();
  });
}
