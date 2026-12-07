const WORKBENCH_URL = "http://127.0.0.1:8742";

function verdictClass(v) {
  if (v === "CRITICAL") return "CRITICAL";
  if (v === "HIGH RISK") return "HIGH";
  if (v === "SUSPICIOUS") return "SUSPICIOUS";
  return "CLEAN";
}

function renderEvaluation(evaluation, url) {
  const urlEl = document.getElementById("tab-url");
  const verdictEl = document.getElementById("tab-verdict");
  const scoreEl = document.getElementById("tab-score");
  const findingsEl = document.getElementById("tab-findings");

  urlEl.textContent = url || evaluation?.url || "No active HTTP/HTTPS tab";
  const verdict = evaluation?.verdict || "CLEAN";
  const score = evaluation?.risk_score ?? 0;

  verdictEl.textContent = verdict;
  verdictEl.className = `verdict ${verdictClass(verdict)}`;
  scoreEl.textContent = `${score}/100`;

  findingsEl.innerHTML = "";
  const items = (evaluation?.findings || []).slice(0, 3);
  if (items.length === 0) {
    const cleanBox = document.createElement("div");
    cleanBox.className = "finding-item";
    cleanBox.textContent = "No homograph, typosquatting, or phishing anomalies detected.";
    findingsEl.appendChild(cleanBox);
  } else {
    for (const f of items) {
      const box = document.createElement("div");
      box.className = "finding-item";
      box.textContent = `[${f.severity || "INFO"}] ${f.title}`;
      findingsEl.appendChild(box);
    }
  }
}

document.addEventListener("DOMContentLoaded", () => {
  const apiPill = document.getElementById("api-pill");
  const manualInput = document.getElementById("manual-url");
  const checkBtn = document.getElementById("check-btn");
  const manualResult = document.getElementById("manual-result");
  const saveCaseBtn = document.getElementById("save-case-btn");
  const openBtn = document.getElementById("open-workbench-btn");

  let currentUrl = "";

  chrome.runtime.sendMessage({ type: "GET_ACTIVE_TAB_STATUS" }, (resp) => {
    if (chrome.runtime.lastError || !resp) return;
    currentUrl = resp.url || "";
    if (resp.api_online) {
      apiPill.textContent = "API ONLINE";
      apiPill.className = "pill online";
    } else {
      apiPill.textContent = "OFFLINE GUARD";
      apiPill.className = "pill offline";
    }
    renderEvaluation(resp.evaluation, currentUrl);
  });

  checkBtn.addEventListener("click", () => {
    const target = manualInput.value.trim();
    if (!target) return;
    chrome.runtime.sendMessage({ type: "EVALUATE_URL", url: target, persist: true }, (res) => {
      manualResult.classList.remove("hidden");
      if (!res) {
        manualResult.textContent = "Evaluation unavailable.";
        return;
      }
      const mode = res.api_online ? `CASE ${res.case_id || "LOGGED"}` : "OFFLINE HEURISTIC";
      manualResult.textContent = `${res.verdict} (${res.risk_score}/100) — ${mode}`;
    });
  });

  saveCaseBtn.addEventListener("click", () => {
    if (!currentUrl || (!currentUrl.startsWith("http://") && !currentUrl.startsWith("https://"))) return;
    chrome.runtime.sendMessage({ type: "EVALUATE_URL", url: currentUrl, persist: true }, (res) => {
      if (res?.case_id) {
        saveCaseBtn.textContent = `Logged: ${res.case_id}`;
      } else {
        saveCaseBtn.textContent = "Local API Offline";
      }
    });
  });

  openBtn.addEventListener("click", () => {
    chrome.tabs.create({ url: WORKBENCH_URL });
  });
});
