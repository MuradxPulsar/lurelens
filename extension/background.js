const LURELENS_API = "http://127.0.0.1:8742";

const WATCHED_BRANDS = [
  { name: "Kapital Bank / Birbank", domains: ["kapitalbank.az", "birbank.az"] },
  { name: "ABB", domains: ["abb-bank.az", "ibar.az"] },
  { name: "PASHA Bank", domains: ["pashabank.az"] },
  { name: "e-Gov AZ", domains: ["e-gov.az", "mygov.az", "digital.login.gov.az"] },
  { name: "ASAN Imza", domains: ["asanimza.az", "asan.gov.az"] },
  { name: "Azerpoct", domains: ["azerpost.az"] },
  { name: "Azercell", domains: ["azercell.com"] },
  { name: "Bakcell", domains: ["bakcell.com"] },
  { name: "Microsoft", domains: ["microsoft.com", "microsoftonline.com", "office.com", "live.com"] },
  { name: "Google", domains: ["google.com", "accounts.google.com", "gmail.com"] },
  { name: "PayPal", domains: ["paypal.com"] },
  { name: "Apple", domains: ["apple.com", "icloud.com"] },
  { name: "GitHub", domains: ["github.com"] }
];

const SUSPICIOUS_TLDS = new Set(["xyz", "top", "club", "icu", "cfd", "sbs", "tk", "ml", "ga", "cf", "gq", "cyou", "click"]);

const tabResults = new Map();

function levenshtein(a, b) {
  if (a === b) return 0;
  if (!a.length) return b.length;
  if (!b.length) return a.length;
  const prev = Array.from({ length: b.length + 1 }, (_, i) => i);
  for (let i = 0; i < a.length; i++) {
    const curr = [i + 1];
    for (let j = 0; j < b.length; j++) {
      const cost = a[i] === b[j] ? 0 : 1;
      curr.push(Math.min(curr[j] + 1, prev[j + 1] + 1, prev[j] + cost));
    }
    for (let j = 0; j < prev.length; j++) prev[j] = curr[j];
  }
  return prev[b.length];
}

function offlineFallbackAnalyze(rawUrl) {
  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return { url: rawUrl, risk_score: 0, verdict: "CLEAN", findings: [], offline_fallback: true };
  }

  const host = (parsed.hostname || "").toLowerCase();
  const findings = [];
  let score = 0;

  if (host.includes("xn--") || /[^\x00-\x7F]/.test(host)) {
    score += 40;
    findings.push({
      severity: "CRITICAL",
      title: "IDN / Punycode Homograph Domain",
      detail: `Hostname '${host}' contains Punycode or non-ASCII characters.`
    });
  }

  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) {
    score += 28;
    findings.push({
      severity: "HIGH",
      title: "Direct IP-Literal Host",
      detail: `URL routes directly to IP address '${host}'.`
    });
  }

  const parts = host.split(".");
  const regDomain = parts.length >= 2 ? parts.slice(-2).join(".") : host;
  const regLabel = regDomain.split(".")[0] || "";
  const tld = parts[parts.length - 1] || "";

  let isOfficial = false;
  for (const b of WATCHED_BRANDS) {
    if (b.domains.some((d) => host === d || host.endsWith("." + d))) {
      isOfficial = true;
      break;
    }
  }

  if (!isOfficial) {
    if (SUSPICIOUS_TLDS.has(tld)) {
      score += 18;
      findings.push({
        severity: "MEDIUM",
        title: `High-Abuse TLD (.${tld})`,
        detail: `Domain uses .${tld}, commonly seen in phishing campaigns.`
      });
    }

    for (const b of WATCHED_BRANDS) {
      for (const canon of b.domains) {
        const canonLabel = canon.split(".")[0];
        if (host.includes(canon) || (parts.length > 2 && parts.slice(0, -2).join(".").includes(canonLabel))) {
          score += 42;
          findings.push({
            severity: "CRITICAL",
            title: `${b.name} Subdomain Spoofing`,
            detail: `Watched brand token appears outside official ${canon} domain.`
          });
          break;
        }
        const dist = levenshtein(regLabel, canonLabel);
        if (canonLabel.length >= 4 && dist >= 1 && dist <= 2) {
          score += 30;
          findings.push({
            severity: "HIGH",
            title: `${b.name} Typosquatting`,
            detail: `Domain '${regDomain}' resembles '${canon}' (edit distance ${dist}).`
          });
          break;
        }
      }
    }
  }

  const risk_score = Math.min(100, score);
  let verdict = "CLEAN";
  if (risk_score >= 75) verdict = "CRITICAL";
  else if (risk_score >= 50) verdict = "HIGH RISK";
  else if (risk_score >= 25) verdict = "SUSPICIOUS";

  return { url: rawUrl, risk_score, verdict, findings, offline_fallback: true };
}

async function evaluateUrl(rawUrl, persist = false) {
  if (!rawUrl || (!rawUrl.startsWith("http://") && !rawUrl.startsWith("https://"))) {
    return { url: rawUrl, risk_score: 0, verdict: "CLEAN", findings: [], api_online: false };
  }

  // Do not evaluate local LureLens workbench itself
  if (rawUrl.startsWith(LURELENS_API)) {
    return { url: rawUrl, risk_score: 0, verdict: "CLEAN", findings: [], api_online: true, local_workbench: true };
  }

  try {
    const res = await fetch(`${LURELENS_API}/api/v1/url/analyze`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url: rawUrl, live_check: false, source: "browser_guard", persist })
    });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const data = await res.json();
    return {
      url: rawUrl,
      risk_score: data.risk_score,
      verdict: data.verdict,
      case_id: data.case_id,
      scan_id: data.scan_id,
      findings: data.result?.findings || [],
      api_online: true
    };
  } catch {
    const fb = offlineFallbackAnalyze(rawUrl);
    return { ...fb, api_online: false };
  }
}

function updateBadge(tabId, evaluation) {
  const verdict = evaluation.verdict || "CLEAN";
  let text = "OK";
  let color = "#10B981";
  if (verdict === "CRITICAL") {
    text = "CRIT";
    color = "#EF4444";
  } else if (verdict === "HIGH RISK") {
    text = "HIGH";
    color = "#F59E0B";
  } else if (verdict === "SUSPICIOUS") {
    text = "WARN";
    color = "#38BDF8";
  }
  chrome.action.setBadgeText({ tabId, text }).catch(() => {});
  chrome.action.setBadgeBackgroundColor({ tabId, color }).catch(() => {});
}

async function analyzeTab(tabId, url) {
  if (!url || (!url.startsWith("http://") && !url.startsWith("https://"))) return;
  const evaluation = await evaluateUrl(url, false);
  tabResults.set(tabId, evaluation);
  updateBadge(tabId, evaluation);
  if (evaluation.risk_score >= 50) {
    chrome.tabs.sendMessage(tabId, { type: "LURELENS_PAGE_VERDICT", evaluation }).catch(() => {});
  }
}

chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
  if (changeInfo.status === "complete" && tab.url) {
    void analyzeTab(tabId, tab.url);
  }
});

chrome.tabs.onActivated.addListener(async ({ tabId }) => {
  try {
    const tab = await chrome.tabs.get(tabId);
    if (tab.url) {
      void analyzeTab(tabId, tab.url);
    }
  } catch {
    // ignore closed tab
  }
});

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (msg?.type === "EVALUATE_URL") {
    evaluateUrl(msg.url, Boolean(msg.persist)).then((result) => sendResponse(result));
    return true;
  }

  if (msg?.type === "GET_ACTIVE_TAB_STATUS") {
    chrome.tabs.query({ active: true, currentWindow: true }, async (tabs) => {
      const tab = tabs[0];
      if (!tab) {
        sendResponse({ api_online: false, evaluation: null });
        return;
      }
      let evaluation = tabResults.get(tab.id);
      if (!evaluation && tab.url) {
        evaluation = await evaluateUrl(tab.url, false);
        tabResults.set(tab.id, evaluation);
        updateBadge(tab.id, evaluation);
      }
      let apiOnline = Boolean(evaluation?.api_online);
      if (!apiOnline) {
        try {
          const h = await fetch(`${LURELENS_API}/api/v1/health`);
          apiOnline = h.ok;
        } catch {
          apiOnline = false;
        }
      }
      sendResponse({ api_online: apiOnline, evaluation, url: tab.url || "" });
    });
    return true;
  }

  if (msg?.type === "GET_PAGE_EVALUATION" && sender.tab?.id) {
    const cached = tabResults.get(sender.tab.id);
    if (cached) {
      sendResponse(cached);
    } else if (sender.tab.url) {
      evaluateUrl(sender.tab.url, false).then((res) => {
        tabResults.set(sender.tab.id, res);
        sendResponse(res);
      });
      return true;
    }
  }
  return false;
});
