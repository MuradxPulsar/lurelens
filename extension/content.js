(() => {
  const BANNER_HOST_ID = "lurelens-caspcore-banner-host";
  const MODAL_HOST_ID = "lurelens-caspcore-modal-host";

  function hasCredentialForm() {
    return Boolean(
      document.querySelector(
        'input[type="password"], input[name*="otp" i], input[name*="cvv" i], input[autocomplete="one-time-code"]'
      )
    );
  }

  function renderTopBanner(evaluation) {
    if (!evaluation || evaluation.risk_score < 50) return;
    if (document.getElementById(BANNER_HOST_ID)) return;

    const host = document.createElement("div");
    host.id = BANNER_HOST_ID;
    host.style.cssText = "position:fixed;top:0;left:0;right:0;z-index:2147483647;";
    const shadow = host.attachShadow({ mode: "closed" });

    const isCritical = evaluation.verdict === "CRITICAL";
    const accent = isCritical ? "#EF4444" : "#F59E0B";
    const credPresent = hasCredentialForm();

    const style = document.createElement("style");
    style.textContent = `
      .bar {
        display:flex; align-items:center; justify-content:space-between; gap:12px;
        background:#070A0F; color:#F1F5F9; border-bottom:2px solid ${accent};
        padding:10px 16px; font-family:Inter,system-ui,sans-serif; font-size:12px;
        box-shadow:0 6px 24px rgba(0,0,0,0.6);
      }
      .badge {
        background:${accent}22; color:${accent}; border:1px solid ${accent}88;
        padding:2px 8px; font-family:monospace; font-weight:700; font-size:11px; border-radius:3px;
      }
      .btn {
        background:#0D121B; color:#E2E8F0; border:1px solid #1E293B;
        padding:4px 10px; font-size:11px; border-radius:3px; cursor:pointer;
      }
      .btn:hover { border-color:#38BDF8; color:#FFFFFF; }
    `;

    const bar = document.createElement("div");
    bar.className = "bar";

    const left = document.createElement("div");
    left.style.cssText = "display:flex;align-items:center;gap:10px;flex-wrap:wrap;";

    const badge = document.createElement("span");
    badge.className = "badge";
    badge.textContent = `LURELENS ${evaluation.verdict} (${evaluation.risk_score}/100)`;

    const msg = document.createElement("span");
    const topFinding = evaluation.findings?.[0]?.title || "Suspicious domain telemetry";
    msg.textContent = credPresent
      ? `Credential / OTP harvesting risk detected on untrusted domain: ${topFinding}`
      : `Pre-click warning: ${topFinding}`;

    left.appendChild(badge);
    left.appendChild(msg);

    const dismissBtn = document.createElement("button");
    dismissBtn.className = "btn";
    dismissBtn.textContent = "Dismiss";
    dismissBtn.addEventListener("click", () => host.remove());

    bar.appendChild(left);
    bar.appendChild(dismissBtn);
    shadow.appendChild(style);
    shadow.appendChild(bar);
    document.documentElement.appendChild(host);
  }

  function showPreClickModal(targetUrl, evaluation) {
    const existing = document.getElementById(MODAL_HOST_ID);
    if (existing) existing.remove();

    const host = document.createElement("div");
    host.id = MODAL_HOST_ID;
    host.style.cssText = "position:fixed;inset:0;z-index:2147483647;";
    const shadow = host.attachShadow({ mode: "closed" });

    const style = document.createElement("style");
    style.textContent = `
      .backdrop {
        position:fixed; inset:0; background:rgba(7,10,15,0.82);
        display:flex; align-items:center; justify-content:center; padding:16px;
        font-family:Inter,system-ui,sans-serif;
      }
      .card {
        width:100%; max-width:480px; background:#0D121B; color:#F1F5F9;
        border:1px solid #EF4444; border-radius:6px; padding:18px;
      }
      .title { font-size:14px; font-weight:700; color:#EF4444; margin:0 0 8px 0; }
      .url {
        background:#070A0F; border:1px solid #1E293B; padding:8px; border-radius:4px;
        font-family:monospace; font-size:11px; color:#38BDF8; word-break:break-all; margin:8px 0;
      }
      .desc { font-size:12px; color:#CBD5E1; line-height:1.5; margin:8px 0 14px 0; }
      .actions { display:flex; justify-content:flex-end; gap:8px; }
      .btn-safe {
        background:#2563EB; color:#FFFFFF; border:none; padding:7px 14px;
        border-radius:4px; font-size:12px; font-weight:600; cursor:pointer;
      }
      .btn-proceed {
        background:#070A0F; color:#94A3B8; border:1px solid #1E293B; padding:7px 12px;
        border-radius:4px; font-size:12px; cursor:pointer;
      }
    `;

    const backdrop = document.createElement("div");
    backdrop.className = "backdrop";
    const card = document.createElement("div");
    card.className = "card";

    const title = document.createElement("h2");
    title.className = "title";
    title.textContent = `CASPCORE LURELENS PRE-CLICK INTERCEPT — ${evaluation.verdict} (${evaluation.risk_score}/100)`;

    const urlBox = document.createElement("div");
    urlBox.className = "url";
    urlBox.textContent = targetUrl;

    const desc = document.createElement("p");
    desc.className = "desc";
    desc.textContent =
      evaluation.findings?.[0]?.detail ||
      "Destination exhibits homograph, typosquatting, or credential phishing indicators.";

    const actions = document.createElement("div");
    actions.className = "actions";

    const cancelBtn = document.createElement("button");
    cancelBtn.className = "btn-safe";
    cancelBtn.textContent = "Stay Safe (Cancel Navigation)";
    cancelBtn.addEventListener("click", () => host.remove());

    const proceedBtn = document.createElement("button");
    proceedBtn.className = "btn-proceed";
    proceedBtn.textContent = "Proceed Anyway";
    proceedBtn.addEventListener("click", () => {
      host.remove();
      window.location.assign(targetUrl);
    });

    actions.appendChild(proceedBtn);
    actions.appendChild(cancelBtn);
    card.appendChild(title);
    card.appendChild(urlBox);
    card.appendChild(desc);
    card.appendChild(actions);
    backdrop.appendChild(card);
    shadow.appendChild(style);
    shadow.appendChild(backdrop);
    document.documentElement.appendChild(host);
  }

  // Pre-click guard on external anchor clicks
  document.addEventListener(
    "click",
    (event) => {
      const target = event.target instanceof Element ? event.target.closest("a[href]") : null;
      if (!target) return;
      const href = target.getAttribute("href") || "";
      if (!href.startsWith("http://") && !href.startsWith("https://")) return;

      let destHost = "";
      try {
        destHost = new URL(href).hostname;
      } catch {
        return;
      }
      if (destHost === window.location.hostname) return;

      // Quick synchronous heuristic check before intercepting so normal browsing has zero lag
      const needsDeepCheck =
        destHost.includes("xn--") ||
        /[^\x00-\x7F]/.test(destHost) ||
        /\.(xyz|top|icu|cfd|sbs|tk|ml|ga|cf|gq|cyou)$/i.test(destHost) ||
        /kapitalbank|birbank|pashabank|asanimza|microsoftonline|accounts\.google|paypal/i.test(destHost);

      if (!needsDeepCheck) return;

      event.preventDefault();
      event.stopPropagation();

      chrome.runtime.sendMessage({ type: "EVALUATE_URL", url: href, persist: false }, (evaluation) => {
        if (chrome.runtime.lastError || !evaluation || evaluation.risk_score < 50) {
          window.location.assign(href);
          return;
        }
        showPreClickModal(href, evaluation);
      });
    },
    true
  );

  chrome.runtime.onMessage.addListener((msg) => {
    if (msg?.type === "LURELENS_PAGE_VERDICT") {
      renderTopBanner(msg.evaluation);
    }
  });

  chrome.runtime.sendMessage({ type: "GET_PAGE_EVALUATION" }, (evaluation) => {
    if (!chrome.runtime.lastError && evaluation && evaluation.risk_score >= 50) {
      renderTopBanner(evaluation);
    }
  });
})();
