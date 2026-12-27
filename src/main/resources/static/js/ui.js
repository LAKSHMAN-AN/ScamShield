/**
 * SCAMSHIELD Shared UI Components, XSS-Safe Rendering & Shell Builder
 */
window.UI = (() => {
  const ICONS = {
    dashboard: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="3" width="7" height="7" rx="1.5"/><rect x="14" y="3" width="7" height="7" rx="1.5"/><rect x="3" y="14" width="7" height="7" rx="1.5"/><rect x="14" y="14" width="7" height="7" rx="1.5"/></svg>`,
    link: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71"/><path d="M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71"/></svg>`,
    sms: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M21 15a2 2 0 0 1-2 2H7l-4 4V5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2z"/></svg>`,
    mail: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="2" y="4" width="20" height="16" rx="2"/><path d="m22 7-10 6L2 7"/></svg>`,
    qr: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="3" width="7" height="7"/><rect x="14" y="3" width="7" height="7"/><rect x="3" y="14" width="7" height="7"/><path d="M14 14h3v3h-3zM20 14v3M14 20h7"/></svg>`,
    radar: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="9"/><circle cx="12" cy="12" r="5"/><path d="M12 12l5-5"/></svg>`,
    history: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M3 12a9 9 0 1 0 3-6.7L3 8"/><path d="M3 3v5h5"/><path d="M12 7v5l3 2"/></svg>`,
    report: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><path d="M14 2v6h6M8 13h8M8 17h6"/></svg>`,
    user: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="8" r="4"/><path d="M4 20a8 8 0 0 1 16 0"/></svg>`,
    shield: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 2l8 3v6c0 5.5-3.4 9.5-8 11-4.6-1.5-8-5.5-8-11V5l8-3z"/><path d="m9 12 2 2 4-4"/></svg>`,
    info: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="9"/><path d="M12 16v-4M12 8h.01"/></svg>`,
    logout: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4M16 17l5-5-5-5M21 12H9"/></svg>`,
    download: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4M7 10l5 5 5-5M12 15V3"/></svg>`,
    menu: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M3 6h18M3 12h18M3 18h18"/></svg>`
  };

  function esc(str) {
    if (str === null || str === undefined) return "";
    return String(str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function formatDate(iso) {
    if (!iso) return "—";
    try {
      return new Date(iso).toLocaleString(undefined, {
        year: "numeric", month: "short", day: "numeric",
        hour: "2-digit", minute: "2-digit"
      });
    } catch { return String(iso); }
  }

  function riskBadge(level) {
    const l = (level || "LOW").toUpperCase();
    const label = l === "LOW" ? "LOW RISK" : l === "MEDIUM" ? "MEDIUM RISK" : l === "HIGH" ? "HIGH RISK" : "CRITICAL RISK";
    return `<span class="risk-badge risk-${esc(l)}">${esc(label)}</span>`;
  }

  function riskColor(level) {
    const l = (level || "LOW").toUpperCase();
    if (l === "CRITICAL") return "#ff2e5b";
    if (l === "HIGH") return "#ef4444";
    if (l === "MEDIUM") return "#f59e0b";
    return "#10f4a0";
  }

  function ensureGlobalChrome() {
    if (!document.getElementById("ss-toast-container")) {
      const tc = document.createElement("div");
      tc.id = "ss-toast-container";
      document.body.appendChild(tc);
    }
    if (!document.getElementById("ss-connection-banner")) {
      const b = document.createElement("div");
      b.id = "ss-connection-banner";
      b.innerHTML = `<span class="spinner-border spinner-border-sm text-danger" role="status"></span>
        <span class="banner-msg">Checking server connection…</span>
        <button type="button" class="btn btn-sm btn-outline-light py-0 px-2" id="ss-retry-now">Retry</button>`;
      document.body.appendChild(b);
      b.querySelector("#ss-retry-now").addEventListener("click", () => window.Api.checkHealth());
    }
  }

  function toast(message, type = "info") {
    ensureGlobalChrome();
    const container = document.getElementById("ss-toast-container");
    const el = document.createElement("div");
    el.className = `ss-toast ${type}`;
    el.textContent = message;
    container.appendChild(el);
    setTimeout(() => {
      el.style.opacity = "0";
      el.style.transition = "opacity 0.25s ease";
      setTimeout(() => el.remove(), 260);
    }, 3800);
  }

  /**
   * Plays a seamless 10s classic cinema slideshow (5 photos x 2 seconds each) directly over the
   * LIVE auth background layer. Zero reload, zero Home page flash, zero black flicker — at 10s the
   * title fades away and the Sign In / Get Started card zooms in smoothly over 5 seconds while the
   * final photo remains crisp full-time behind the card!
   */
  function runSeamlessAuthIntro(modeLabel) {
    const params = new URLSearchParams(window.location.search);
    if (params.get("intro") !== "1") return;

    const SLIDES = [
      { src: "/img/auth-slide-1.jpg", pos: "center 32%" },
      { src: "/img/auth-slide-2.jpg", pos: "center 28%" },
      { src: "/img/auth-slide-3.jpg", pos: "center 26%" },
      { src: "/img/auth-slide-4.jpg", pos: "center 26%" },
      { src: "/img/auth-slide-5.jpg", pos: "center 35%" }
    ];
    const SLIDE_MS = 2000;
    const DURATION_MS = SLIDES.length * SLIDE_MS; // 5 x 2s = 10s
    const phrases = [
      "Think Before You Click. Stay One Step Ahead.",
      "Calm Precision. Real-Time Cyber Intelligence.",
      modeLabel === "REGISTER" ? "Opening Your Account Workspace…" : "Opening Your Security Portal…"
    ];

    document.body.classList.add("ss-intro-active");

    // Mount all 5 pre-decoded slide layers inside the existing fixed .ss-auth-bg container
    const bgHost = document.querySelector(".ss-auth-bg");
    const slideEls = [];
    if (bgHost) {
      SLIDES.forEach((slide, i) => {
        const el = document.createElement("div");
        el.className = "ss-auth-slide" + (i === 0 ? " active" : "");
        el.style.backgroundImage = `url('${slide.src}')`;
        el.style.backgroundPosition = slide.pos;
        bgHost.appendChild(el);
        slideEls.push(el);
      });
    }

    const layer = document.createElement("div");
    layer.id = "ss-cinema-layer";
    layer.className = "ss-cinema-layer";
    layer.innerHTML = `
      <div class="ss-cinema-vignette"></div>
      <div class="ss-cinema-frame"></div>
      <div class="ss-cinema-content">
        <div class="ss-cinema-brand">
          <img src="/img/scamshield-logo.svg" alt="SCAMSHIELD">
          <span class="ss-cinema-eyebrow">${modeLabel === "REGISTER" ? "SCAMSHIELD · CREATE ACCOUNT" : "SCAMSHIELD · SIGN IN"}</span>
        </div>
        <h1 class="ss-cinema-title">SCAMSHIELD</h1>
        <div class="ss-cinema-line"></div>
        <p class="ss-cinema-tagline" id="ss-cinema-tagline">${esc(phrases[0])}</p>
        <div class="ss-cinema-footer">
          <div class="d-flex align-items-center">
            <span class="ss-cinema-timer" id="ss-cinema-timer">00:10</span>
            <span class="ss-cinema-dots" id="ss-cinema-dots">
              ${SLIDES.map((_, i) => `<span class="ss-cinema-dot${i === 0 ? " active" : ""}"></span>`).join("")}
            </span>
          </div>
          <button type="button" class="ss-cinema-skip" id="ss-cinema-skip">Enter Now →</button>
        </div>
      </div>
      <div class="ss-cinema-hairline">
        <div class="ss-cinema-hairline-fill" id="ss-cinema-fill"></div>
      </div>`;
    document.body.appendChild(layer);

    const fillEl = layer.querySelector("#ss-cinema-fill");
    const timerEl = layer.querySelector("#ss-cinema-timer");
    const taglineEl = layer.querySelector("#ss-cinema-tagline");
    const dotEls = [...layer.querySelectorAll(".ss-cinema-dot")];

    let activeSlideIdx = 0;
    const setSlide = (idx) => {
      if (idx === activeSlideIdx || idx < 0 || idx >= slideEls.length) return;
      slideEls[activeSlideIdx]?.classList.remove("active");
      slideEls[idx]?.classList.add("active");
      dotEls[activeSlideIdx]?.classList.remove("active");
      dotEls[idx]?.classList.add("active");
      activeSlideIdx = idx;
    };

    let revealed = false;
    const revealForm = () => {
      if (revealed) return;
      revealed = true;
      fillEl.style.width = "100%";
      timerEl.textContent = "00:00";
      // Fade title layer out while keeping the final photo live underneath,
      // and trigger the smooth 5-second GPU zoom-in on the Sign In / Get Started card!
      layer.classList.add("fade-away");
      document.body.classList.remove("ss-intro-active");
      document.body.classList.add("ss-intro-reveal");
      setTimeout(() => layer.remove(), 1200);
      // Clean ?intro=1 from address bar without reloading
      params.delete("intro");
      const cleanUrl = window.location.pathname + (params.toString() ? "?" + params.toString() : "");
      window.history.replaceState({}, "", cleanUrl);
    };

    layer.querySelector("#ss-cinema-skip").addEventListener("click", revealForm);
    setTimeout(() => taglineEl.classList.add("visible"), 1400);

    let lastPhraseIdx = 0;
    const start = performance.now();
    function tick(now) {
      if (revealed) return;
      const elapsed = now - start;
      const ratio = Math.min(1, elapsed / DURATION_MS);
      const remSec = Math.max(0, Math.ceil((DURATION_MS - elapsed) / 1000));
      fillEl.style.width = `${(ratio * 100).toFixed(2)}%`;
      timerEl.textContent = `00:${String(remSec).padStart(2, "0")}`;

      const slideIdx = Math.min(SLIDES.length - 1, Math.floor(elapsed / SLIDE_MS));
      setSlide(slideIdx);

      const idx = elapsed < 4000 ? 0 : elapsed < 7600 ? 1 : 2;
      if (idx !== lastPhraseIdx) {
        lastPhraseIdx = idx;
        taglineEl.classList.remove("visible");
        setTimeout(() => {
          taglineEl.textContent = phrases[idx];
          taglineEl.classList.add("visible");
        }, 300);
      }

      if (ratio >= 1) {
        revealForm();
      } else {
        requestAnimationFrame(tick);
      }
    }
    requestAnimationFrame(tick);
  }

  function bindPortalTransitionLinks() {
    if (document.body.dataset.ssPortalBound) return;
    document.body.dataset.ssPortalBound = "1";
    document.addEventListener("click", (e) => {
      const link = e.target.closest("a[href]");
      if (!link) return;
      if (e.metaKey || e.ctrlKey || e.shiftKey || e.altKey || link.target === "_blank") return;
      const href = link.getAttribute("href") || "";
      const path = href.split("?")[0];
      const current = window.location.pathname;
      if ((path === "/login" || path === "/register") && current !== "/login" && current !== "/register") {
        e.preventDefault();
        const sep = href.includes("?") ? "&" : "?";
        window.location.href = `${href}${sep}intro=1`;
      }
    });
  }

  function renderPublicNavbar(activePath) {
    ensureGlobalChrome();
    bindPortalTransitionLinks();
    const host = document.getElementById("ss-navbar-slot");
    if (!host) return;
    const loggedIn = window.Auth.isAuthenticated();
    host.innerHTML = `
      <nav class="navbar navbar-expand-lg ss-navbar px-3 px-lg-4">
        <div class="container-fluid max-w-1440">
          <a href="/" class="ss-brand">
            <img src="/img/scamshield-logo.svg" alt="SCAMSHIELD">
            <span>SCAMSHIELD<span class="ss-brand-sub">CYBER DEFENSE SOC</span></span>
          </a>
          <button class="navbar-toggler border-0 text-light" type="button" data-bs-toggle="collapse" data-bs-target="#ssPubNav" aria-label="Toggle navigation">
            <span style="display:inline-flex;width:24px;height:24px;">${ICONS.menu}</span>
          </button>
          <div class="collapse navbar-collapse" id="ssPubNav">
            <div class="navbar-nav mx-auto gap-1 py-2 py-lg-0">
              <a class="ss-nav-link ${activePath === '/' ? 'active' : ''}" href="/">Home</a>
              <a class="ss-nav-link" href="/#capabilities">Capabilities</a>
              <a class="ss-nav-link" href="/#explainer">Threat Explainer</a>
              <a class="ss-nav-link ${activePath === '/about' ? 'active' : ''}" href="/about">Awareness</a>
            </div>
            <div class="d-flex align-items-center gap-2 flex-wrap">
              <span class="ss-status-pill" data-backend-status><span class="dot"></span><span class="status-label">Connecting…</span></span>
              ${loggedIn
                ? `<a href="/dashboard" class="btn btn-ss-primary btn-sm px-3">Open SOC Dashboard</a>`
                : `<a href="/login" class="btn btn-ss-outline btn-sm px-3">Sign In</a>
                   <a href="/register" class="btn btn-ss-primary btn-sm px-3">Get Started</a>`}
            </div>
          </div>
        </div>
      </nav>`;
    window.Api.startHealthMonitor();
  }

  function renderAppShell(activeKey, pageTitle, pageSubtitle) {
    ensureGlobalChrome();
    const user = window.Auth.getUser() || { fullName: "User", email: "", role: "ROLE_USER" };
    const isAdmin = user.role === "ROLE_ADMIN";
    const slot = document.getElementById("ss-sidebar-slot");
    const topSlot = document.getElementById("ss-topbar-slot");

    const link = (key, href, label, icon) =>
      `<a href="${href}" class="ss-side-link ${activeKey === key ? "active" : ""}">${ICONS[icon]}<span>${label}</span></a>`;

    if (slot) {
      slot.innerHTML = `
        <div class="ss-backdrop" id="ss-sidebar-backdrop"></div>
        <aside class="ss-sidebar" id="ss-sidebar">
          <div class="ss-sidebar-header">
            <a href="/dashboard" class="ss-brand">
              <img src="/img/scamshield-logo.svg" alt="SCAMSHIELD">
              <span>SCAMSHIELD<span class="ss-brand-sub">SOC PLATFORM</span></span>
            </a>
          </div>
          <nav class="ss-sidebar-nav">
            <div class="ss-nav-section">Overview</div>
            ${link("dashboard", "/dashboard", "SOC Dashboard", "dashboard")}
            ${link("threat-intel", "/threat-intel", "Threat Intel Center", "radar")}

            <div class="ss-nav-section">Scanners</div>
            ${link("url-scanner", "/url-scanner", "URL Threat Scanner", "link")}
            ${link("sms-detector", "/sms-detector", "SMS Scam Detector", "sms")}
            ${link("email-detector", "/email-detector", "Email Phishing Detector", "mail")}
            ${link("qr-scanner", "/qr-scanner", "QR Security Scanner", "qr")}

            <div class="ss-nav-section">Records &amp; Learning</div>
            ${link("history", "/history", "Scan History", "history")}
            ${link("reports", "/reports", "Security Reports", "report")}
            ${link("about", "/about", "Awareness Guide", "info")}

            <div class="ss-nav-section">Account</div>
            ${link("profile", "/profile", "User Profile", "user")}
            ${isAdmin ? link("admin", "/admin", "Admin Control Center", "shield") : ""}
          </nav>
          <div class="ss-sidebar-footer">
            <div class="d-flex align-items-center justify-content-between mb-2">
              <div class="text-truncate me-2">
                <div class="fw-semibold small text-truncate">${esc(user.fullName)}</div>
                <div class="text-dim-ss" style="font-size:0.72rem;">${esc(isAdmin ? "ADMINISTRATOR" : "STANDARD USER")}</div>
              </div>
              <button class="btn btn-sm btn-ss-outline py-1 px-2" id="ss-logout-btn" title="Sign Out">
                <span style="width:15px;height:15px;display:inline-flex;">${ICONS.logout}</span>
              </button>
            </div>
          </div>
        </aside>`;
      slot.querySelector("#ss-logout-btn").addEventListener("click", () => window.Auth.logout());
      const backdrop = slot.querySelector("#ss-sidebar-backdrop");
      const sidebar = slot.querySelector("#ss-sidebar");
      backdrop.addEventListener("click", () => {
        sidebar.classList.remove("open");
        backdrop.classList.remove("open");
      });
    }

    if (topSlot) {
      topSlot.innerHTML = `
        <header class="ss-topbar">
          <div class="d-flex align-items-center gap-3 min-w-0">
            <button class="btn btn-sm btn-ss-outline d-lg-none py-1 px-2" id="ss-mobile-menu" aria-label="Open menu">
              <span style="width:18px;height:18px;display:inline-flex;">${ICONS.menu}</span>
            </button>
            <div class="min-w-0">
              <h1 class="h5 mb-0 fw-bold text-truncate">${esc(pageTitle)}</h1>
              <div class="text-dim-ss small text-truncate d-none d-sm-block">${esc(pageSubtitle || "")}</div>
            </div>
          </div>
          <div class="d-flex align-items-center gap-2 flex-shrink-0">
            <span class="ss-status-pill" data-backend-status><span class="dot"></span><span class="status-label">Connecting…</span></span>
          </div>
        </header>`;
      const mobileBtn = topSlot.querySelector("#ss-mobile-menu");
      if (mobileBtn) {
        mobileBtn.addEventListener("click", () => {
          document.getElementById("ss-sidebar")?.classList.toggle("open");
          document.getElementById("ss-sidebar-backdrop")?.classList.toggle("open");
        });
      }
    }

    window.Api.startHealthMonitor();
  }

  async function downloadPdf(scanId, scanRef) {
    try {
      toast("Generating branded PDF report…", "info");
      const res = await window.Api.downloadRaw(`/reports/scan/${scanId}/pdf`);
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `SCAMSHIELD-${scanRef || scanId}.pdf`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
      toast("PDF security report downloaded.", "success");
    } catch (err) {
      toast(err.message || "Failed to download PDF report.", "error");
    }
  }

  function highlightKeywords(text, keywords) {
    if (!text) return "";
    let safe = esc(text);
    if (!Array.isArray(keywords) || keywords.length === 0) return safe;
    const sorted = [...new Set(keywords.filter(Boolean).map(String))].sort((a, b) => b.length - a.length);
    sorted.forEach(kw => {
      const escapedKw = esc(kw).replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
      if (escapedKw.length >= 2) {
        safe = safe.replace(new RegExp(`(${escapedKw})`, "gi"), `<mark class="kw-hit">$1</mark>`);
      }
    });
    return safe;
  }

  /**
   * Reusable full Scan Result + "WHY IS THIS DANGEROUS?" renderer
   * Used by URL Scanner, SMS Detector, Email Detector, QR Scanner, and History Detail modal.
   */
  function renderScanResult(container, scan, options = {}) {
    if (!container || !scan) return;
    const level = (scan.riskLevel || "LOW").toUpperCase();
    const color = riskColor(level);
    const indicators = Array.isArray(scan.indicators) ? scan.indicators : [];
    const exp = scan.explainer || {};
    const radius = 50;
    const circumference = 2 * Math.PI * radius;
    const offset = circumference - (Math.max(0, Math.min(100, scan.riskScore)) / 100) * circumference;

    const intelBadgeClass = scan.externalIntelStatus === "MALICIOUS" ? "risk-CRITICAL"
      : scan.externalIntelStatus === "SUSPICIOUS" ? "risk-MEDIUM"
      : scan.externalIntelStatus === "CLEAN" ? "risk-LOW" : "type-pill";

    const indRows = indicators.length === 0
      ? `<div class="p-3 text-muted-ss small">No major heuristic rules were triggered. Remember: a low score cannot guarantee 100% safety—always verify context before sharing sensitive info.</div>`
      : indicators.map(i => `
          <div class="ss-card-inner p-3 mb-2">
            <div class="d-flex flex-wrap justify-content-between align-items-center gap-2 mb-1">
              <div class="fw-semibold">${esc(i.title)} <span class="mono text-dim-ss small ms-1">${esc(i.ruleCode)}</span></div>
              <div class="d-flex align-items-center gap-2">
                ${riskBadge(i.severity)}
                <span class="badge bg-dark border border-secondary mono">+${esc(i.scoreImpact)} pts</span>
              </div>
            </div>
            ${i.matchedValue ? `<div class="small mono text-cyan mb-1 text-break">Matched: ${esc(i.matchedValue)}</div>` : ""}
            <div class="small text-muted-ss">${esc(i.explanation)}</div>
          </div>`).join("");

    const smsHighlightBlock = options.highlightSmsKeywords && scan.metadata?.suspiciousKeywords?.length
      ? `<div class="ss-card-inner p-3 mb-3">
           <div class="ss-explainer-title mb-2">Analyzed Message With Highlighted Triggers</div>
           <div class="small lh-lg">${highlightKeywords(scan.targetContent, scan.metadata.suspiciousKeywords)}</div>
         </div>`
      : "";

    const emailUrlsBlock = scan.metadata?.analyzedUrls?.length
      ? `<div class="ss-card-inner p-3 mb-3">
           <div class="ss-explainer-title mb-2">Safely Extracted URLs (Never Visited)</div>
           <div class="table-responsive">
             <table class="table ss-table table-sm">
               <thead><tr><th>Defanged URL</th><th>Domain</th><th>Score</th><th>Verdict</th></tr></thead>
               <tbody>
                 ${scan.metadata.analyzedUrls.map(u => `
                   <tr>
                     <td class="mono small text-break">${esc(u.urlDefanged)}</td>
                     <td class="mono small">${esc(u.domain)}</td>
                     <td class="tabular fw-bold">${esc(u.riskScore)}/100</td>
                     <td>${riskBadge(u.riskLevel)}</td>
                   </tr>`).join("")}
               </tbody>
             </table>
           </div>
         </div>`
      : "";

    container.innerHTML = `
      <div class="ss-card p-4 fade-in">
        <div class="d-flex flex-wrap justify-content-between align-items-start gap-3 mb-4">
          <div class="d-flex align-items-center gap-4 flex-wrap">
            <div class="ss-score-wrap">
              <svg class="ss-score-ring" viewBox="0 0 118 118">
                <circle cx="59" cy="59" r="${radius}" fill="none" stroke="rgba(255,255,255,0.09)" stroke-width="10"/>
                <circle cx="59" cy="59" r="${radius}" fill="none" stroke="${color}" stroke-width="10"
                        stroke-linecap="round" stroke-dasharray="${circumference}" stroke-dashoffset="${offset}"
                        style="transition: stroke-dashoffset 0.7s ease;"/>
              </svg>
              <div class="ss-score-num">
                <div class="fw-bold tabular" style="font-size:1.75rem;color:${color};line-height:1;">${esc(scan.riskScore)}</div>
                <div class="text-dim-ss" style="font-size:0.68rem;">/ 100</div>
              </div>
            </div>
            <div>
              <div class="d-flex align-items-center gap-2 flex-wrap mb-2">
                <span class="type-pill">${esc(scan.scanType)} SCAN</span>
                ${riskBadge(level)}
                <span class="mono small text-dim-ss">${esc(scan.scanReference)}</span>
              </div>
              <h3 class="h5 fw-bold mb-1">${esc(scan.threatCategory)}</h3>
              <p class="small text-muted-ss mb-0" style="max-width:600px;">${esc(scan.summaryExplanation)}</p>
            </div>
          </div>
          <div class="d-flex gap-2">
            <button type="button" class="btn btn-ss-primary btn-sm d-inline-flex align-items-center gap-2" data-download-pdf="${esc(scan.id)}" data-scan-ref="${esc(scan.scanReference)}">
              <span style="width:15px;height:15px;display:inline-flex;">${ICONS.download}</span>
              <span>Download PDF Report</span>
            </button>
          </div>
        </div>

        <div class="row g-3 mb-3">
          <div class="col-md-6">
            <div class="ss-card-inner p-3 h-100">
              <div class="ss-explainer-title">Analyzed Target / Destination</div>
              <div class="mono small text-break">${esc(scan.extractedPayload || scan.targetPreview)}</div>
              ${scan.extractedDomain ? `<div class="small text-dim-ss mt-1">Host / Domain: <span class="text-light mono">${esc(scan.extractedDomain)}</span></div>` : ""}
            </div>
          </div>
          <div class="col-md-6">
            <div class="ss-card-inner p-3 h-100">
              <div class="ss-explainer-title">Detection Engine &amp; External Intelligence</div>
              <div class="d-flex align-items-center gap-2 flex-wrap mb-1">
                <span class="small fw-semibold">${esc(scan.detectionSource)}</span>
                <span class="risk-badge ${intelBadgeClass}">${esc(scan.externalIntelStatus)}</span>
              </div>
              <div class="small text-muted-ss">${esc(scan.externalIntelSummary)}</div>
            </div>
          </div>
        </div>

        ${smsHighlightBlock}
        ${emailUrlsBlock}

        <div class="p-3 rounded-3 mb-4" style="background:rgba(12,24,48,0.85);border-left:4px solid ${color};">
          <div class="small fw-bold text-uppercase mb-1" style="color:${color};letter-spacing:0.06em;">Recommended Action</div>
          <div class="small">${esc(scan.recommendedAction)}</div>
        </div>

        <div class="ss-explainer mb-4">
          <div class="d-flex align-items-center gap-2 mb-3">
            <span style="color:var(--ss-cyan);width:20px;height:20px;display:inline-flex;">${ICONS.shield}</span>
            <h4 class="h6 fw-bold mb-0 text-uppercase" style="letter-spacing:0.08em;">Why Is This Dangerous? <span class="text-muted-ss fw-normal text-none">— Beginner-Friendly Explainer</span></h4>
          </div>
          <div class="row g-3">
            <div class="col-md-6"><div class="ss-explainer-item"><div class="ss-explainer-title">1. What Was Detected?</div><div class="small">${esc(exp.whatDetected)}</div></div></div>
            <div class="col-md-6"><div class="ss-explainer-item"><div class="ss-explainer-title">2. Why Is It Dangerous?</div><div class="small">${esc(exp.whyDangerous)}</div></div></div>
            <div class="col-md-6"><div class="ss-explainer-item"><div class="ss-explainer-title">3. How Could You Be Affected?</div><div class="small">${esc(exp.howUserAffected)}</div></div></div>
            <div class="col-md-6"><div class="ss-explainer-item"><div class="ss-explainer-title">4. What Should You Do Now?</div><div class="small">${esc(exp.whatToDo)}</div></div></div>
            <div class="col-12"><div class="ss-explainer-item"><div class="ss-explainer-title">5. How Can You Avoid This Scam In The Future?</div><div class="small">${esc(exp.howToAvoid)}</div></div></div>
          </div>
        </div>

        <div>
          <h4 class="h6 fw-bold mb-2 text-uppercase" style="letter-spacing:0.07em;">Triggered Security Indicators (${indicators.length})</h4>
          ${indRows}
        </div>

        <div class="mt-3 pt-3 border-top border-secondary border-opacity-25 text-dim-ss" style="font-size:0.76rem;">
          <strong>Transparency Note:</strong> ${esc(scan.scoreDisclaimer || "Heuristic risk scores are rule-based assessments, not statistical probabilities or complete safety guarantees.")}
        </div>
      </div>`;

    container.querySelector("[data-download-pdf]")?.addEventListener("click", (e) => {
      const btn = e.currentTarget;
      downloadPdf(btn.dataset.downloadPdf, btn.dataset.scanRef);
    });
  }

  return { esc, formatDate, riskBadge, riskColor, toast, runSeamlessAuthIntro, renderPublicNavbar, renderAppShell, renderScanResult, downloadPdf, highlightKeywords, ICONS };
})();
