
function setFlag(el, value) {
    el.className = "sec-flag";
    if (value === true) {
        el.textContent = "Yes";
        el.classList.add("sec-ok");
    } else if (value === false) {
        el.textContent = "No";
        el.classList.add("sec-bad");
    } else {
        el.textContent = "–";
    }
}

function isValidDomainOrIp(input) {
  const s = input.trim();

  // allow http(s)://example.com too
  let host = s;
  try {
    if (s.startsWith("http://") || s.startsWith("https://")) {
      host = new URL(s).hostname;
    }
  } catch (_) {
    return false;
  }

  // IP v4
  const ipv4 = /^(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}$/;
  if (ipv4.test(host)) return true;

  // domain (has at least one dot, valid labels, TLD >=2)
  const domain = /^(?=.{1,253}$)(?!-)(?:[a-zA-Z0-9-]{1,63}\.)+[a-zA-Z]{2,63}$/;
  return domain.test(host);
}

async function analyze() {
    const domainInput = document.getElementById("domainInput");
    const statusEl = document.getElementById("status");
    const btn = document.getElementById("analyzeBtn");
    const loader = document.getElementById("loader");

    const dnsEl = document.getElementById("dnsOutput");
    const whoisEl = document.getElementById("whoisOutput");
    const httpEl = document.getElementById("httpOutput");
    const portListEl = document.getElementById("portList");
    const rawEl = document.getElementById("rawOutput");
    
    const riskBadgeEl = document.getElementById("riskBadge");
    const riskValueEl = document.getElementById("riskValue");
    const riskReasonsEl = document.getElementById("riskReasons");

    // AI elements
    const aiSummaryEl = document.getElementById("aiSummary");
    const aiRisksEl = document.getElementById("aiRisks");
    const aiRecommendationsEl = document.getElementById("aiRecommendations");
    const aiRawEl = document.getElementById("aiRaw");

    // Security headers elements
    const secHstsEl = document.getElementById("secHsts");
    const secCspEl = document.getElementById("secCsp");
    const secXfoEl = document.getElementById("secXfo");
    const secXctoEl = document.getElementById("secXcto");
    const secRefEl = document.getElementById("secRef");
    const secPermEl = document.getElementById("secPerm");
    const secMissingEl = document.getElementById("secMissing");


    // take analyzr report for tech  reports
    const tsCdnEl = document.getElementById("tsCdn");
    const tsWafEl = document.getElementById("tsWaf");
    const tsServerEl = document.getElementById("tsServer");
    const tsCmsEl = document.getElementById("tsCms");
    const tsFeEl = document.getElementById("tsFe");
    const tsBeEl = document.getElementById("tsBe");
    const tsConfEl = document.getElementById("tsConf");
    const tsEvidenceEl = document.getElementById("tsEvidence");

    const target = domainInput.value.trim();

    //check the address
    if (!isValidDomainOrIp(target)) {
    statusEl.textContent = "Please enter a valid domain like example.com (or an IP).";
    statusEl.className = "status error";
    return;
    }

    // OWASP elements
    const owaspListEl = document.getElementById("owaspList");

    

    statusEl.textContent = "Loading illustrative sample…";
    statusEl.className = "status";
    btn.disabled = true;
    loader.style.display = "inline-block";

    try {
        const response = await fetch("./sample-report.json");

        if (!response.ok) {
            statusEl.textContent = "API returned an error: " + response.status;
            statusEl.className = "status error";
            return;
        }

        const data = await response.json();

        // Raw JSON
        rawEl.textContent = JSON.stringify(data, null, 2);


        // ----- OWASP panel -----
        owaspListEl.innerHTML = "";

        if (data.owasp && data.owasp.findings && data.owasp.findings.length > 0) {
        data.owasp.findings.forEach((item) => {
            const li = document.createElement("li");
            li.style.marginBottom = "10px";

            const evidenceText =
            (item.evidence && item.evidence.length > 0)
                ? item.evidence.join(", ")
                : "No evidence";

            const recText = item.recommendation || "No recommendation";

            // 🔹 defaults (چون backend فعلاً اینا رو نمی‌فرسته)
            const type = "POTENTIAL";
            const sev  = (item.severity || "medium").toLowerCase();
            const conf = sev;

            // 🔹 badge classes
            const typeClass = "pill-potential";

            let confClass = "pill-conf-med";
            if (conf === "high") confClass = "pill-conf-high";
            if (conf === "low")  confClass = "pill-conf-low";

            li.innerHTML = `
            <strong>${item.id}: ${item.name}</strong>
            <span class="owasp-pill ${typeClass}">${type}</span>
            <span class="owasp-pill ${confClass}">CONF: ${conf.toUpperCase()}</span>
            <span class="hint">(${sev})</span><br/>
            <small><b>Evidence:</b> ${evidenceText}</small><br/>
            <small><b>Recommendation:</b> ${recText}</small>
            `;

            owaspListEl.appendChild(li);
        });
        } else {
        owaspListEl.innerHTML = "<li>No OWASP mappings available.</li>";
        }

        // DNS / WHOIS / HTTP
        dnsEl.textContent = data.dns
            ? JSON.stringify(data.dns, null, 2)
            : "No DNS data.";

        whoisEl.textContent = data.whois
            ? JSON.stringify(data.whois, null, 2)
            : "No WHOIS data.";

        
        httpEl.textContent = data.http
            ? JSON.stringify(data.http, null, 2)
            : "No HTTP data.";

        // ----- Port Scan panel -----
        portListEl.innerHTML = ""; // clear previous results

        if (data.port_scan && data.port_scan.ports && data.port_scan.ports.length > 0) {
            data.port_scan.ports.forEach((p) => {
                const li = document.createElement("li");

                if (p.is_open) {
                    li.innerHTML = `<span class="port-open">${p.port} (${p.service || "unknown"}) → OPEN</span>`;
                } else {
                    li.innerHTML = `<span class="port-closed">${p.port} (${p.service || "unknown"}) → CLOSED</span>`;
                }

                portListEl.appendChild(li);
            });
        } else {
            portListEl.innerHTML = "<li>No port scan data.</li>";
        }
        // HTTP security headers panel
        if (data.http && data.http.security) {
            const sec = data.http.security;

            setFlag(secHstsEl, sec.has_hsts);
            setFlag(secCspEl, sec.has_csp);
            setFlag(secXfoEl, sec.has_x_frame_options);
            setFlag(secXctoEl, sec.has_x_content_type_options);
            setFlag(secRefEl, sec.has_referrer_policy);
            setFlag(secPermEl, sec.has_permissions_policy);

            if (sec.missing_headers && sec.missing_headers.length > 0) {
                secMissingEl.textContent =
                    "Missing headers: " + sec.missing_headers.join(", ");
            } else {
                secMissingEl.textContent = "All key security headers are present.";
            }
        } else {
            setFlag(secHstsEl, null);
            setFlag(secCspEl, null);
            setFlag(secXfoEl, null);
            setFlag(secXctoEl, null);
            setFlag(secRefEl, null);
            setFlag(secPermEl, null);
            secMissingEl.textContent = "No security header data available.";
        }

        // AI report
        if (data.ai_report) {
            aiSummaryEl.textContent = data.ai_report.summary || "No AI summary.";

            aiRisksEl.innerHTML = "";
            if (data.ai_report.risks && data.ai_report.risks.length > 0) {
                data.ai_report.risks.forEach((r) => {
                    const li = document.createElement("li");
                    li.textContent = r;
                    aiRisksEl.appendChild(li);
                });
            } else {
                const li = document.createElement("li");
                li.textContent = "No specific risks listed.";
                aiRisksEl.appendChild(li);
            }

            aiRecommendationsEl.innerHTML = "";
            if (data.ai_report.recommendations && data.ai_report.recommendations.length > 0) {
                data.ai_report.recommendations.forEach((r) => {
                    const li = document.createElement("li");
                    li.textContent = r;
                    aiRecommendationsEl.appendChild(li);
                });
            } else {
                const li = document.createElement("li");
                li.textContent = "No recommendations provided.";
                aiRecommendationsEl.appendChild(li);
            }

            aiRawEl.textContent = data.ai_report.raw_response || "No raw AI response.";
        } else {
            aiSummaryEl.textContent = "No AI report available.";
            aiRisksEl.innerHTML = "<li>–</li>";
            aiRecommendationsEl.innerHTML = "<li>–</li>";
            aiRawEl.textContent = "–";
        }


        // ----- Risk Score panel -----
        riskReasonsEl.innerHTML = "";

        if (data.risk_score) {
            const level = data.risk_score.level;
            const score = data.risk_score.score;

            riskBadgeEl.className = "risk-badge";
            if (level === "LOW") riskBadgeEl.classList.add("risk-low");
            if (level === "MEDIUM") riskBadgeEl.classList.add("risk-medium");
            if (level === "HIGH") riskBadgeEl.classList.add("risk-high");

            riskBadgeEl.textContent = level;
            riskValueEl.textContent = ` (${score}/100)`;

            if (data.risk_score.reasons && data.risk_score.reasons.length > 0) {
                data.risk_score.reasons.forEach((r) => {
                    const li = document.createElement("li");
                    li.textContent = r;
                    riskReasonsEl.appendChild(li);
                });
            } else {
                riskReasonsEl.innerHTML = "<li>No reasons provided.</li>";
            }
        } else {
            riskBadgeEl.className = "risk-badge";
            riskBadgeEl.textContent = "–";
            riskValueEl.textContent = "";
            riskReasonsEl.innerHTML = "<li>No risk score available.</li>";
        }


        // ----- Tech Stack panel -----
        tsEvidenceEl.innerHTML = "";

        if (data.tech_stack) {
        const ts = data.tech_stack;

        tsCdnEl.textContent = ts.cdn || "–";
        tsWafEl.textContent = (ts.waf_detected === true) ? "Yes" : "No";
        tsServerEl.textContent = ts.web_server || "–";
        tsCmsEl.textContent = ts.cms || "–";
        tsFeEl.textContent = ts.frontend_framework || "–";
        tsBeEl.textContent = ts.backend_hint || "–";
        tsConfEl.textContent = ts.confidence || "–";

        if (ts.evidence && ts.evidence.length > 0) {
            ts.evidence.forEach((e) => {
            const li = document.createElement("li");
            li.textContent = e;
            tsEvidenceEl.appendChild(li);
            });
        } else {
            tsEvidenceEl.innerHTML = "<li>No evidence provided.</li>";
        }
        } else {
        tsCdnEl.textContent = "–";
        tsWafEl.textContent = "–";
        tsServerEl.textContent = "–";
        tsCmsEl.textContent = "–";
        tsFeEl.textContent = "–";
        tsBeEl.textContent = "–";
        tsConfEl.textContent = "–";
        tsEvidenceEl.innerHTML = "<li>–</li>";
        }

        
        statusEl.textContent = "Illustrative sample loaded — no live scan or AI request was performed.";
        statusEl.className = "status ok";
    } catch (err) {
        console.error(err);
        statusEl.textContent = "Unable to load the illustrative sample.";
        statusEl.className = "status error";
    } finally {
        btn.disabled = false;
        loader.style.display = "none";
    }
}


// ----- Smooth scroll + bindings -----
window.addEventListener("DOMContentLoaded", () => {
  // Analyze button
  const analyzeBtn = document.getElementById("analyzeBtn");
  if (analyzeBtn) analyzeBtn.addEventListener("click", analyze);

  // Enter key in input
  const domainInput = document.getElementById("domainInput");
  if (domainInput) {
    domainInput.addEventListener("keydown", (e) => {
      if (e.key === "Enter") analyze();
    });
  }

  // Smooth scroll controls
  const hero = document.getElementById("hero");
  const analyzer = document.getElementById("analyzer");

  const go1 = document.getElementById("goAnalyzer");
  const go2 = document.getElementById("goAnalyzer2");
  const back = document.getElementById("backToTop");

  function scrollToEl(el) {
    if (!el) return;
    el.scrollIntoView({ behavior: "smooth", block: "start" });
  }

  if (go1) go1.addEventListener("click", () => scrollToEl(analyzer));
  if (go2) go2.addEventListener("click", () => scrollToEl(analyzer));
  if (back) back.addEventListener("click", () => scrollToEl(hero));
});
