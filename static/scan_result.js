(function () {
    const POLL_INTERVAL_MS = 3000;
    const TERMINAL_STATUSES = ["completed", "error", "timeout", "unavailable"];

    const MALICIOUS_THRESHOLD = 50;
    const SUSPICIOUS_THRESHOLD = 20;

    const PERSISTENCE_REG_RE = /\\(currentversion\\run|currentversion\\runonce|winlogon|services\\|scheduled tasks|image file execution options)/i;
    const DROP_DIR_RE = /\\(appdata\\roaming|appdata\\local\\temp|programdata|users\\public|windows\\temp)\\/i;
    const EXEC_EXT_RE = /\.(exe|dll|bat|cmd|ps1|vbs|js|scr|hta)(\b|$)/i;
    const SANDBOX_NOISE_RE = /c:\\sandbox\\/i;

    function el(tag, className, text) {
        const node = document.createElement(tag);
        if (className) node.className = className;
        if (text !== undefined) node.textContent = text;
        return node;
    }

    // Collapsible sections & copy buttons
    document.querySelectorAll(".section-header").forEach(function (header) {
        header.addEventListener("click", function () {
            header.parentElement.classList.toggle("collapsed");
        });
    });

    document.querySelectorAll(".copy-btn").forEach(function (button) {
        button.addEventListener("click", function (event) {
            event.stopPropagation();
            const value = button.getAttribute("data-copy-value");
            if (!value) return;

            navigator.clipboard.writeText(value).then(function () {
                const original = button.textContent;
                button.textContent = "Copied!";
                button.classList.add("copied");
                setTimeout(function () {
                    button.textContent = original;
                    button.classList.remove("copied");
                }, 1500);
            });
        });
    });

    // Conclusion scoring & live rendering
    const contextEl = document.getElementById("scan-context-data");
    const panelEl = document.getElementById("conclusion-panel");
    const topBadgeEl = document.getElementById("top-risk-badge");
    const conclusionBadgeEl = document.getElementById("conclusion-risk-badge");
    const subtitleEl = document.getElementById("conclusion-subtitle");
    const scoreValueEl = document.getElementById("conclusion-score-value");
    const metricsListEl = document.getElementById("conclusion-metrics");

    let scanState = null;
    if (contextEl && panelEl) {
        try {
            scanState = JSON.parse(contextEl.textContent);
            scanState.dynamicUrlChecked = false;
            scanState.sandboxReport = null;
        } catch (err) {
            scanState = null;
        }
    }

    function scoreToRisk(score) {
        if (score >= MALICIOUS_THRESHOLD) return "MALICIOUS";
        if (score >= SUSPICIOUS_THRESHOLD) return "SUSPICIOUS";
        return "SAFE";
    }

    function evaluateMl(ml, positiveIsMalicious) {
        if (!ml || typeof ml !== "object" || typeof ml.xgboost_probability !== "number") {
            return null;
        }
        const maliciousProb = positiveIsMalicious ? ml.xgboost_probability : (1 - ml.xgboost_probability);
        const points = maliciousProb >= 0.8 ? 20 : maliciousProb >= 0.5 ? 15 : maliciousProb >= 0.2 ? 5 : 0;
        return { points: points, suspicious: maliciousProb >= 0.5 };
    }

    function evaluateVt(vt, allowCleanDeduction) {
        const VT_CLEAN_HARMLESS_MIN = 61;
        const VT_CLEAN_UNDETECTED_MAX = 32;
        if (vt === "Not found in VT") {
            return { verdict: "UNKNOWN", points: 0, detail: "Not found in VirusTotal", tone: "neutral" };
        }
        if (!vt || typeof vt !== "object" || !vt.last_analysis_stats || typeof vt.last_analysis_stats !== "object") {
            return { verdict: null, points: 0, detail: "Not available", tone: "neutral" };
        }
        const stats = vt.last_analysis_stats;
        const malicious = Number(stats.malicious || 0);
        const suspicious = Number(stats.suspicious || 0);
        const harmless = Number(stats.harmless || 0);
        const undetected = Number(stats.undetected || 0);

        if (malicious > 0) {
            return { verdict: "MALICIOUS", points: 0, detail: malicious + " malicious, " + suspicious + " suspicious", tone: "critical", label: "OVERRIDE" };
        }
        if (suspicious > 0) {
            return { verdict: null, points: 15, detail: suspicious + " suspicious, " + harmless + " harmless", tone: "flagged" };
        }
        if (allowCleanDeduction && harmless > VT_CLEAN_HARMLESS_MIN && undetected < VT_CLEAN_UNDETECTED_MAX) {
            return { verdict: null, points: -5, detail: "0 malicious, 0 suspicious (" + harmless + " harmless, " + undetected + " undetected)", tone: "clean", label: "-5" };
        }
        return { verdict: null, points: 0, detail: "0 malicious, 0 suspicious (" + harmless + " harmless, " + undetected + " undetected)", tone: "neutral" };
    }

    function evaluateConclusion() {
        const metrics = [];
        let score = 0;

        function add(name, detail, points, tone, label) {
            score += points;
            metrics.push({
                name: name,
                detail: detail,
                tone: tone || (points > 0 ? "flagged" : "clean"),
                pointsText: label || (points >= 0 ? "+" + points : String(points))
            });
        }

        if (scanState.type === "url") {
            const subtitle = scanState.dynamicUrlChecked
                ? "Definitive result (includes dynamic HTTP check)."
                : "Preliminary result (run dynamic HTTP check above for full verdict).";

            if (scanState.valid === false) {
                add("URL Validation", "Invalid URL format", 0, "flagged", "FLAG");
                return { risk: "SUSPICIOUS", scoreDisplay: "Invalid URL", subtitle: subtitle, metrics: metrics };
            }

            const vt = evaluateVt(scanState.virustotal, true);
            add("VirusTotal", vt.detail, vt.points, vt.tone, vt.label);

            const dnsFailed = scanState.dns_resolved === false;
            add("DNS Resolution", dnsFailed ? "Domain did not resolve" : "Resolved", dnsFailed ? 20 : 0);

            const isHttp = scanState.protocol === "http";
            add("Protocol", (scanState.protocol || "unknown").toUpperCase(), isHttp ? 10 : 0);

            const ml = evaluateMl(scanState.ml, false);
            if (ml) {
                add("ML Model (XGBoost)", ml.suspicious ? "Predicted Suspicious" : "Predicted Not Suspicious", ml.points);
            } else {
                add("ML Model (XGBoost)", "Unavailable", 0, "neutral");
            }

            if (scanState.dynamicUrlChecked) {
                const redirected = scanState.redirect === true;
                add("HTTP Redirect", redirected ? "Redirects to another URL" : "No redirect", redirected ? 10 : 0);

                const badStatus = typeof scanState.status_code === "number" && scanState.status_code >= 400;
                add("HTTP Status Code", scanState.status_code != null ? String(scanState.status_code) : "Unavailable", badStatus ? 10 : 0);
            } else {
                add("Dynamic HTTP Check", "Not run yet", 0, "neutral", "—");
            }

            score = Math.max(0, score);
            if (vt.verdict === "MALICIOUS") {
                return { risk: "MALICIOUS", scoreDisplay: "VirusTotal Override (" + score + " pts)", subtitle: subtitle, metrics: metrics };
            }
            if (vt.verdict === "UNKNOWN" && !ml && score === 0) {
                return { risk: "UNKNOWN", scoreDisplay: "0 pts (Insufficient signals)", subtitle: subtitle, metrics: metrics };
            }
            return { risk: scoreToRisk(score), scoreDisplay: score + " pts (Suspicious ≥ " + SUSPICIOUS_THRESHOLD + ", Malicious ≥ " + MALICIOUS_THRESHOLD + ")", subtitle: subtitle, metrics: metrics };
        }

        if (scanState.type === "file") {
            const hasSandbox = Boolean(scanState.sandboxReport);
            const subtitle = hasSandbox
                ? "Definitive result (includes Proxmox sandbox analysis)."
                : "Preliminary result (run Local Sandbox VM above to include runtime behavior).";

            if (scanState.valid === false) {
                add("File Validation", "Invalid file", 0, "flagged", "FLAG");
                return { risk: "SUSPICIOUS", scoreDisplay: "Invalid File", subtitle: subtitle, metrics: metrics };
            }

            const vt = evaluateVt(scanState.virustotal, false);
            add("VirusTotal", vt.detail, vt.points, vt.tone, vt.label);

            const unknownType = scanState.file_type === "Unknown";
            add("File Type", scanState.file_type || "Unknown", unknownType ? 10 : 0);

            const ml = evaluateMl(scanState.ml, true);
            if (ml) {
                add("ML Model (XGBoost)", ml.suspicious ? "Predicted Suspicious" : "Predicted Not Suspicious", ml.points);
            }

            if (hasSandbox) {
                const regHits = (scanState.sandboxReport.registry_touched || []).filter(function (p) {
                    return typeof p === "string" && PERSISTENCE_REG_RE.test(p) && !SANDBOX_NOISE_RE.test(p);
                });
                add("Sandbox Registry", regHits.length ? regHits.length + " persistence key(s) touched" : "No persistence keys modified", regHits.length ? 25 : 0);

                const dropped = (scanState.sandboxReport.files_touched || []).filter(function (p) {
                    return typeof p === "string" && !SANDBOX_NOISE_RE.test(p) && DROP_DIR_RE.test(p) && EXEC_EXT_RE.test(p);
                });
                add("Sandbox Dropped Files", dropped.length ? dropped.length + " executable/script file(s) dropped" : "No suspicious dropped executables", dropped.length ? 25 : 0);

                const netCount = (scanState.sandboxReport.network_attempts || []).length;
                add("Sandbox Network", netCount ? netCount + " network attempt(s) recorded" : "No network attempts recorded", netCount ? 15 : 0);
            } else {
                add("Proxmox Sandbox", "Not run yet", 0, "neutral", "—");
            }

            score = Math.max(0, score);
            if (vt.verdict === "MALICIOUS") {
                return { risk: "MALICIOUS", scoreDisplay: "VirusTotal Override (" + score + " pts)", subtitle: subtitle, metrics: metrics };
            }
            if (vt.verdict === "UNKNOWN" && !ml && !hasSandbox) {
                return { risk: "UNKNOWN", scoreDisplay: score + " pts (Unknown in VT; run sandbox)", subtitle: subtitle, metrics: metrics };
            }
            return { risk: scoreToRisk(score), scoreDisplay: score + " pts (Suspicious ≥ " + SUSPICIOUS_THRESHOLD + ", Malicious ≥ " + MALICIOUS_THRESHOLD + ")", subtitle: subtitle, metrics: metrics };
        }

        const invalid = scanState.valid === false;
        add("Payload Check", invalid ? "Invalid payload" : "Plain text / non-executable payload", 0, invalid ? "flagged" : "clean");
        return { risk: invalid ? "SUSPICIOUS" : "SAFE", scoreDisplay: "0 pts", subtitle: "Definitive result.", metrics: metrics };
    }

    function renderConclusion() {
        if (!scanState || !panelEl) return;
        const result = evaluateConclusion();

        panelEl.className = "conclusion-panel " + result.risk;
        conclusionBadgeEl.textContent = result.risk;
        conclusionBadgeEl.className = "risk-badge " + result.risk;
        if (topBadgeEl) {
            topBadgeEl.textContent = result.risk;
            topBadgeEl.className = "risk-badge " + result.risk;
        }
        subtitleEl.textContent = result.subtitle;
        scoreValueEl.textContent = result.scoreDisplay;

        metricsListEl.innerHTML = "";
        result.metrics.forEach(function (metric) {
            const li = el("li", "conclusion-metric-item");
            const left = el("span");
            left.appendChild(el("span", "conclusion-metric-name", metric.name));
            left.appendChild(el("span", "conclusion-metric-detail", "— " + metric.detail));
            li.appendChild(left);
            li.appendChild(el("span", "conclusion-metric-points " + metric.tone, metric.pointsText));
            metricsListEl.appendChild(li);
        });
    }

    renderConclusion();

    // User-triggered URL dynamic HTTP check
    const dynamicBtn = document.getElementById("check-dynamic-btn");
    if (dynamicBtn) {
        const statusCodeEl = document.getElementById("dynamic-status-code");
        const finalUrlEl = document.getElementById("dynamic-final-url");
        const redirectEl = document.getElementById("dynamic-redirect");

        dynamicBtn.addEventListener("click", function () {
            dynamicBtn.disabled = true;
            dynamicBtn.textContent = "Checking...";

            fetch("/check_url_dynamic?url=" + encodeURIComponent(dynamicBtn.dataset.url))
                .then(function (r) { return r.json(); })
                .then(function (data) {
                    if (data.error) {
                        statusCodeEl.textContent = finalUrlEl.textContent = redirectEl.textContent = "Error: " + data.error;
                        return;
                    }
                    statusCodeEl.textContent = data.status_code;
                    finalUrlEl.textContent = data.final_url;
                    redirectEl.textContent = data.redirect;

                    if (scanState) {
                        scanState.dynamicUrlChecked = true;
                        scanState.status_code = data.status_code;
                        scanState.redirect = data.redirect;
                        renderConclusion();
                    }
                })
                .catch(function () {
                    statusCodeEl.textContent = "Error: could not reach server";
                })
                .finally(function () {
                    dynamicBtn.disabled = false;
                    dynamicBtn.textContent = "Check dynamically? (Opens link to check HTTP results)";
                });
        });
    }

    // VT sandbox & Hybrid Analysis polling
    const jobsContainer = document.getElementById("dynamic-jobs-container");
    if (jobsContainer) {
        function renderReport(container, data) {
            container.innerHTML = "";
            if (data.error) {
                container.appendChild(el("p", "", "Error: " + data.error));
                return;
            }
            if (!data.report) return;

            const list = el("ul");
            Object.keys(data.report).forEach(function (key) {
                const value = data.report[key];
                list.appendChild(el("li", "", key + ": " + (Array.isArray(value) ? value.join(", ") : JSON.stringify(value))));
            });
            container.appendChild(list);
        }

        function poll(job) {
            const statusEl = job.querySelector(".dynamic-job-status");
            const reportEl = job.querySelector(".dynamic-job-report");

            fetch("/dynamic_status/" + job.dataset.jobKind + "/" + encodeURIComponent(job.dataset.jobId))
                .then(function (r) { return r.json(); })
                .then(function (data) {
                    statusEl.textContent = "Status: " + data.status;
                    if (TERMINAL_STATUSES.indexOf(data.status) !== -1) {
                        renderReport(reportEl, data);
                        return;
                    }
                    setTimeout(function () { poll(job); }, POLL_INTERVAL_MS);
                })
                .catch(function () {
                    statusEl.textContent = "Status: error (could not reach server)";
                });
        }

        jobsContainer.querySelectorAll(".dynamic-job").forEach(poll);
    }

    // Local Sandbox VM deployment
    const deployBtn = document.getElementById("deploy-sandbox-btn");
    if (deployBtn) {
        const btnText = deployBtn.querySelector(".sandbox-btn-text");
        const statusPanel = document.getElementById("sandbox-status-panel");
        const jobIdEl = document.getElementById("sandbox-job-id");
        const statusBadge = document.getElementById("sandbox-status-badge");
        const errorBanner = document.getElementById("sandbox-error-banner");
        const reportGrid = document.getElementById("sandbox-report-grid");
        const truncatedNote = document.getElementById("sandbox-truncated-note");

        const BUCKETS = [
            { key: "processes", label: "Processes" },
            { key: "files_touched", label: "Files Touched" },
            { key: "registry_touched", label: "Registry Touched" },
            { key: "network_attempts", label: "Network Attempts" }
        ];

        function setBadge(status) {
            statusBadge.textContent = status;
            statusBadge.className = "sandbox-status-badge " + status;
        }

        function showError(message) {
            errorBanner.textContent = message;
            errorBanner.hidden = false;
        }

        function setButtonState(loading, text, disabled) {
            deployBtn.classList.toggle("loading", loading);
            deployBtn.disabled = disabled;
            btnText.textContent = text;
        }

        function renderProcmonReport(report) {
            reportGrid.innerHTML = "";
            BUCKETS.forEach(function (bucket) {
                const items = Array.isArray(report[bucket.key]) ? report[bucket.key] : [];
                const card = el("div", "sandbox-bucket");
                const title = el("h3", "sandbox-bucket-title", bucket.label);
                title.appendChild(el("span", "sandbox-bucket-count", String(items.length)));
                card.appendChild(title);

                if (items.length === 0) {
                    card.appendChild(el("p", "sandbox-bucket-empty", "None recorded"));
                } else {
                    const list = el("ul", "sandbox-bucket-list");
                    items.forEach(function (entry) { list.appendChild(el("li", "", entry)); });
                    card.appendChild(list);
                }
                reportGrid.appendChild(card);
            });
            reportGrid.hidden = false;
            truncatedNote.hidden = !report.truncated;
        }

        function pollSandboxJob(jobId) {
            fetch("/dynamic_status/sandbox/" + encodeURIComponent(jobId))
                .then(function (r) { return r.json(); })
                .then(function (data) {
                    const status = data.status || "error";
                    setBadge(status);

                    if (status === "completed") {
                        setButtonState(false, "Sandbox Analysis Complete", true);
                        if (data.report) {
                            renderProcmonReport(data.report);
                            if (scanState) {
                                scanState.sandboxReport = data.report;
                                renderConclusion();
                            }
                        }
                        return;
                    }
                    if (status === "timeout") {
                        showError("Sandbox execution timed out before Procmon finished.");
                        setButtonState(false, "Retry Sandbox Deployment", false);
                        return;
                    }
                    if (status === "error") {
                        showError(data.error || (data.report && data.report.error) || "Sandbox execution failed.");
                        setButtonState(false, "Retry Sandbox Deployment", false);
                        return;
                    }
                    if (TERMINAL_STATUSES.indexOf(status) === -1) {
                        setTimeout(function () { pollSandboxJob(jobId); }, POLL_INTERVAL_MS);
                    }
                })
                .catch(function () {
                    setBadge("error");
                    showError("Could not reach server while polling sandbox status.");
                    setButtonState(false, "Retry Sandbox Deployment", false);
                });
        }

        deployBtn.addEventListener("click", function () {
            errorBanner.textContent = "";
            errorBanner.hidden = true;
            reportGrid.hidden = true;
            truncatedNote.hidden = true;
            statusPanel.hidden = false;
            jobIdEl.textContent = "Job: starting...";
            setBadge("pending");
            setButtonState(true, "Deploying Sandbox VM...", true);

            fetch("/start_sandbox", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ file_path: deployBtn.dataset.filePath })
            })
                .then(function (r) { return r.json(); })
                .then(function (data) {
                    if (data.error || !data.sandbox_job_id) {
                        setBadge("error");
                        showError(data.error || "Failed to start sandbox job.");
                        setButtonState(false, "Retry Sandbox Deployment", false);
                        return;
                    }
                    jobIdEl.textContent = "Job: " + data.sandbox_job_id;
                    setButtonState(true, "Sandbox Running...", true);
                    pollSandboxJob(data.sandbox_job_id);
                })
                .catch(function () {
                    setBadge("error");
                    showError("Could not reach server to start sandbox.");
                    setButtonState(false, "Retry Sandbox Deployment", false);
                });
        });

        if (deployBtn.dataset.autoStart === "true") {
            deployBtn.click();
        }
    }
})();