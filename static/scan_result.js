(function () {
    document.querySelectorAll(".section-header").forEach(function (header) {
        header.addEventListener("click", function () {
            header.parentElement.classList.toggle("collapsed");
        });
    });

    document.querySelectorAll(".copy-btn").forEach(function (button) {
        button.addEventListener("click", function (event) {
            event.stopPropagation();

            const value = button.getAttribute("data-copy-value");

            if (!value) {
                return;
            }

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
})();

// Result page: user-triggered "Check dynamically?" button for URL scans.
(function () {
    const button = document.getElementById("check-dynamic-btn");

    if (!button) {
        return;
    }

    const statusCodeEl = document.getElementById("dynamic-status-code");
    const finalUrlEl = document.getElementById("dynamic-final-url");
    const redirectEl = document.getElementById("dynamic-redirect");

    button.addEventListener("click", function () {
        const url = button.dataset.url;

        button.disabled = true;
        button.textContent = "Checking...";

        fetch("/check_url_dynamic?url=" + encodeURIComponent(url))
            .then(function (response) {
                return response.json();
            })
            .then(function (data) {
                if (data.error) {
                    statusCodeEl.textContent = "Error: " + data.error;
                    finalUrlEl.textContent = "Error: " + data.error;
                    redirectEl.textContent = "Error: " + data.error;
                } else {
                    statusCodeEl.textContent = data.status_code;
                    finalUrlEl.textContent = data.final_url;
                    redirectEl.textContent = data.redirect;
                }
            })
            .catch(function () {
                statusCodeEl.textContent = "Error: could not reach server";
            })
            .finally(function () {
                button.disabled = false;
                button.textContent = "Check dynamically? (Opens link to check HTTP results)";
            });
    });
})();

// Result page: poll VT sandbox & Hybrid Analysis jobs.
(function () {
    const jobsContainer = document.getElementById("dynamic-jobs-container");

    if (!jobsContainer) {
        return;
    }

    const TERMINAL_STATUSES = ["completed", "error", "timeout", "unavailable"];
    const POLL_INTERVAL_MS = 3000;

    function renderReport(container, data) {
        container.innerHTML = "";

        if (data.error) {
            const message = document.createElement("p");
            message.textContent = "Error: " + data.error;
            container.appendChild(message);
            return;
        }

        const report = data.report;

        if (!report) {
            return;
        }

        const list = document.createElement("ul");

        Object.keys(report).forEach(function (key) {
            const value = report[key];
            const item = document.createElement("li");
            item.textContent = key + ": " + (Array.isArray(value) ? value.join(", ") : JSON.stringify(value));
            list.appendChild(item);
        });

        container.appendChild(list);
    }

    function poll(job) {
        const kind = job.dataset.jobKind;
        const jobId = job.dataset.jobId;
        const statusEl = job.querySelector(".dynamic-job-status");
        const reportEl = job.querySelector(".dynamic-job-report");

        fetch("/dynamic_status/" + kind + "/" + encodeURIComponent(jobId))
            .then(function (response) {
                return response.json();
            })
            .then(function (data) {
                statusEl.textContent = "Status: " + data.status;

                if (TERMINAL_STATUSES.indexOf(data.status) !== -1) {
                    renderReport(reportEl, data);
                    return;
                }

                setTimeout(function () {
                    poll(job);
                }, POLL_INTERVAL_MS);
            })
            .catch(function () {
                statusEl.textContent = "Status: error (could not reach server)";
            });
    }

    /* ========================================================================
       EDITED: Scoped polling to jobsContainer and removed the old
       #start-sandbox-btn click handler (replaced by the new block below).
       ======================================================================== */
    jobsContainer.querySelectorAll(".dynamic-job").forEach(poll);
})();

/* ============================================================================
   ADDED SCRIPT START: Local Sandbox VM Deployment
   - Handles #deploy-sandbox-btn click -> POST /start_sandbox
   - Polls GET /dynamic_status/sandbox/<job_id> every 3 seconds
   - Updates status badge, error banner, and renders 4 Procmon report buckets
   - Re-enables button for retry on error or timeout
   ============================================================================ */
(function () {
    const deployBtn = document.getElementById("deploy-sandbox-btn");

    if (!deployBtn) {
        return;
    }

    const btnText = deployBtn.querySelector(".sandbox-btn-text");
    const statusPanel = document.getElementById("sandbox-status-panel");
    const jobIdEl = document.getElementById("sandbox-job-id");
    const statusBadge = document.getElementById("sandbox-status-badge");
    const errorBanner = document.getElementById("sandbox-error-banner");
    const reportGrid = document.getElementById("sandbox-report-grid");
    const truncatedNote = document.getElementById("sandbox-truncated-note");

    const TERMINAL_STATUSES = ["completed", "error", "timeout"];
    const POLL_INTERVAL_MS = 3000;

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

    function clearError() {
        errorBanner.textContent = "";
        errorBanner.hidden = true;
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
            const card = document.createElement("div");
            card.className = "sandbox-bucket";

            const title = document.createElement("h3");
            title.className = "sandbox-bucket-title";
            title.textContent = bucket.label;

            const count = document.createElement("span");
            count.className = "sandbox-bucket-count";
            count.textContent = items.length;
            title.appendChild(count);
            card.appendChild(title);

            if (items.length === 0) {
                const empty = document.createElement("p");
                empty.className = "sandbox-bucket-empty";
                empty.textContent = "None recorded";
                card.appendChild(empty);
            } else {
                const list = document.createElement("ul");
                list.className = "sandbox-bucket-list";

                items.forEach(function (entry) {
                    const li = document.createElement("li");
                    li.textContent = entry;
                    list.appendChild(li);
                });

                card.appendChild(list);
            }

            reportGrid.appendChild(card);
        });

        reportGrid.hidden = false;
        truncatedNote.hidden = !report.truncated;
    }

    function pollSandboxJob(jobId) {
        fetch("/dynamic_status/sandbox/" + encodeURIComponent(jobId))
            .then(function (response) {
                return response.json();
            })
            .then(function (data) {
                const status = data.status || "error";
                setBadge(status);

                if (status === "completed") {
                    setButtonState(false, "Sandbox Analysis Complete", true);
                    if (data.report) {
                        renderProcmonReport(data.report);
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
                    setTimeout(function () {
                        pollSandboxJob(jobId);
                    }, POLL_INTERVAL_MS);
                }
            })
            .catch(function () {
                setBadge("error");
                showError("Could not reach server while polling sandbox status.");
                setButtonState(false, "Retry Sandbox Deployment", false);
            });
    }

    deployBtn.addEventListener("click", function () {
        const filePath = deployBtn.dataset.filePath;

        clearError();
        reportGrid.hidden = true;
        truncatedNote.hidden = true;
        statusPanel.hidden = false;
        jobIdEl.textContent = "Job: starting...";
        setBadge("pending");
        setButtonState(true, "Deploying Sandbox VM...", true);

        fetch("/start_sandbox", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ file_path: filePath })
        })
            .then(function (response) {
                return response.json();
            })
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
})();