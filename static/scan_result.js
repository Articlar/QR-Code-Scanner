// Result page: collapsible sections and copy-to-clipboard.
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

// Result page: poll dynamic-analysis jobs (VT sandbox / Hybrid Analysis /
// local sandbox) until each reaches a terminal state.
(function () {
    const jobs = document.querySelectorAll(".dynamic-job");

    if (!jobs.length) {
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

    jobs.forEach(poll);
})();
