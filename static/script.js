(function () {
    const dropzone = document.getElementById("dropzone");
    const fileInput = document.getElementById("qr_image");

    if (!dropzone || !fileInput) {
        return;
    }

    const form = document.getElementById("scan-form");
    const previewWrap = document.getElementById("preview-wrap");
    const previewImg = document.getElementById("preview-img");
    const fileNameEl = document.getElementById("file-name");
    const submitBtn = document.getElementById("submit-btn");
    const errorMessage = document.getElementById("error-message");

    function showError(message) {
        errorMessage.textContent = message;
        errorMessage.classList.add("visible");
    }

    function clearError() {
        errorMessage.textContent = "";
        errorMessage.classList.remove("visible");
    }

    function handleFiles(files) {
        clearError();

        if (!files || files.length === 0) {
            return;
        }

        const file = files[0];

        if (!file.type.startsWith("image/")) {
            showError("Please choose an image file.");
            fileInput.value = "";
            previewWrap.style.display = "none";
            return;
        }

        const reader = new FileReader();

        reader.onload = function (event) {
            previewImg.src = event.target.result;
            previewWrap.style.display = "block";
        };

        reader.readAsDataURL(file);
        fileNameEl.textContent = file.name;
    }

    const cameraBtn = document.getElementById("camera-btn");
    const cameraPanel = document.getElementById("camera-panel");
    const cameraVideo = document.getElementById("camera-video");
    const captureBtn = document.getElementById("capture-btn");
    const cancelCameraBtn = document.getElementById("cancel-camera-btn");
    const captureCanvas = document.getElementById("capture-canvas");

    let cameraStream = null;

    function stopCamera() {
        if (cameraStream) {
            cameraStream.getTracks().forEach(function (track) {
                track.stop();
            });
            cameraStream = null;
        }
        cameraVideo.srcObject = null;
        cameraPanel.style.display = "none";
    }

    if (cameraBtn) {
        cameraBtn.addEventListener("click", async function () {
            clearError();

            if (!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia) {
                showError("Camera access is not supported in this browser.");
                return;
            }

            try {
                cameraStream = await navigator.mediaDevices.getUserMedia({
                    video: { facingMode: "environment" }
                });
                cameraVideo.srcObject = cameraStream;
                cameraPanel.style.display = "block";
            } catch (error) {
                showError("Could not access the camera. Please check permissions.");
            }
        });

        cancelCameraBtn.addEventListener("click", function () {
            stopCamera();
        });

        captureBtn.addEventListener("click", function () {
            const width = cameraVideo.videoWidth;
            const height = cameraVideo.videoHeight;

            if (!width || !height) {
                showError("Camera is not ready yet. Please wait a moment and try again.");
                return;
            }

            captureCanvas.width = width;
            captureCanvas.height = height;
            captureCanvas.getContext("2d").drawImage(cameraVideo, 0, 0, width, height);

            captureCanvas.toBlob(function (blob) {
                if (!blob) {
                    showError("Failed to capture photo. Please try again.");
                    return;
                }

                const file = new File([blob], "camera-capture.png", { type: "image/png" });
                const dataTransfer = new DataTransfer();
                dataTransfer.items.add(file);
                fileInput.files = dataTransfer.files;

                handleFiles(fileInput.files);
                stopCamera();
            }, "image/png");
        });
    }

    dropzone.addEventListener("click", function () {
        fileInput.click();
    });

    dropzone.addEventListener("keydown", function (event) {
        if (event.key === "Enter" || event.key === " ") {
            event.preventDefault();
            fileInput.click();
        }
    });

    fileInput.addEventListener("change", function () {
        handleFiles(fileInput.files);
    });

    ["dragenter", "dragover"].forEach(function (eventName) {
        dropzone.addEventListener(eventName, function (event) {
            event.preventDefault();
            event.stopPropagation();
            dropzone.classList.add("dragover");
        });
    });

    ["dragleave", "drop"].forEach(function (eventName) {
        dropzone.addEventListener(eventName, function (event) {
            event.preventDefault();
            event.stopPropagation();
            dropzone.classList.remove("dragover");
        });
    });

    dropzone.addEventListener("drop", function (event) {
        const files = event.dataTransfer.files;

        if (files && files.length > 0) {
            fileInput.files = files;
            handleFiles(files);
        }
    });

    form.addEventListener("submit", function (event) {
        if (!fileInput.files || fileInput.files.length === 0) {
            event.preventDefault();
            showError("Please select a QR code image before scanning.");
            return;
        }
        
        submitBtn.disabled = true;
        submitBtn.classList.add("loading");
        submitBtn.querySelector(".btn-text").textContent = "Scanning...";
    });
})();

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
