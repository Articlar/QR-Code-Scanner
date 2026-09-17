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
