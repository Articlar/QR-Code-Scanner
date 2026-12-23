from flask import Flask, jsonify, render_template, request
from pathlib import Path
from app.qr_scanner import scan_qr
from app.virustotal import get_file_behaviours
from app.hybrid_analysis import get_report as get_hybrid_analysis_report
from app.sandbox.jobs import start_sandbox_job, get_job_status as get_local_sandbox_job_status
from app.url_analyzer import check_url_status
from app.scan import scan, download_and_analyze_url

FOLDER_PATH = Path(__file__).parent.parent

app = Flask(__name__, 
            template_folder=FOLDER_PATH / 'templates',
            static_folder=FOLDER_PATH / 'static'
)

SAVED_SCANS = Path("saved_scans")

@app.route("/")
def index():
    return render_template("main_page.html")

@app.route("/scan", methods=["POST"])
def scan_qr_upload():
    # Upload, save, and decode qr code
    uploaded_file = request.files.get("qr_image")

    if not uploaded_file:
        return "No image was uploaded.", 400

    image_bytes = uploaded_file.read()

    if not image_bytes:
        return "The uploaded image is empty.", 400

    save_image = request.form.get("save_image") == "on"

    if save_image:
        SAVED_SCANS.mkdir(exist_ok=True)

        original_name = Path(uploaded_file.filename).name
        extension = Path(original_name).suffix

        if not extension:
            extension = ".png"

        base_name = Path(original_name).stem

        save_path = SAVED_SCANS / f"{base_name}{extension}"

        # Creates a counter if file already exists, and increments the counter
        counter = 1
        while save_path.exists():
            save_path = SAVED_SCANS / f"{base_name} ({counter}){extension}"
            counter += 1

        # Saves the image as bytes
        with save_path.open("wb") as file:
            file.write(image_bytes)

    payload = scan_qr(image_bytes)
    
    if payload is None:
        return "No QR code was detected", 400
    
    scan_result = scan(payload)
        
    return render_template("scan_result.html", scan_result=scan_result)

@app.route("/dynamic_status/<kind>/<job_id>")
def dynamic_status(kind, job_id):
    if kind == "vt":
        try:
            behaviours = get_file_behaviours(job_id)
        except Exception as exc:
            return jsonify({"status": "error", "error": str(exc)})

        if behaviours:
            return jsonify({"status": "completed", "report": behaviours})

        return jsonify({"status": "pending", "report": None})

    if kind == "hybrid":
        try:
            report = get_hybrid_analysis_report(job_id)
        except Exception as exc:
            return jsonify({"status": "error", "error": str(exc)})

        if report is None:
            return jsonify({"status": "unavailable", "report": None})

        return jsonify(report)

    if kind == "sandbox":
        status = get_local_sandbox_job_status(job_id)

        if status is None:
            return jsonify({"status": "error", "error": "Unknown job id"})

        return jsonify(status)

    return jsonify({"status": "error", "error": f"Unknown kind: {kind}"}), 400

@app.route("/start_sandbox", methods=["POST"])
def start_sandbox():
    data = request.get_json(silent=True) or {}
    file_path = data.get("file_path")

    if not file_path:
        return jsonify({"error": "Missing file_path"}), 400

    try:
        sandbox_job_id = start_sandbox_job(file_path)
    except Exception as exc:
        return jsonify({"error": str(exc)}), 500

    return jsonify({"sandbox_job_id": sandbox_job_id})

@app.route("/check_url_dynamic")
def check_url_dynamic():
    url = request.args.get("url")

    if not url:
        return jsonify({"error": "Missing url parameter"}), 400

    try:
        result = check_url_status(url)
    except Exception as exc:
        return jsonify({"error": str(exc)}), 500

    return jsonify(result)

@app.route("/analyze_remote_file", methods=["POST"])
def analyze_remote_file():
    url = request.form.get("url", "").strip()

    if not url:
        return "Missing URL.", 400

    auto_start_sandbox = request.form.get("mode") == "sandbox"
    scan_result = download_and_analyze_url(url, auto_start_sandbox=auto_start_sandbox)
    return render_template("scan_result.html", scan_result=scan_result)


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True, ssl_context="adhoc")