from flask import Flask, render_template, request
from pathlib import Path
from app.qr_scanner import scan_qr
from app.scan import scan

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


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True, ssl_context="adhoc")