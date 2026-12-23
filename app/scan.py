import urllib.request
import urllib.error
import uuid
from pathlib import Path
from urllib.parse import unquote, urlparse

from app.qr_scanner import scan_qr
from app.payload_utils import classify_payload
from app.url_analyzer import analyze_url
from app.file_utils import analyze_file
from app.risk_calculation import determine_risk

DOWNLOAD_DIR = Path("downloaded_samples")
MAX_DOWNLOAD_BYTES = 50 * 1024 * 1024 

def _download_remote_file(url):
    if not url.startswith(("http://", "https://")):
        url = "https://" + url

    DOWNLOAD_DIR.mkdir(exist_ok=True)
    parsed = urlparse(url)
    original_name = Path(unquote(parsed.path)).name or "sample.bin"
    save_path = DOWNLOAD_DIR / f"{uuid.uuid4().hex}_{original_name}"

    req = urllib.request.Request(
        url,
        headers={"User-Agent": "QR-Security-Scanner/1.0"}
    )

    total_bytes = 0
    with urllib.request.urlopen(req, timeout=15) as response, save_path.open("wb") as out:
        while True:
            chunk = response.read(8192)
            if not chunk:
                break
            total_bytes += len(chunk)
            if total_bytes > MAX_DOWNLOAD_BYTES:
                out.close()
                save_path.unlink(missing_ok=True)
                raise ValueError("Remote file exceeds 50 MB limit")
            out.write(chunk)

    return save_path


def download_and_analyze_url(url):
    try:
        local_path = _download_remote_file(url)
        result = analyze_file(local_path)
        result["source_url"] = url
    except (urllib.error.URLError, TimeoutError, ValueError, OSError) as exc:
        result = {
            "valid": False,
            "reason": f"Failed to download remote file: {exc}",
            "source_url": url
        }

    risk = determine_risk("file", file_analysis=result)

    return {
        "type": "file",
        "risk": risk,
        "result": result
    }

def analyze_payload(payload):
    payload = payload.strip()

    payload_type = classify_payload(payload)

    if payload_type == "url":
        result = analyze_url(payload)

        return {
            "type": "url",
            "result": result
        }

    if payload_type == "file":
        parsed = urlparse(payload)

        if parsed.scheme == "file":
            file_path = unquote(parsed.path)

            if file_path.startswith("/") and len(file_path) > 2:
                file_path = file_path[1:]
        else:
            file_path = payload

        result = analyze_file(file_path)

        return {
            "type": "file",
            "result": result
        }

    return {
        "type": "unknown",
        "result": {
            "valid": True,
            "payload": payload
        }
    }

def analyze_local_file(file_path):
    result = analyze_file(file_path)

    return {
        "type": "file",
        "result": result
    }

def scan(payload):
    scan_result = analyze_payload(payload)
    payload_type = scan_result.get("type")
    result = scan_result.get("result")

    if payload_type == "url":
        risk = determine_risk(payload_type, url_analysis=result, ml_result=result.get("ml"))
    elif payload_type == "file":
        risk = determine_risk(payload_type, file_analysis=result)
    else:
        risk = determine_risk(payload_type, other_analysis=result)

    return {
        "type": payload_type,
        "risk": risk,
        "result": result
    }