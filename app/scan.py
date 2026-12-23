import urllib.error
import urllib.request
import uuid
from pathlib import Path
from urllib.parse import unquote, urlparse

from app.file_utils import analyze_file
from app.payload_utils import classify_payload
from app.risk_calculation import determine_risk
from app.url_analyzer import analyze_url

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
        headers={"User-Agent": "QR-Security-Scanner/1.0"},
    )

    total_bytes = 0
    try:
        with urllib.request.urlopen(req, timeout=15) as response, save_path.open("wb") as out:
            while True:
                chunk = response.read(8192)
                if not chunk:
                    break
                total_bytes += len(chunk)
                if total_bytes > MAX_DOWNLOAD_BYTES:
                    raise ValueError("Remote file exceeds 50 MB limit")
                out.write(chunk)
    except Exception:
        save_path.unlink(missing_ok=True)
        raise

    return save_path


def download_and_analyze_url(url, auto_start_sandbox=False):
    try:
        local_path = _download_remote_file(url)
        result = analyze_file(local_path)
        result["source_url"] = url
        result["auto_start_sandbox"] = bool(auto_start_sandbox)
    except (urllib.error.URLError, TimeoutError, ValueError, OSError) as exc:
        result = {
            "valid": False,
            "reason": f"Failed to download remote file: {exc}",
            "source_url": url,
        }

    risk = determine_risk("file", file_analysis=result, ml_result=result.get("ml"))
    return {"type": "file", "risk": risk, "result": result}


def analyze_payload(payload):
    payload = payload.strip()
    payload_type = classify_payload(payload)

    if payload_type == "url":
        return {"type": "url", "result": analyze_url(payload)}

    if payload_type == "file":
        parsed = urlparse(payload)
        if parsed.scheme == "file":
            file_path = unquote(parsed.path)
            if file_path.startswith("/") and len(file_path) > 2:
                file_path = file_path[1:]
        else:
            file_path = payload
        return {"type": "file", "result": analyze_file(file_path)}

    return {"type": "unknown", "result": {"valid": True, "payload": payload}}


def scan(payload):
    scan_result = analyze_payload(payload)
    payload_type = scan_result["type"]
    result = scan_result["result"]

    if payload_type == "url":
        risk = determine_risk(payload_type, url_analysis=result, ml_result=result.get("ml"))
    elif payload_type == "file":
        risk = determine_risk("file", file_analysis=result, ml_result=result.get("ml"))
    else:
        risk = determine_risk(payload_type, other_analysis=result)

    return {"type": payload_type, "risk": risk, "result": result}