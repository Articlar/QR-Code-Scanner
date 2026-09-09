from urllib.parse import unquote, urlparse

from app.qr_scanner import scan_qr
from app.payload_utils import classify_payload
from app.url_analyzer import analyze_url
from app.file_utils import analyze_file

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

def determine_risk(scan_result):
    if not scan_result:
        return "UNKNOWN"

    result = scan_result.get("result")

    if not result:
        return "UNKNOWN"

    if result.get("valid") is False:
        return "SUSPICIOUS"

    score = 0

    # VirusTotal results
    virustotal = result.get("virustotal")

    if isinstance(virustotal, dict):
        stats = virustotal.get("last_analysis_stats", {})

        malicious = stats.get("malicious", 0)
        suspicious = stats.get("suspicious", 0)

        if malicious > 0:
            return "MALICIOUS"

        if suspicious > 0:
            score += 30

    # URL analysis
    if scan_result.get("type") == "url":
        if result.get("dns_resolved") is False:
            score += 20

        if result.get("redirect") is True:
            score += 10

    # File analysis
    if scan_result.get("type") == "file":
        file_type = result.get("file_type")

        if file_type == "Unknown":
            score += 10

    if score >= 50:
        return "MALICIOUS"

    if score >= 20:
        return "SUSPICIOUS"
    
    # Simple unknown scoring, needs adjustment with ML
    if score == 0:
        if scan_result.get("type") == "file":
            if virustotal == "Not found in VT":
                return "UNKNOWN"
        return "SAFE"
    
    return "UNKNOWN"

def scan(payload):
    scan_result = analyze_payload(payload)

    risk = determine_risk(scan_result)

    return {
        "type": scan_result.get("type"),
        "risk": risk,
        "result": scan_result.get("result")
    }