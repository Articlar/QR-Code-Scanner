from urllib.parse import unquote, urlparse

from qr_scanner import scan_qr
from payload_utils import classify_payload
from url_analyzer import analyze_url
from file_utils import analyze_file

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

    virustotal = result.get("virustotal")

    if isinstance(virustotal, dict):
        stats = virustotal.get("last_analysis_stats", {})

        malicious = stats.get("malicious", 0)

        if malicious > 0:
            return "MALICIOUS"

    return "SAFE"

def scan(payload):
    scan_result = analyze_payload(payload)

    risk = determine_risk(scan_result)

    return {
        "type": scan_result.get("type"),
        "risk": risk,
        "result": scan_result.get("result")
    }