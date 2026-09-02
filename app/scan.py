from qr_scanner import scan_qr
from payload_utils import classify_payload
from url_analyzer import analyze_url
from file_utils import analyze_file

def analyze_payload(payload):
    payload = payload.strip()

    payload_type = classify_payload(payload)

    if payload_type == "url":
        return analyze_url(payload)

    if payload_type == "file":
        return analyze_file(payload)

    return {
        "valid": True,
        "type": payload_type,
        "payload": payload
    }

def determine_risk(result):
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