from urllib.parse import unquote, urlparse

from app.qr_scanner import scan_qr
from app.payload_utils import classify_payload
from app.url_analyzer import analyze_url
from app.file_utils import analyze_file
from app.risk_calculation import determine_risk
from app.ml import predict_url_ml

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
        ml_result = predict_url_ml(result["url"]) if result.get("valid") else None
        result["ml"] = ml_result
        risk = determine_risk(payload_type, url_analysis=result, ml_result=ml_result)
    elif payload_type == "file":
        risk = determine_risk(payload_type, file_analysis=result)
    else:
        risk = determine_risk(payload_type, other_analysis=result)

    return {
        "type": payload_type,
        "risk": risk,
        "result": result
    }