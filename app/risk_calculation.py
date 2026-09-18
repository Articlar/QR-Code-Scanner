NOT_FOUND_IN_VT = "Not found in VT"

MALICIOUS_THRESHOLD = 50
SUSPICIOUS_THRESHOLD = 20


def _score_virustotal(virustotal):
    """
    Shared VirusTotal scoring logic for URL and file analysis.
    Returns (verdict, score): verdict is an early-exit risk string
    ("MALICIOUS", "UNKNOWN") or None if scoring should continue.
    """
    if virustotal == NOT_FOUND_IN_VT:
        return "UNKNOWN", 0

    if not isinstance(virustotal, dict):
        return None, 0

    stats = virustotal.get("last_analysis_stats", {})
    malicious = stats.get("malicious", 0)
    suspicious = stats.get("suspicious", 0)

    if malicious > 0:
        return "MALICIOUS", 0

    if suspicious > 0:
        return None, 15

    return None, 0


def _score_to_risk(score):
    if score >= MALICIOUS_THRESHOLD:
        return "MALICIOUS"

    if score >= SUSPICIOUS_THRESHOLD:
        return "SUSPICIOUS"

    return "SAFE"


def _score_ml(ml_result):
    if not isinstance(ml_result, dict):
        return 0

    probability = ml_result.get("xgboost_probability")

    if probability is None:
        return 0

    if probability >= 0.85:
        return 0

    if probability >= 0.5:
        return 5

    if probability >= 0.2:
        return 20

    return 45


def determine_risk_url(url_analysis, ml_result=None):
    if not url_analysis:
        return "UNKNOWN"

    if url_analysis.get("valid") is False:
        return "SUSPICIOUS"

    verdict, score = _score_virustotal(url_analysis.get("virustotal"))

    if verdict == "MALICIOUS":
        return verdict

    not_found_in_vt = verdict == "UNKNOWN"

    if url_analysis.get("dns_resolved") is False:
        score += 20

    if url_analysis.get("redirect") is True:
        score += 10

    if url_analysis.get("protocol") == "http":
        score += 10

    status_code = url_analysis.get("status_code")

    if status_code is not None and status_code >= 400:
        score += 10

    score += _score_ml(ml_result)

    if not_found_in_vt and ml_result is None and score == 0:
        return "UNKNOWN"

    return _score_to_risk(score)


def determine_risk_file(file_analysis, ml_result=None):
    if not file_analysis:
        return "UNKNOWN"

    if file_analysis.get("valid") is False:
        return "SUSPICIOUS"

    verdict, score = _score_virustotal(file_analysis.get("virustotal"))

    if verdict:
        return verdict

    if file_analysis.get("file_type") == "Unknown":
        score += 10

    return _score_to_risk(score)


def determine_risk_other(other_analysis):
    if not other_analysis:
        return "UNKNOWN"

    if other_analysis.get("valid") is False:
        return "SUSPICIOUS"

    return "SAFE"


def determine_risk(payload_type, url_analysis=None, file_analysis=None, other_analysis=None, ml_result=None):
    if payload_type == "url":
        return determine_risk_url(url_analysis, ml_result)

    if payload_type == "file":
        return determine_risk_file(file_analysis, ml_result)

    if payload_type == "unknown":
        return determine_risk_other(other_analysis)

    return "UNKNOWN"
