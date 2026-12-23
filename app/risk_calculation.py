import re

NOT_FOUND_IN_VT = "Not found in VT"
MALICIOUS_THRESHOLD = 50
SUSPICIOUS_THRESHOLD = 20
VT_CLEAN_HARMLESS_MIN = 61
VT_CLEAN_UNDETECTED_MAX = 32

PERSISTENCE_REG_RE = re.compile(
    r"\\(currentversion\\run|currentversion\\runonce|winlogon|services\\|"
    r"scheduled tasks|image file execution options)",
    re.IGNORECASE,
)

DROP_DIR_RE = re.compile(
    r"\\(appdata\\roaming|appdata\\local\\temp|programdata|users\\public|windows\\temp)\\",
    re.IGNORECASE,
)

EXEC_EXT_RE = re.compile(
    r"\.(exe|dll|bat|cmd|ps1|vbs|js|scr|hta)(\b|$)",
    re.IGNORECASE,
)

SANDBOX_NOISE_RE = re.compile(r"c:\\sandbox\\", re.IGNORECASE)


def _score_virustotal(virustotal, allow_clean_deduction=False):
    if virustotal == NOT_FOUND_IN_VT:
        return "UNKNOWN", 0

    if not isinstance(virustotal, dict):
        return None, 0

    stats = virustotal.get("last_analysis_stats")
    if not isinstance(stats, dict):
        return None, 0

    malicious = stats.get("malicious") or 0
    suspicious = stats.get("suspicious") or 0
    harmless = stats.get("harmless") or 0
    undetected = stats.get("undetected") or 0

    if malicious > 0:
        return "MALICIOUS", 0

    if suspicious > 0:
        return None, 15

    # Only URLs earn -5, and only with strong harmless / low undetected coverage
    if (allow_clean_deduction and harmless > VT_CLEAN_HARMLESS_MIN and undetected < VT_CLEAN_UNDETECTED_MAX):
        return None, -5

    return None, 0


def _score_to_risk(score):
    if score >= MALICIOUS_THRESHOLD:
        return "MALICIOUS"

    if score >= SUSPICIOUS_THRESHOLD:
        return "SUSPICIOUS"

    return "SAFE"


def _has_ml_score(ml_result):
    return (
        isinstance(ml_result, dict)
        and ml_result.get("xgboost_probability") is not None
    )


def _score_ml(ml_result, positive_is_malicious=False):
    if not _has_ml_score(ml_result):
        return 0

    probability = ml_result["xgboost_probability"]

    # Adjust polarity to match each model's class 1 label:
    # - URL model currently assumes class 1 = benign (positive_is_malicious=False)
    # - File models use class 1 = malicious (positive_is_malicious=True)
    malicious_prob = probability if positive_is_malicious else (1.0 - probability)

    if malicious_prob >= 0.8:
        return 20
    if malicious_prob >= 0.5:
        return 15
    if malicious_prob >= 0.2:
        return 5
    return 0


def _score_sandbox(sandbox_report):
    """Score a completed Proxmox sandbox report using the same 0-50+ scale."""
    if not isinstance(sandbox_report, dict) or sandbox_report.get("status") != "completed":
        return 0

    score = 0

    has_persistence = any(
        PERSISTENCE_REG_RE.search(path) and not SANDBOX_NOISE_RE.search(path)
        for path in sandbox_report.get("registry_touched", [])
        if isinstance(path, str)
    )
    if has_persistence:
        score += 25

    has_dropped_exec = any(
        not SANDBOX_NOISE_RE.search(path)
        and DROP_DIR_RE.search(path)
        and EXEC_EXT_RE.search(path)
        for path in sandbox_report.get("files_touched", [])
        if isinstance(path, str)
    )
    if has_dropped_exec:
        score += 25

    if sandbox_report.get("network_attempts"):
        score += 15

    return score


def determine_risk_url(url_analysis, ml_result=None):
    if not url_analysis:
        return "UNKNOWN"

    if url_analysis.get("valid") is False:
        return "SUSPICIOUS"

    # In determine_risk_url:
    verdict, score = _score_virustotal(url_analysis.get("virustotal"), allow_clean_deduction=True,)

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

    score += _score_ml(ml_result, positive_is_malicious=False)
    score = max(0, score)

    if not_found_in_vt and not _has_ml_score(ml_result) and score == 0:
        return "UNKNOWN"

    return _score_to_risk(score)


def determine_risk_file(file_analysis, ml_result=None, sandbox_report=None):
    if not file_analysis:
        return "UNKNOWN"

    if file_analysis.get("valid") is False:
        return "SUSPICIOUS"

    verdict, score = _score_virustotal(file_analysis.get("virustotal"), allow_clean_deduction=False,)
    if verdict == "MALICIOUS":
        return verdict

    not_found_in_vt = verdict == "UNKNOWN"
    has_ml = _has_ml_score(ml_result)
    has_sandbox = (
        isinstance(sandbox_report, dict)
        and sandbox_report.get("status") == "completed"
    )

    if file_analysis.get("file_type") == "Unknown":
        score += 10

    score += _score_ml(ml_result, positive_is_malicious=True)
    score += _score_sandbox(sandbox_report)
    score = max(0, score)

    if not_found_in_vt and not has_ml and not has_sandbox:
        return "UNKNOWN"

    return _score_to_risk(score)


def determine_risk_other(other_analysis):
    if not other_analysis:
        return "UNKNOWN"

    if other_analysis.get("valid") is False:
        return "SUSPICIOUS"

    return "SAFE"


def determine_risk(
    payload_type,
    url_analysis=None,
    file_analysis=None,
    other_analysis=None,
    ml_result=None,
    sandbox_report=None,
):
    if payload_type == "url":
        return determine_risk_url(url_analysis, ml_result)

    if payload_type == "file":
        return determine_risk_file(file_analysis, ml_result, sandbox_report)

    if payload_type == "unknown":
        return determine_risk_other(other_analysis)

    return "UNKNOWN"