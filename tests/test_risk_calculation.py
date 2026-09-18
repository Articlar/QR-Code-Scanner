from app.risk_calculation import (
    determine_risk,
    determine_risk_url,
    determine_risk_file,
    determine_risk_other,
)

def test_determine_risk_url_malicious():
    assert determine_risk_url({
        "valid": True,
        "virustotal": {"last_analysis_stats": {"malicious": 1, "suspicious": 0}}
    }) == "MALICIOUS"

def test_determine_risk_url_invalid():
    assert determine_risk_url({"valid": False}) == "SUSPICIOUS"

def test_determine_risk_url_not_found_in_vt():
    assert determine_risk_url({"valid": True, "virustotal": "Not found in VT"}) == "UNKNOWN"

def test_determine_risk_url_safe():
    assert determine_risk_url({
        "valid": True, "dns_resolved": True, "redirect": False
    }) == "SAFE"

def test_determine_risk_url_dns_and_redirect():
    assert determine_risk_url({
        "valid": True, "dns_resolved": False, "redirect": True
    }) == "SUSPICIOUS"  # 20 + 10 = 30

def test_determine_risk_url_http_protocol_alone_is_safe():
    assert determine_risk_url({
        "valid": True, "protocol": "http", "dns_resolved": True, "redirect": False
    }) == "SAFE"

def test_determine_risk_url_error_status_alone_is_safe():
    assert determine_risk_url({
        "valid": True, "protocol": "https", "dns_resolved": True,
        "redirect": False, "status_code": 404
    }) == "SAFE"

def test_determine_risk_url_http_and_error_status():
    assert determine_risk_url({
        "valid": True, "protocol": "http", "dns_resolved": True,
        "redirect": False, "status_code": 500
    }) == "SUSPICIOUS"  # 10 + 10 = 20

def test_determine_risk_url_ml_high_probability_is_safe():
    assert determine_risk_url(
        {"valid": True, "dns_resolved": True, "redirect": False},
        ml_result={"xgboost_probability": 0.9}
    ) == "SAFE"

def test_determine_risk_url_ml_mid_low_probability_is_suspicious():
    assert determine_risk_url(
        {"valid": True, "dns_resolved": True, "redirect": False},
        ml_result={"xgboost_probability": 0.3}
    ) == "SUSPICIOUS"  # +20

def test_determine_risk_url_ml_very_low_probability_alone_is_suspicious():
    assert determine_risk_url(
        {"valid": True, "dns_resolved": True, "redirect": False},
        ml_result={"xgboost_probability": 0.1}
    ) == "SUSPICIOUS"  # +45, below the 50 MALICIOUS threshold

def test_determine_risk_url_ml_very_low_probability_plus_http_is_malicious():
    assert determine_risk_url(
        {"valid": True, "protocol": "http", "dns_resolved": True, "redirect": False},
        ml_result={"xgboost_probability": 0.1}
    ) == "MALICIOUS"  # 45 + 10 = 55

def test_determine_risk_url_not_found_in_vt_with_ml_is_safe():
    assert determine_risk_url(
        {"valid": True, "virustotal": "Not found in VT", "dns_resolved": True, "redirect": False},
        ml_result={"xgboost_probability": 0.95}
    ) == "SAFE"

def test_determine_risk_url_not_found_in_vt_with_low_ml_is_suspicious():
    assert determine_risk_url(
        {"valid": True, "virustotal": "Not found in VT", "dns_resolved": True, "redirect": False},
        ml_result={"xgboost_probability": 0.1}
    ) == "SUSPICIOUS"  # +45, VT-not-found no longer short-circuits

def test_determine_risk_file_malicious():
    assert determine_risk_file({
        "valid": True,
        "virustotal": {"last_analysis_stats": {"malicious": 1, "suspicious": 0}}
    }) == "MALICIOUS"

def test_determine_risk_file_suspicious_alone_is_safe():
    # 15 points alone stays below the 20 SUSPICIOUS threshold
    assert determine_risk_file({
        "valid": True,
        "virustotal": {"last_analysis_stats": {"malicious": 0, "suspicious": 1}}
    }) == "SAFE"

def test_determine_risk_file_not_found_in_vt():
    assert determine_risk_file({
        "valid": True, "file_type": "Unknown", "virustotal": "Not found in VT"
    }) == "UNKNOWN"

def test_determine_risk_other_safe():
    assert determine_risk_other({"valid": True, "payload": "hello"}) == "SAFE"

def test_determine_risk_other_invalid():
    assert determine_risk_other({"valid": False}) == "SUSPICIOUS"

def test_determine_risk_none_inputs():
    assert determine_risk_url(None) == "UNKNOWN"
    assert determine_risk_file(None) == "UNKNOWN"
    assert determine_risk_other(None) == "UNKNOWN"

def test_determine_risk_dispatch():
    assert determine_risk("url", url_analysis={"valid": False}) == "SUSPICIOUS"
    assert determine_risk("file", file_analysis={"valid": False}) == "SUSPICIOUS"
    assert determine_risk("unknown", other_analysis={"valid": True}) == "SAFE"
    assert determine_risk("something_else") == "UNKNOWN"
