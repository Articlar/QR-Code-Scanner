from unittest.mock import patch

from app.scan import analyze_payload, scan


def test_analyze_payload_unknown():
    result = analyze_payload("hello")

    assert result["type"] == "unknown"
    assert result["result"]["payload"] == "hello"


def test_scan_unknown():
    result = scan("hello")

    assert result["type"] == "unknown"
    assert result["risk"] == "SAFE"
    assert result["result"]["payload"] == "hello"


def test_scan_url_includes_ml_result():
    canned_url_result = {
        "valid": True,
        "url": "https://example.com",
        "domain": "example.com",
        "protocol": "https",
        "dns_resolved": True,
        "ip_address": "93.184.216.34",
        "status_code": 200,
        "final_url": "https://example.com",
        "redirect": False,
        "virustotal": {"last_analysis_stats": {"malicious": 0, "suspicious": 0}}
    }

    with patch("app.scan.analyze_url", return_value=canned_url_result), \
         patch("app.scan.predict_url_ml", return_value={"xgboost_probability": 0.95}):
        result = scan("https://example.com")

    assert result["result"]["ml"] == {"xgboost_probability": 0.95}
    assert result["risk"] == "SAFE"


def test_scan_url_invalid_domain_skips_ml():
    canned_url_result = {"valid": False, "domain": "bad..domain", "reason": "Invalid domain"}

    with patch("app.scan.analyze_url", return_value=canned_url_result), \
         patch("app.scan.predict_url_ml") as mock_predict:
        result = scan("https://bad..domain")

    mock_predict.assert_not_called()
    assert result["result"].get("ml") is None
    assert result["risk"] == "SUSPICIOUS"
