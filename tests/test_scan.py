from app.scan import determine_risk, analyze_payload, scan


def test_determine_risk_malicious_url():
    assert determine_risk({
        "type": "url",
        "result": {
            "valid": True,
            "virustotal": {
                "last_analysis_stats": {
                    "malicious": 1,
                    "suspicious": 0
                }
            }
        }
    }) == "MALICIOUS"

def test_determine_risk():
    assert determine_risk(None) == "UNKNOWN"

    assert determine_risk({
        "type": "url",
        "result": {
            "valid": False
        }
    }) == "SUSPICIOUS"

    assert determine_risk({
        "type": "file",
        "result": {
            "valid": True,
            "virustotal": {
                "last_analysis_stats": {
                    "malicious": 1,
                    "suspicious": 0
                }
            }
        }
    }) == "MALICIOUS"

    assert determine_risk({
        "type": "file",
        "result": {
            "valid": True,
            "virustotal": {
                "last_analysis_stats": {
                    "malicious": 0,
                    "suspicious": 1
                }
            }
        }
    }) == "SUSPICIOUS"

    assert determine_risk({
        "type": "file",
        "result": {
            "valid": True,
            "file_type": "Unknown",
            "virustotal": "Not found in VT"
        }
    }) == "UNKNOWN"

    assert determine_risk({
        "type": "url",
        "result": {
            "valid": True,
            "dns_resolved": True,
            "redirect": False
        }
    }) == "SAFE"


def test_analyze_payload_unknown():
    result = analyze_payload("hello")

    assert result["type"] == "unknown"
    assert result["result"]["payload"] == "hello"


def test_scan_unknown():
    result = scan("hello")

    assert result["type"] == "unknown"
    assert result["risk"] == "SAFE"
    assert result["result"]["payload"] == "hello"