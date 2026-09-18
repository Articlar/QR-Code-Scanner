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
