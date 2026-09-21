from unittest.mock import MagicMock, patch

from app.virustotal import (
    submit_file_for_analysis,
    get_analysis_status,
    get_file_behaviours,
)


def test_submit_file_for_analysis(tmp_path):
    sample = tmp_path / "sample.exe"
    sample.write_bytes(b"MZ")

    mock_response = MagicMock()
    mock_response.json.return_value = {"data": {"type": "analysis", "id": "abc123"}}

    with patch("app.virustotal.requests.post", return_value=mock_response):
        analysis_id = submit_file_for_analysis(sample)

    assert analysis_id == "abc123"


def test_get_analysis_status_completed():
    mock_response = MagicMock()
    mock_response.json.return_value = {
        "data": {
            "attributes": {
                "status": "completed",
                "stats": {"malicious": 2, "harmless": 60}
            }
        }
    }

    with patch("app.virustotal.requests.get", return_value=mock_response):
        result = get_analysis_status("abc123")

    assert result == {"status": "completed", "stats": {"malicious": 2, "harmless": 60}}


def test_get_file_behaviours_found():
    mock_response = MagicMock()
    mock_response.status_code = 200
    mock_response.json.return_value = {
        "data": [
            {
                "attributes": {
                    "sandbox_name": "CAPEv2",
                    "verdicts": ["MALWARE"],
                    "tags": ["persistence"]
                }
            }
        ]
    }

    with patch("app.virustotal.requests.get", return_value=mock_response):
        result = get_file_behaviours("deadbeef")

    assert result == [{
        "sandbox_name": "CAPEv2",
        "verdicts": ["MALWARE"],
        "tags": ["persistence"]
    }]


def test_get_file_behaviours_not_found():
    mock_response = MagicMock()
    mock_response.status_code = 404

    with patch("app.virustotal.requests.get", return_value=mock_response):
        result = get_file_behaviours("deadbeef")

    assert result == []
