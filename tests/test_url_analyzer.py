import socket
import urllib.error
from unittest.mock import MagicMock, patch

from app.url_analyzer import analyze_url


def test_analyze_url_could_not_extract_domain():
    result = analyze_url("https://")

    assert result["valid"] is False
    assert result["reason"] == "Could not extract domain"


def test_analyze_url_invalid_domain():
    with patch("app.url_analyzer.check_domain", return_value=False):
        result = analyze_url("https://example")

    assert result["valid"] is False
    assert result["domain"] == "example"
    assert result["reason"] == "Invalid domain"


def test_analyze_url_success():
    mock_response = MagicMock()
    mock_response.status = 200
    mock_response.geturl.return_value = "https://example.com"

    with patch("app.url_analyzer.check_domain", return_value=True), \
         patch("app.url_analyzer.lookup_url", return_value="Clean"), \
         patch("app.url_analyzer.socket.gethostbyname", return_value="93.184.216.34"), \
         patch("app.url_analyzer.urllib.request.urlopen") as mock_urlopen:
        mock_urlopen.return_value.__enter__.return_value = mock_response
        result = analyze_url("https://example.com")

    assert result["valid"] is True
    assert result["domain"] == "example.com"
    assert result["protocol"] == "https"
    assert result["dns_resolved"] is True
    assert result["ip_address"] == "93.184.216.34"
    assert result["status_code"] == 200
    assert result["final_url"] == "https://example.com"
    assert result["redirect"] is False
    assert result["virustotal"] == "Clean"


def test_analyze_url_adds_scheme_when_missing():
    mock_response = MagicMock()
    mock_response.status = 200
    mock_response.geturl.return_value = "https://example.com"

    with patch("app.url_analyzer.check_domain", return_value=True), \
         patch("app.url_analyzer.lookup_url", return_value="Clean"), \
         patch("app.url_analyzer.socket.gethostbyname", return_value="93.184.216.34"), \
         patch("app.url_analyzer.urllib.request.urlopen") as mock_urlopen:
        mock_urlopen.return_value.__enter__.return_value = mock_response
        result = analyze_url("example.com")

    assert result["url"] == "https://example.com"
    assert result["protocol"] == "https"


def test_analyze_url_redirect():
    mock_response = MagicMock()
    mock_response.status = 200
    mock_response.geturl.return_value = "https://example.com/final"

    with patch("app.url_analyzer.check_domain", return_value=True), \
         patch("app.url_analyzer.lookup_url", return_value="Clean"), \
         patch("app.url_analyzer.socket.gethostbyname", return_value="93.184.216.34"), \
         patch("app.url_analyzer.urllib.request.urlopen") as mock_urlopen:
        mock_urlopen.return_value.__enter__.return_value = mock_response
        result = analyze_url("https://example.com")

    assert result["redirect"] is True
    assert result["final_url"] == "https://example.com/final"


def test_analyze_url_dns_not_resolved():
    with patch("app.url_analyzer.check_domain", return_value=True), \
         patch("app.url_analyzer.lookup_url", return_value="Clean"), \
         patch("app.url_analyzer.socket.gethostbyname", side_effect=socket.gaierror):
        result = analyze_url("https://example.com")

    assert result["dns_resolved"] is False
    assert result["ip_address"] is None
    assert result["status_code"] is None
    assert result["final_url"] is None


def test_analyze_url_http_error():
    error = urllib.error.HTTPError(
        "https://example.com", 404, "Not Found", None, None
    )

    with patch("app.url_analyzer.check_domain", return_value=True), \
         patch("app.url_analyzer.lookup_url", return_value="Clean"), \
         patch("app.url_analyzer.socket.gethostbyname", return_value="93.184.216.34"), \
         patch("app.url_analyzer.urllib.request.urlopen", side_effect=error):
        result = analyze_url("https://example.com")

    assert result["status_code"] == 404
    assert result["final_url"] == "https://example.com"


def test_analyze_url_url_error():
    with patch("app.url_analyzer.check_domain", return_value=True), \
         patch("app.url_analyzer.lookup_url", return_value="Clean"), \
         patch("app.url_analyzer.socket.gethostbyname", return_value="93.184.216.34"), \
         patch(
             "app.url_analyzer.urllib.request.urlopen",
             side_effect=urllib.error.URLError("timed out"),
         ):
        result = analyze_url("https://example.com")

    assert result["status_code"] is None
    assert result["final_url"] is None
