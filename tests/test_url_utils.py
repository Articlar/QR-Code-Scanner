from app.url_utils import *

def test_extract_domain():
    assert extract_domain("https://www.example.com") == "www.example.com"
    assert extract_domain("http://www.example.com") == "www.example.com"
    assert extract_domain("https://www.example.com/las") == "www.example.com"
    assert extract_domain("example.com/last") == "example.com"
    assert extract_domain("https://") is None

def test_check_domain():
    assert check_domain("example.com") is True
    assert check_domain("sub.example.com") is True
    assert check_domain("example") is False
    assert check_domain("example..com") is False
    assert check_domain("example-.com") is False
    assert check_domain("exam2@ple.com") is False
    assert check_domain("-example.com") is False
    assert check_domain("ex_ample.com") is False
    assert check_domain("www.example.com") is True

def test_resolve_domain():
    result = resolve_domain("example.com")
    assert result is not None

def test_get_http_info():
    https_status, http_status = get_http_info("example.com")

    assert isinstance(https_status, int) or https_status is None
    assert isinstance(http_status, int) or http_status is None

def test_get_certificate_info():
    result = get_certificate_info("google.com")

    assert result is not None
    assert isinstance(result, dict)

    assert "issuer" in result
    assert "subject" in result
    assert "version" in result
    assert "serial_number" in result
    assert "not_before" in result
    assert "not_after" in result

def test_is_ip_address():
    assert is_ip_address("192.168.1.1") is True
    assert is_ip_address("8.8.8.8") is True
    assert is_ip_address("example.com") is False
    assert is_ip_address("2001:4860:4860::8888") is True

def test_count_subdomains():
    assert count_subdomains("example.com") == 0
    assert count_subdomains("www.example.com") == 1
    assert count_subdomains("a.b.example.com") == 2

def test_get_domain_length():
    assert get_domain_length("example.com") == 11

def test_analyze_domain():
    result = analyze_domain("www.example.com")

    assert result["is_ip_address"] is False
    assert result["subdomain_count"] == 1
    assert result["domain_length"] == 15

    result = analyze_domain("example.com")

    assert result["is_ip_address"] is False
    assert result["subdomain_count"] == 0
    assert result["domain_length"] == 11

    result = analyze_domain("8.8.8.8")

    assert result["is_ip_address"] is True

def test_get_ip_version():
    assert get_ip_version("8.8.8.8") == 4
    assert get_ip_version("2001:4860:4860::8888") == 6
    assert get_ip_version("example.com") is None


def test_normalize_url():
    assert normalize_url("www.google.com") == "google.com"
    assert normalize_url("WWW.google.com") == "google.com"

    assert normalize_url(
        "https://www.google.com"
    ) == "https://google.com"

    assert normalize_url(
        "http://www.google.com"
    ) == "http://google.com"

    assert normalize_url(
        "https://www.google.com/login"
    ) == "https://google.com/login"

    assert normalize_url(
        "https://google.com"
    ) == "https://google.com"


def test_extract_ml_features():
    result = extract_ml_features(
        "https://example.com/login?id=123"
    )

    assert len(result) == 18

    assert result["URLLength"] > 0
    assert result["DomainLength"] == len("example.com")
    assert result["IsDomainIP"] == 0
    assert result["TLDLength"] == 3
    assert result["IsHTTPS"] == 1

    assert result["NoOfEqualsInURL"] == 1
    assert result["NoOfQMarkInURL"] == 1
    assert result["NoOfAmpersandInURL"] == 0


def test_extract_ml_features_ip():
    result = extract_ml_features(
        "http://192.168.1.1/login"
    )

    assert result["IsDomainIP"] == 1
    assert result["IsHTTPS"] == 0


def test_extract_ml_features_obfuscation():
    result = extract_ml_features(
        "https://example.com/%20admin"
    )

    assert result["HasObfuscation"] == 1
    assert result["NoOfObfuscatedChar"] == 1
    assert result["ObfuscationRatio"] > 0