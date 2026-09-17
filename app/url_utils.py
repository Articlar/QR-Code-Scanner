import ssl
import socket
import urllib.request
import urllib.error
from urllib.parse import urlparse
import ipaddress
import re

def count_subdomains(domain):
    parts = domain.split(".")
    return max(len(parts) - 2, 0)

def get_domain_length(domain):
    return len(domain)

def is_ip_address(address):
    try:
        ipaddress.ip_address(address)
        return True
    except ValueError:
        return False

def get_ip_version(address):
    try:
        ip = ipaddress.ip_address(address)
        return ip.version
    except ValueError:
        return None

def analyze_domain(domain):
    return {
        "is_ip_address": is_ip_address(domain),
        "subdomain_count": count_subdomains(domain),
        "domain_length": get_domain_length(domain)
    }

def analyze_url(user_input):
    if "://" not in user_input:
        user_input = "https://" + user_input
    parsed_url = urlparse(user_input)

    return {
        "url_length": len(user_input),
        "path_length": len(parsed_url.path),
        "query_length": len(parsed_url.query),
        "has_query": bool(parsed_url.query),
        "has_fragment": bool(parsed_url.fragment),
        "percent_encoded": "%" in user_input
    }

def extract_domain(user_input):
    if "://" not in user_input:
        user_input = "https://" + user_input

    parsed_url = urlparse(user_input)
    return parsed_url.hostname

def check_domain(domain):
    '''
    checkDomain takes a string value 'domain' and checks its domain format. 
    '''
    split_domains = domain.split(".")
    if "" in split_domains:
        return False # Invalid domain
    elif len(split_domains) < 2:
        return False

    allowed_chars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-"
    for part in split_domains:

        # Check for invalid characters
        for char in part:
            if char not in allowed_chars:
                return False
        # Check for leading/trailing hyphens
        if part[0] == '-' or part[-1] == '-':
            return False

    return True

def resolve_domain(domain):
    try:
        ip_address = socket.gethostbyname(domain)
        return ip_address
    except socket.gaierror:
        return None

def get_http_info(domain):
    https_url = "https://" + domain
    http_url = "http://" + domain
    try:
        with urllib.request.urlopen(https_url) as response:
            https_status = response.status
    except urllib.error.HTTPError as error:
        https_status = error.code
    except urllib.error.URLError:
        https_status = None

    try:
        with urllib.request.urlopen(http_url) as response:
            http_status = response.status
    except urllib.error.HTTPError as error:
        http_status = error.code
    except urllib.error.URLError:
        http_status = None
    return https_status, http_status

def get_certificate_info(domain):
    try:
        context = ssl.create_default_context()

        # Create HTTPS connection to get certificate information through TLS validation
        with socket.create_connection((domain, 443), timeout=5) as sock:
            with context.wrap_socket(sock, server_hostname=domain) as secure_sock:
                certificate = secure_sock.getpeercert()

        return {
            "issuer": certificate.get("issuer"),
            "subject": certificate.get("subject"),
            "version": certificate.get("version"),
            "serial_number": certificate.get("serialNumber"),
            "not_before": certificate.get("notBefore"),
            "not_after": certificate.get("notAfter")
        }

    except (socket.error, ssl.SSLError):
        return None

def extract_ml_features(user_input):
    '''Extracts URL static features to match training features that were used in ML'''
    url = user_input.strip()

    if "://" in url:
        parse_url = url
    else: 
        parse_url = "https://" + url

    parsed_url = urlparse(parse_url)
    domain = parsed_url.hostname or ""

    url_length = len(url)

    letter_count = 0
    digit_count = 0
    other_special_count = 0
    for char in url:
        if char.isalpha():
            letter_count += 1

        if char.isdigit():
            digit_count += 1

        if not char.isalnum():
            other_special_count += 1

    obfuscated_count = len(re.findall(r"%[0-9A-Fa-f]{2}", url))

    return {
        "URLLength": url_length,
        "DomainLength": len(domain),
        "IsDomainIP": int(is_ip_address(domain)),
        "TLDLength": (
            len(domain.rsplit(".", 1)[-1])
            if "." in domain
            else 0
        ),
        "NoOfSubDomain": count_subdomains(domain),
        "HasObfuscation": int(obfuscated_count > 0),
        "NoOfObfuscatedChar": obfuscated_count,
        "ObfuscationRatio": (
            obfuscated_count / url_length
            if url_length > 0
            else 0
        ),
        "NoOfLettersInURL": letter_count,
        "LetterRatioInURL": (
            letter_count / url_length
            if url_length > 0
            else 0
        ),
        "NoOfDegitsInURL": digit_count,
        "DegitRatioInURL": (
            digit_count / url_length
            if url_length > 0
            else 0
        ),
        "NoOfEqualsInURL": url.count("="),
        "NoOfQMarkInURL": url.count("?"),
        "NoOfAmpersandInURL": url.count("&"),
        "NoOfOtherSpecialCharsInURL": other_special_count,
        "SpacialCharRatioInURL": (
            other_special_count / url_length
            if url_length > 0
            else 0
        ),
        "IsHTTPS": int(parsed_url.scheme.lower() == "https")
    }
    