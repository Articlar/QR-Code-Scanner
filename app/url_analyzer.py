import socket
import urllib.request
import urllib.parse
import urllib.error
from pathlib import Path

from app.url_utils import check_domain
from app.virustotal import lookup_url
from app.ml import predict_url_ml

EXECUTABLE_EXTENSIONS = {
    ".exe", ".dll", ".msi", ".bat", ".cmd", ".scr",
    ".ps1", ".vbs", ".js", ".jar", ".apk", ".elf", ".bin"
}

def analyze_url(url):
    url = url.strip()

    if not url.startswith(("https://", "http://")):
        url = "https://" + url

    parsed = urllib.parse.urlparse(url)
    domain = parsed.hostname

    if not domain:
        return {
            "valid": False,
            "reason": "Could not extract domain"
        }

    #Validate domain
    domain_valid = check_domain(domain) == True

    if not domain_valid:
        return {
            "valid": False,
            "domain": domain,
            "reason": "Invalid domain"
        }

    ml_result = predict_url_ml(url)
    virustotal = lookup_url(url)

    try:
        ip_address = socket.gethostbyname(domain)
        dns_resolved = True
    except socket.gaierror:
        ip_address = None
        dns_resolved = False

    is_executable_link = Path(parsed.path.lower()).suffix in EXECUTABLE_EXTENSIONS

    return {
        "valid": True,
        "url": url,
        "domain": domain,
        "protocol": parsed.scheme,
        "dns_resolved": dns_resolved,
        "ip_address": ip_address,
        "status_code": None,
        "final_url": None,
        "redirect": False,
        "dynamic_checked": False,
        "is_executable_link": is_executable_link,  # <-- ADDED
        "virustotal": virustotal,
        "ml": ml_result
    }

def check_url_status(url):
    """
    Makes a live HTTP request to `url` and returns status/redirect info.
    Only ever called on explicit user opt-in (the "Check dynamically?"
    button) - never automatically from analyze_url(), since visiting a
    possibly-malicious URL ourselves has its own risk (tipping off the
    attacker, tracking, drive-by exploits).
    """
    try:
        request = urllib.request.Request(
            url,
            headers={"User-Agent": "QR-Security-Scanner/1.0"}
        )

        with urllib.request.urlopen(request, timeout=5) as response:
            final_url = response.geturl()

            return {
                "status_code": response.status,
                "final_url": final_url,
                "redirect": final_url != url
            }
    except urllib.error.HTTPError as error:
        return {
            "status_code": error.code,
            "final_url": error.url,
            "redirect": False
        }
    except (urllib.error.URLError, TimeoutError):
        return {
            "status_code": None,
            "final_url": None,
            "redirect": False
        }
