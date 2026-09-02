import socket
from urllib.parse import urlparse

from url_utils import check_domain

def analyze_url(url):
    url = url.strip()

    if not url.startswith(("https://", "http://")):
        url = "https://" + url

    parsed = urlparse(url)
    domain = parsed.hostname

    if not domain:
        return {
            "valid": False,
            "reason": "Could not execute domain"
        }

    #Validate domain
    domain_valid = check_domain(domain) == 0

    if not domain_valid:
        return {
            "valid": False,
            "domain": domain,  
            "reason": "Invalid domain"
        }

    try:
        ip_address = socket.gethostbyname(domain)
        dns_resolved = True
    except socket.gaierror:
        ip_address = None
        dns_resolved = False

    return {
        "valid": True,
        "url": url,
        "domain": domain,
        "protocol": parsed.scheme,
        "dns_resolved": dns_resolved,
        "ip_address": ip_address
    }