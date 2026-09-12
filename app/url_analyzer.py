import socket
import urllib.request
import urllib.parse
import urllib.error

from app.url_utils import check_domain
from app.virustotal import lookup_url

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

    virustotal = lookup_url(url)

    try:
        ip_address = socket.gethostbyname(domain)
        dns_resolved = True
    except socket.gaierror:
        ip_address = None
        dns_resolved = False

    status_code = None
    final_url = None
    redirect = False

    if dns_resolved:
        try:
            request = urllib.request.Request(
                url,
                headers={"User-Agent": "QR-Security-Scanner/1.0"}
            )

            with urllib.request.urlopen(request, timeout=5) as response:
                status_code = response.status
                final_url = response.geturl()
                redirect = final_url != url
        except urllib.error.HTTPError as error:
            status_code = error.code
            final_url = error.url

        except (urllib.error.URLError, TimeoutError):
            pass
    
    return {
        "valid": True,
        "url": url,
        "domain": domain,
        "protocol": parsed.scheme,
        "dns_resolved": dns_resolved,
        "ip_address": ip_address,
        "status_code": status_code,
        "final_url": final_url,
        "redirect": redirect,
        "virustotal": virustotal
    }
