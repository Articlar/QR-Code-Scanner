from urllib.parse import urlparse

def classify_payload(payload):
    payload = payload.strip()

    parsed = urlparse(payload)

    if parsed.scheme in ("http", "https") and parsed.netloc:
        return "url"

    if payload.startswith(("www.",)):
        return "url"

    if "." in payload and " " not in payload:
        return "url"

    return "unknown"
