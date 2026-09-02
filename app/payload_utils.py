from urllib.parse import urlparse
from pathlib import Path

def classify_payload(payload):
    payload = payload.strip()

    parsed = urlparse(payload)

    if parsed.scheme in ("http", "https") and parsed.netloc:
        return "url"

    if payload.startswith(("www.",)):
        return "url"

    if "." in payload and " " not in payload:
        return "url"

    if parsed.scheme == "file":
        return "file"

    if Path(payload).is_file():
        return "file"
    
    return "unknown"
