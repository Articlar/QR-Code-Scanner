from payload_utils import classify_payload
from qr_scanner import scan_qr
from url_utils import analyze_url

payload = scan_qr("qr.png")

print("Payload:", payload)
print("Type:", classify_payload(payload))