from payload_utils import classify_payload
from qr_scanner import scan_qr
from url_analyzer import analyze_url
from file_utils import detect_file_type


def tests():
    payload = scan_qr("qr.png")

    print("Payload:", payload)
    print("Type:", classify_payload(payload))

    print(analyze_url(payload))

    file_type = detect_file_type("qr.png")

    print("Actual file type:", file_type)

if __name__ == "__main__":
    tests()