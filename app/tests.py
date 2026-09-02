from payload_utils import classify_payload
from qr_scanner import scan_qr
from url_analyzer import analyze_url
from file_utils import detect_file_type
from file_utils import analyze_file
from virustotal import lookup_hash
from scan import scan


def tests():
    payload = scan_qr("qr.png")

    print("Payload:", payload)
    print("Type:", classify_payload(payload))

    print(analyze_url(payload))

    file_type = detect_file_type("qr.png")

    print("Actual file type:", file_type)

    result = analyze_file("qr.png")

    print("File Analysis:")

    for key, value in result.items():
        print(f"{key}: {value}")

    print(result["sha256"])

    print(lookup_hash("275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"))

    print(scan(r"\QR-Scanner\qr.png"))
if __name__ == "__main__":
    tests()