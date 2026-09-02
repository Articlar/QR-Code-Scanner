
from qr_scanner import scan_qr_camera
payload, error = scan_qr_camera()

if error:
    print(error)
else:
    print("Payload:", payload)
