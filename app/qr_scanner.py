from pyzbar.pyzbar import decode
from PIL import Image
from io import BytesIO

def scan_qr(image_bytes):
    image = Image.open(BytesIO(image_bytes))
    results = decode(image)

    if not results:
        return None

    return results[0].data.decode("utf-8").strip()
