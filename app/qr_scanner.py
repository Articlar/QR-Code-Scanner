import cv2
from pyzbar.pyzbar import decode
from PIL import Image
from io import BytesIO

def scan_qr(image_bytes):
    image = Image.open(BytesIO(image_bytes))
    results = decode(image)

    if not results:
        return None

    return results[0].data.decode("utf-8").strip()

def scan_qr_camera():
    camera = cv2.VideoCapture(0, cv2.CAP_DSHOW)

    if not camera.isOpened():
        return None, "Camera could not be opened."

    camera.set(cv2.CAP_PROP_FRAME_WIDTH, 1280)
    camera.set(cv2.CAP_PROP_FRAME_HEIGHT, 720)

    while True:
        success, frame = camera.read()

        if not success:
            camera.release()
            cv2.destroyAllWindows()
            return None, "Could not read camera frame."

        # Show the normal camera image
        cv2.imshow("QR Security Scanner - Camera", frame)

        # Try the original image
        results = decode(frame)

        if results:
            payload = results[0].data.decode("utf-8").strip()

            camera.release()
            cv2.destroyAllWindows()

            return payload, None

        # Try grayscaling image
        gray = cv2.cvtColor(frame, cv2.COLOR_BGR2GRAY)

        results = decode(gray)

        if results:
            payload = results[0].data.decode("utf-8").strip()

            camera.release()
            cv2.destroyAllWindows()

            return payload, None

        # Press Q to cancel
        if cv2.waitKey(1) & 0xFF == ord("q"):
            camera.release()
            cv2.destroyAllWindows()

            return None, "Camera scan cancelled."