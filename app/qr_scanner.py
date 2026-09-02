import cv2
from pyzbar.pyzbar import decode
from PIL import Image


def scan_qr(image_path):
    image = Image.open(image_path)

    results = decode(image)

    if not results:
        return None

    return results[0].data.decode("utf-8").strip()


def scan_qr_camera():
    camera = cv2.VideoCapture(0, cv2.CAP_DSHOW)

    if not camera.isOpened():
        return None, "Camera could not be opened."

    while True:
        success, frame = camera.read()

        if not success:
            camera.release()
            cv2.destroyAllWindows()
            return None, "Could not read camera frame."

        cv2.imshow("QR Security Scanner - Camera", frame)

        key = cv2.waitKey(1) & 0xFF

        # Press SPACE to scan the current frame
        if key == ord(" "):
            results = decode(frame)

            if results:
                payload = results[0].data.decode("utf-8").strip()

                camera.release()
                cv2.destroyAllWindows()

                return payload, None

            print("No QR code detected.")

        # Press Q to cancel
        if key == ord("q"):
            camera.release()
            cv2.destroyAllWindows()

            return None, "Camera scan cancelled."