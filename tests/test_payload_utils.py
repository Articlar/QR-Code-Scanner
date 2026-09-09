from app.payload_utils import (
    classify_payload
)

def test_classify_payload(tmp_path):
    qr_file = tmp_path / "qr.png"
    qr_file.touch()
    assert classify_payload(str(qr_file)) == "file"

    assert classify_payload("www.google.com") == "url"
    assert classify_payload("google.com") == "url"
    assert classify_payload("https://www.google.com") == "url"
    assert classify_payload("ww1.ge.co") == "url" 

    assert classify_payload("image") == "unknown"
