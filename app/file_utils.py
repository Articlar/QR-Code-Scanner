import hashlib
from pathlib import Path
from app.virustotal import lookup_hash

def detect_file_type(file_path):
    file_path = Path(file_path)

    if not file_path.is_file():
        return None

    with file_path.open("rb") as file:
        header = file.read(16)

    if header.startswith(b"MZ"):
        return "PE/Windows Executable"

    if header.startswith(b"%PDF"):
        return "PDF"

    if header.startswith(b"PK"):
        return "ZIP/Office Archive"

    if header.startswith(b"\x89PNG"):
        return "PNG Image"

    if header.startswith(b"\xff\xd8\xff"):
        return "JPEG Image"

    if header.startswith(b"GIF87a") or header.startswith(b"GIF89a"):
        return "GIF Image"

    return "Unknown"

def calculate_sha256(file_path):
    file_path = Path(file_path)

    if not file_path.is_file():
        return None

    sha256 = hashlib.sha256()

    with file_path.open("rb") as file:
        chunk = file.read(8192)

        while chunk:
            sha256.update(chunk)
            chunk = file.read(8192)

    return sha256.hexdigest()

def analyze_file(file_path):
    file_path = Path(file_path)

    if not file_path.is_file():
        return {
            "valid": False,
            "reason": "File not found"
        }

    file_type = detect_file_type(file_path)
    file_hash = calculate_sha256(file_path)

    vt_result = lookup_hash(file_hash)

    return {
        "valid": True,
        "filename": file_path.name,
        "file_type": file_type,
        "sha256": file_hash,
        "virustotal": vt_result
    }