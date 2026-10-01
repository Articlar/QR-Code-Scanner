import hashlib
import struct
from pathlib import Path
from app.virustotal import lookup_hash, submit_file_for_analysis
from app.hybrid_analysis import submit_file as submit_file_to_hybrid_analysis
from app.sandbox.jobs import start_sandbox_job

def _detect_pe_bitness(file_path):
    try:
        with file_path.open("rb") as file:
            file.seek(0x3C)
            pe_offset = struct.unpack("<I", file.read(4))[0]

            file.seek(pe_offset)
            if file.read(4) != b"PE\x00\x00":
                return "Win64"

            file.seek(pe_offset + 24)  # PE signature (4) + COFF header (20)
            magic = struct.unpack("<H", file.read(2))[0]

            return "Win32" if magic == 0x10B else "Win64"
    except (OSError, struct.error):
        return "Win64"

def detect_file_type(file_path):
    file_path = Path(file_path)

    if not file_path.is_file():
        return None

    with file_path.open("rb") as file:
        header = file.read(16)

    if header.startswith(b"\x7fELF"):
        return "ELF"

    if header.startswith(b"MZ"):
        return _detect_pe_bitness(file_path)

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

    result = {
        "valid": True,
        "filename": file_path.name,
        "file_type": file_type,
        "sha256": file_hash,
        "virustotal": vt_result
    }

    if file_type in ("Win32", "Win64") and vt_result == "Not found in VT":
        result["dynamic_analysis"] = _start_dynamic_analysis(file_path, file_hash)

    return result

def _start_dynamic_analysis(file_path, file_hash):
    vt_analysis_id = None
    hybrid_job_id = None
    sandbox_job_id = None

    try:
        vt_analysis_id = submit_file_for_analysis(file_path)
    except Exception:
        pass

    try:
        hybrid_job_id = submit_file_to_hybrid_analysis(file_path)
    except Exception:
        pass

    try:
        sandbox_job_id = start_sandbox_job(file_path)
    except Exception:
        pass

    return {
        "vt_analysis_id": vt_analysis_id,
        "vt_file_hash": file_hash,
        "hybrid_job_id": hybrid_job_id,
        "sandbox_job_id": sandbox_job_id
    }