import struct
from unittest.mock import patch
from app.file_utils import *

def _build_pe_bytes(magic):
    pe_offset = 0x40
    dos_stub = bytearray(pe_offset)
    dos_stub[0:2] = b"MZ"
    struct.pack_into("<I", dos_stub, 0x3C, pe_offset)

    coff_header = struct.pack("<HHIIIHH", 0x8664, 0, 0, 0, 0, 0, 0)
    optional_header_magic = struct.pack("<H", magic)

    return bytes(dos_stub) + b"PE\x00\x00" + coff_header + optional_header_magic


def test_detect_file_type(tmp_path):
    test_files = (
        (".exe", b"MZ", "Win64"),  # truncated MZ - falls back to Win64
        (".pdf", b"%PDF", "PDF"),
        (".zip", b"PK", "ZIP/Office Archive"),
        (".png", b"\x89PNG", "PNG Image"),
        (".jpg", b"\xff\xd8\xff", "JPEG Image"),
        (".gif", b"GIF89a", "GIF Image"),
        (".txt", b"hello", "Unknown"),
        (".elf", b"\x7fELF" + b"\x00" * 12, "ELF"),
    )

    for extension, header, expected in test_files:
        test_file = tmp_path / f"file{extension}"
        test_file.write_bytes(header)

        assert detect_file_type(test_file) == expected


def test_detect_file_type_pe32_is_win32(tmp_path):
    test_file = tmp_path / "win32.exe"
    test_file.write_bytes(_build_pe_bytes(0x10B))

    assert detect_file_type(test_file) == "Win32"


def test_detect_file_type_pe32_plus_is_win64(tmp_path):
    test_file = tmp_path / "win64.exe"
    test_file.write_bytes(_build_pe_bytes(0x20B))

    assert detect_file_type(test_file) == "Win64"


def test_detect_file_type_missing_file(tmp_path):
    test_file = tmp_path / "missing.exe"

    assert detect_file_type(test_file) is None


def test_calculate_sha256(tmp_path):
    test_file = tmp_path / "test.txt"
    test_file.write_bytes(b"hello")

    result = calculate_sha256(test_file)

    assert isinstance(result, str)
    assert len(result) == 64
    assert result == (
        "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
    )


def test_calculate_sha256_missing_file(tmp_path):
    test_file = tmp_path / "missing.txt"

    assert calculate_sha256(test_file) is None

def test_analyze_file(tmp_path):
    test_file = tmp_path / "test.exe"
    test_file.write_bytes(b"MZ")

    with patch("app.file_utils.lookup_hash", return_value="Not found in VT"), \
         patch("app.file_utils.submit_file_for_analysis", return_value="analysis-id"), \
         patch("app.file_utils.submit_file_to_hybrid_analysis", return_value=None):
        result = analyze_file(test_file)

    assert result["valid"] is True
    assert result["filename"] == "test.exe"
    assert result["file_type"] == "Win64"
    assert isinstance(result["sha256"], str)
    assert len(result["sha256"]) == 64
    assert result["virustotal"] == "Not found in VT"
    assert result["dynamic_analysis"] == {
        "vt_analysis_id": "analysis-id",
        "vt_file_hash": result["sha256"],
        "hybrid_job_id": None,
        "file_path": str(test_file)
    }


def test_analyze_file_does_not_auto_start_local_sandbox(tmp_path):
    test_file = tmp_path / "test.exe"
    test_file.write_bytes(b"MZ")

    with patch("app.file_utils.lookup_hash", return_value="Not found in VT"), \
         patch("app.file_utils.submit_file_for_analysis", return_value=None), \
         patch("app.file_utils.submit_file_to_hybrid_analysis", return_value=None), \
         patch("app.sandbox.jobs.start_sandbox_job") as mock_start_sandbox_job:
        analyze_file(test_file)

    mock_start_sandbox_job.assert_not_called()


def test_analyze_file_non_executable_skips_dynamic_analysis(tmp_path):
    test_file = tmp_path / "test.pdf"
    test_file.write_bytes(b"%PDF")

    with patch("app.file_utils.lookup_hash", return_value="Not found in VT"), \
         patch("app.file_utils.submit_file_for_analysis") as mock_submit:
        result = analyze_file(test_file)

    mock_submit.assert_not_called()
    assert "dynamic_analysis" not in result


def test_analyze_file_missing_file(tmp_path):
    test_file = tmp_path / "missing.exe"

    result = analyze_file(test_file)

    assert result["valid"] is False
    assert result["reason"] == "File not found"