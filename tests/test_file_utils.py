from unittest.mock import patch
from app.file_utils import *

def test_detect_file_type(tmp_path):
    test_files = (
        (".exe", b"MZ", "PE/Windows Executable"),
        (".pdf", b"%PDF", "PDF"),
        (".zip", b"PK", "ZIP/Office Archive"),
        (".png", b"\x89PNG", "PNG Image"),
        (".jpg", b"\xff\xd8\xff", "JPEG Image"),
        (".gif", b"GIF89a", "GIF Image"),
        (".txt", b"hello", "Unknown"),
    )

    for extension, header, expected in test_files:
        test_file = tmp_path / f"file{extension}"
        test_file.write_bytes(header)

        assert detect_file_type(test_file) == expected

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

    with patch(
        "app.file_utils.lookup_hash",
        return_value="Not found in VT"
    ):
        result = analyze_file(test_file)

    assert result["valid"] is True
    assert result["filename"] == "test.exe"
    assert result["file_type"] == "PE/Windows Executable"
    assert isinstance(result["sha256"], str)
    assert len(result["sha256"]) == 64
    assert result["virustotal"] == "Not found in VT"


def test_analyze_file_missing_file(tmp_path):
    test_file = tmp_path / "missing.exe"

    result = analyze_file(test_file)

    assert result["valid"] is False
    assert result["reason"] == "File not found"