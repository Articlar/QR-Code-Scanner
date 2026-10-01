from app.sandbox.procmon_parser import parse_procmon_csv, MAX_ITEMS_PER_BUCKET

HEADER = "Time of Day,Process Name,PID,Operation,Path,Result,Detail\n"


def test_parse_procmon_csv_buckets_by_operation():
    csv_text = HEADER + (
        "1:00:00 PM,malware.exe,1234,Process Create,C:\\malware.exe,SUCCESS,\n"
        "1:00:01 PM,malware.exe,1234,WriteFile,C:\\Users\\victim\\payload.dll,SUCCESS,\n"
        "1:00:02 PM,malware.exe,1234,RegSetValue,HKCU\\Software\\Run\\backdoor,SUCCESS,\n"
        "1:00:03 PM,malware.exe,1234,TCP Connect,192.0.2.1:4444,SUCCESS,\n"
    )

    result = parse_procmon_csv(csv_text)

    assert "malware.exe (1234)" in result["processes"]
    assert "C:\\Users\\victim\\payload.dll" in result["files_touched"]
    assert "HKCU\\Software\\Run\\backdoor" in result["registry_touched"]
    assert "192.0.2.1:4444" in result["network_attempts"]
    assert result["truncated"] is False


def test_parse_procmon_csv_dedupes():
    csv_text = HEADER + (
        "1:00:00 PM,malware.exe,1234,WriteFile,C:\\same.dll,SUCCESS,\n"
        "1:00:01 PM,malware.exe,1234,WriteFile,C:\\same.dll,SUCCESS,\n"
    )

    result = parse_procmon_csv(csv_text)

    assert result["files_touched"] == ["C:\\same.dll"]


def test_parse_procmon_csv_ignores_unrelated_operations():
    csv_text = HEADER + (
        "1:00:00 PM,malware.exe,1234,QueryOpen,C:\\some\\file.txt,SUCCESS,\n"
    )

    result = parse_procmon_csv(csv_text)

    assert result["files_touched"] == []
    assert result["registry_touched"] == []
    assert result["network_attempts"] == []


def test_parse_procmon_csv_caps_and_flags_truncated():
    rows = "".join(
        f"1:00:{i:02d} PM,malware.exe,1234,WriteFile,C:\\file{i}.dll,SUCCESS,\n"
        for i in range(MAX_ITEMS_PER_BUCKET + 5)
    )
    csv_text = HEADER + rows

    result = parse_procmon_csv(csv_text)

    assert len(result["files_touched"]) == MAX_ITEMS_PER_BUCKET
    assert result["truncated"] is True


def test_parse_procmon_csv_empty_input():
    result = parse_procmon_csv(HEADER)

    assert result == {
        "processes": [],
        "files_touched": [],
        "registry_touched": [],
        "network_attempts": [],
        "truncated": False,
    }
