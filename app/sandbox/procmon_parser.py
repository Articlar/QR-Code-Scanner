import csv
import io

MAX_ITEMS_PER_BUCKET = 50

FILE_OPERATIONS = {
    "WriteFile",
    "SetDispositionInformationFile",
    "SetRenameInformationFile",
}

REGISTRY_OPERATIONS = {
    "RegSetValue",
    "RegCreateKey",
    "RegDeleteValue",
    "RegDeleteKey",
}

NETWORK_OPERATIONS = {
    "TCP Connect",
    "TCP Send",
    "UDP Send",
}

def _add(bucket, value, truncated_flags, flag_key):
    if value in bucket:
        return

    if len(bucket) >= MAX_ITEMS_PER_BUCKET:
        truncated_flags[flag_key] = True
        return

    bucket.append(value)

def parse_procmon_csv(csv_text):
    processes = []
    files_touched = []
    registry_touched = []
    network_attempts = []
    truncated_flags = {}

    cleaned = (csv_text or "").lstrip("\ufeff").replace("\x00", "")
    reader = csv.DictReader(io.StringIO(cleaned))

    for row in reader:
        process_name = (row.get("Process Name") or "").strip()
        pid = (row.get("PID") or "").strip()
        operation = (row.get("Operation") or "").strip()
        path = (row.get("Path") or "").strip()

        if process_name:
            _add(processes, f"{process_name} ({pid})", truncated_flags, "processes")

        if operation in FILE_OPERATIONS and path:
            _add(files_touched, path, truncated_flags, "files_touched")

        if operation in REGISTRY_OPERATIONS and path:
            _add(registry_touched, path, truncated_flags, "registry_touched")

        if operation in NETWORK_OPERATIONS and path:
            _add(network_attempts, path, truncated_flags, "network_attempts")

    return {
        "processes": processes,
        "files_touched": files_touched,
        "registry_touched": registry_touched,
        "network_attempts": network_attempts,
        "truncated": bool(truncated_flags),
    }
