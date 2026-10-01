import time
from unittest.mock import patch

from app.sandbox.jobs import start_sandbox_job, get_job_status


class FakeProvider:
    def __init__(self, report):
        self.report = report

    def detonate(self, file_path, timeout=180):
        return self.report


class ExplodingProvider:
    def detonate(self, file_path, timeout=180):
        raise RuntimeError("no VM available")


def _wait_for_terminal(job_id, timeout=2):
    deadline = time.monotonic() + timeout

    while time.monotonic() < deadline:
        status = get_job_status(job_id)

        if status["status"] not in ("pending", "running"):
            return status

        time.sleep(0.01)

    return get_job_status(job_id)


def test_start_sandbox_job_completes():
    report = {
        "status": "completed",
        "processes": ["a.exe (1)"],
        "files_touched": [],
        "registry_touched": [],
        "network_attempts": [],
        "truncated": False
    }

    with patch("app.sandbox.jobs.get_sandbox_provider", return_value=FakeProvider(report)):
        job_id = start_sandbox_job("C:\\fake\\sample.exe")
        status = _wait_for_terminal(job_id)

    assert status["status"] == "completed"
    assert status["report"] == report


def test_start_sandbox_job_handles_provider_error():
    with patch("app.sandbox.jobs.get_sandbox_provider", return_value=ExplodingProvider()):
        job_id = start_sandbox_job("C:\\fake\\sample.exe")
        status = _wait_for_terminal(job_id)

    assert status["status"] == "error"
    assert "no VM available" in status["error"]


def test_get_job_status_unknown_job_id():
    assert get_job_status("does-not-exist") is None
