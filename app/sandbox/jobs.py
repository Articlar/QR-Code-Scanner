import copy
import threading
import uuid

from app.sandbox.base import get_sandbox_provider

_JOBS = {}
_LOCK = threading.Lock()
_SANDBOX_LOCK = threading.Lock()


def start_sandbox_job(file_path):
    job_id = str(uuid.uuid4())

    with _LOCK:
        _JOBS[job_id] = {"status": "pending", "report": None, "error": None}

    def _run():
        with _SANDBOX_LOCK:
            with _LOCK:
                _JOBS[job_id]["status"] = "running"

            try:
                provider = get_sandbox_provider()
                report = provider.detonate(file_path)

                with _LOCK:
                    _JOBS[job_id].update(
                        status=report.get("status", "completed"),
                        report=report,
                        error=report.get("error"),
                    )
            except Exception as exc:
                with _LOCK:
                    _JOBS[job_id].update(status="error", error=str(exc))

    threading.Thread(target=_run, daemon=True).start()
    return job_id


def get_job_status(job_id):
    with _LOCK:
        job = _JOBS.get(job_id)
        return copy.deepcopy(job) if job is not None else None