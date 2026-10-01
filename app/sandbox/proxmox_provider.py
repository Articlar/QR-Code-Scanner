import base64
import os
import time

import requests

from app.sandbox.base import SandboxProvider
from app.sandbox.procmon_parser import parse_procmon_csv

GUEST_INPUT_PATH = "C:\\sandbox\\input"
GUEST_OUTPUT_LOG_PATH = "C:\\sandbox\\output\\log.csv"
GUEST_RUN_SCRIPT = "C:\\sandbox\\run_capture.bat"

AGENT_POLL_INTERVAL_SECONDS = 5
AGENT_BOOT_TIMEOUT_SECONDS = 180

class ProxmoxSandboxProvider(SandboxProvider):
    def __init__(self):
        self.host = os.getenv("PROXMOX_HOST")
        self.node = os.getenv("PROXMOX_NODE")
        self.template_vmid = os.getenv("PROXMOX_TEMPLATE_VMID")
        self.token_id = os.getenv("PROXMOX_API_TOKEN_ID")
        self.token_secret = os.getenv("PROXMOX_API_TOKEN_SECRET")
        self.verify_ssl = os.getenv("PROXMOX_VERIFY_SSL", "false").lower() == "true"
        self.base_url = f"https://{self.host}:8006/api2/json"

    def _headers(self):
        return {
            "Authorization": f"PVEAPIToken={self.token_id}={self.token_secret}"
        }

    def _request(self, method, path, **kwargs):
        response = requests.request(
            method,
            f"{self.base_url}{path}",
            headers=self._headers(),
            verify=self.verify_ssl,
            timeout=30,
            **kwargs
        )
        response.raise_for_status()
        return response.json().get("data")

    def _wait_for_task(self, upid, timeout=120):
        deadline = time.monotonic() + timeout

        while time.monotonic() < deadline:
            status = self._request(
                "GET", f"/nodes/{self.node}/tasks/{upid}/status"
            )

            if status.get("status") == "stopped":
                return status.get("exitstatus") == "OK"

            time.sleep(2)

        return False

    def _wait_for_guest_agent(self, vmid, timeout=AGENT_BOOT_TIMEOUT_SECONDS):
        deadline = time.monotonic() + timeout

        while time.monotonic() < deadline:
            try:
                self._request("POST", f"/nodes/{self.node}/qemu/{vmid}/agent/ping")
                return True
            except requests.RequestException:
                time.sleep(AGENT_POLL_INTERVAL_SECONDS)

        return False

    def _wait_for_exec(self, vmid, pid, timeout):
        deadline = time.monotonic() + timeout

        while time.monotonic() < deadline:
            status = self._request(
                "GET",
                f"/nodes/{self.node}/qemu/{vmid}/agent/exec-status",
                params={"pid": pid}
            )

            if status.get("exited"):
                return status

            time.sleep(2)

        return None

    def detonate(self, file_path, timeout=180):
        vmid = None

        try:
            new_vmid = int(time.time()) % 1000000
            clone_task = self._request(
                "POST",
                f"/nodes/{self.node}/qemu/{self.template_vmid}/clone",
                data={"newid": new_vmid, "full": 1, "name": f"sandbox-{new_vmid}"}
            )

            if not self._wait_for_task(clone_task):
                return {"status": "error", "error": "VM clone failed", **_empty_buckets()}

            vmid = new_vmid

            self._request("POST", f"/nodes/{self.node}/qemu/{vmid}/status/start")

            if not self._wait_for_guest_agent(vmid):
                return {"status": "error", "error": "Guest agent never came up", **_empty_buckets()}

            with open(file_path, "rb") as sample_file:
                encoded = base64.b64encode(sample_file.read()).decode()

            sample_name = os.path.basename(file_path)
            guest_sample_path = f"{GUEST_INPUT_PATH}\\{sample_name}"

            self._request(
                "POST",
                f"/nodes/{self.node}/qemu/{vmid}/agent/file-write",
                data={"file": guest_sample_path, "content": encoded, "encode": "base64"}
            )

            exec_result = self._request(
                "POST",
                f"/nodes/{self.node}/qemu/{vmid}/agent/exec",
                data={"command": [GUEST_RUN_SCRIPT, guest_sample_path]}
            )

            exit_status = self._wait_for_exec(vmid, exec_result["pid"], timeout)

            if exit_status is None:
                return {"status": "timeout", "error": None, **_empty_buckets()}

            log_result = self._request(
                "GET",
                f"/nodes/{self.node}/qemu/{vmid}/agent/file-read",
                params={"file": GUEST_OUTPUT_LOG_PATH}
            )

            csv_text = base64.b64decode(log_result["content"]).decode(errors="replace")
            report = parse_procmon_csv(csv_text)
            report["status"] = "completed"
            report["error"] = None

            return report
        except Exception as exc:
            return {"status": "error", "error": str(exc), **_empty_buckets()}
        finally:
            if vmid is not None:
                try:
                    self._request("POST", f"/nodes/{self.node}/qemu/{vmid}/status/stop")
                    self._request("DELETE", f"/nodes/{self.node}/qemu/{vmid}")
                except requests.RequestException:
                    pass  # best-effort teardown - a leaked clone is a cleanup task, not a crash


def _empty_buckets():
    return {
        "processes": [],
        "files_touched": [],
        "registry_touched": [],
        "network_attempts": [],
        "truncated": False,
    }
