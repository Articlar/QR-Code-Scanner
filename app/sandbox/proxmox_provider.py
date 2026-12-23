import base64
import hashlib
import json
import os
import re
import time
import traceback
from datetime import datetime, timezone
from pathlib import Path

import requests

from app.sandbox.base import SandboxProvider
from app.sandbox.procmon_parser import parse_procmon_csv

GUEST_INPUT_PATH = "C:\\sandbox\\input"
GUEST_OUTPUT_LOG_PATH = "C:\\sandbox\\output\\log.csv"
GUEST_RUN_SCRIPT = "C:\\sandbox\\run_capture.bat"

AGENT_POLL_INTERVAL_SECONDS = 5
AGENT_BOOT_TIMEOUT_SECONDS = 180
UPLOAD_CHUNK_CHARS = 40000  # Safely under Proxmox's 61,440-char file-write limit

DEFAULT_LOG_DIR = Path(__file__).resolve().parents[2] / "sandbox_logs"

CAPTURE_SCRIPT = "\r\n".join([
    "@echo off",
    "cd /d C:\\sandbox",
    'start "" Procmon64.exe /AcceptEula /Quiet /Minimized /BackingFile C:\\sandbox\\output\\trace.pml',
    "ping -n 4 127.0.0.1 >nul",
    'start "" "%~1"',
    "ping -n 21 127.0.0.1 >nul",
    "Procmon64.exe /Terminate",
    "ping -n 4 127.0.0.1 >nul",
    "Procmon64.exe /AcceptEula /Quiet /OpenLog C:\\sandbox\\output\\trace.pml /SaveAs C:\\sandbox\\output\\log.csv",
]) + "\r\n"


class ProxmoxSandboxProvider(SandboxProvider):
    def __init__(self):
        self.host = os.getenv("PROXMOX_HOST")
        self.node = os.getenv("PROXMOX_NODE")
        self.template_vmid = os.getenv("PROXMOX_TEMPLATE_VMID")
        self.token_id = os.getenv("PROXMOX_API_TOKEN_ID")
        self.token_secret = os.getenv("PROXMOX_API_TOKEN_SECRET")
        self.verify_ssl = os.getenv("PROXMOX_VERIFY_SSL", "false").lower() == "true"
        self.base_url = f"https://{self.host}:8006/api2/json"
        self.log_dir = Path(os.getenv("SANDBOX_LOG_DIR", str(DEFAULT_LOG_DIR)))

    def _headers(self):
        return {
            "Authorization": f"PVEAPIToken={self.token_id}={self.token_secret}"
        }

    def _request(self, method, path, **kwargs):
        request_timeout = kwargs.pop("request_timeout", 30)
        response = requests.request(
            method,
            f"{self.base_url}{path}",
            headers=self._headers(),
            verify=self.verify_ssl,
            timeout=request_timeout,
            **kwargs,
        )
        if not response.ok:
            raise requests.HTTPError(
                f"Proxmox {method} {path} failed ({response.status_code}): {response.text}",
                response=response,
            )
        return response.json().get("data")

    def _get_vm_status(self, vmid):
        try:
            info = self._request("GET", f"/nodes/{self.node}/qemu/{vmid}/status/current")
            return info.get("status"), info.get("qmpstatus")
        except Exception as exc:
            print(f"[sandbox] Could not read status for VM {vmid}: {exc}")
            return None, None

    def _wait_for_task(self, upid, timeout=180, poll_interval=2):
        """Wait for a Proxmox task UPID. Pass timeout=None to wait indefinitely."""
        deadline = None if timeout is None else time.monotonic() + timeout

        while True:
            status = self._request(
                "GET", f"/nodes/{self.node}/tasks/{upid}/status"
            )

            if status.get("status") == "stopped":
                exit_status = status.get("exitstatus")
                if exit_status == "OK":
                    return True
                raise RuntimeError(f"Proxmox task failed ({upid}): {exit_status}")

            if deadline is not None and time.monotonic() >= deadline:
                raise TimeoutError(
                    f"Timed out waiting for Proxmox task ({upid}) after {timeout}s"
                )

            time.sleep(poll_interval)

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
                params={"pid": pid},
            )

            if status.get("exited"):
                return status

            time.sleep(2)

        return None

    def _write_guest_file(
        self, vmid, guest_path, content, retries=4, unique_on_retry=False
    ):
        last_err = None
        base, ext = os.path.splitext(guest_path)

        for attempt in range(1, retries + 1):
            target_path = (
                f"{base}_a{attempt}{ext}"
                if (unique_on_retry and attempt > 1)
                else guest_path
            )
            try:
                self._request(
                    "POST",
                    f"/nodes/{self.node}/qemu/{vmid}/agent/file-write",
                    data={"file": target_path, "content": content, "encode": 1},
                    request_timeout=60,
                )
                return target_path
            except requests.RequestException as exc:
                last_err = exc
                err_text = str(exc).lower()
                status, qmpstatus = self._get_vm_status(vmid)
                print(
                    f"[sandbox] file-write failed for {target_path} "
                    f"(attempt {attempt}/{retries}, status={status}, qmpstatus={qmpstatus}): {exc}"
                )

                if status and status != "running":
                    raise RuntimeError(
                        f"VM {vmid} is not running (status={status}, qmpstatus={qmpstatus})"
                    ) from exc
                if qmpstatus and qmpstatus in ("io-error", "paused", "internal-error"):
                    raise RuntimeError(
                        f"VM {vmid} halted with qmpstatus={qmpstatus} "
                        "(check local-lvm space with 'lvs -a')"
                    ) from exc

                is_transient = (
                    isinstance(exc, requests.Timeout)
                    or "guest agent is not running" in err_text
                    or "timeout" in err_text
                    or "being used by another process" in err_text
                )
                if not is_transient:
                    raise

                if attempt < retries:
                    print(f"[sandbox] Waiting for guest agent to recover on VM {vmid}...")
                    self._wait_for_guest_agent(vmid, timeout=45)
                    time.sleep(2)

        raise last_err

    def _upload_sample(self, vmid, file_path, guest_sample_path):
        self._ensure_guest_dirs(vmid)

        with open(file_path, "rb") as sample_file:
            raw = sample_file.read()

        encoded = base64.b64encode(raw).decode("ascii")
        chunks = [
            encoded[i : i + UPLOAD_CHUNK_CHARS]
            for i in range(0, len(encoded), UPLOAD_CHUNK_CHARS)
        ]
        print(
            f"[sandbox] Uploading {os.path.basename(file_path)} "
            f"({len(raw)} bytes, {len(chunks)} chunks)..."
        )

        uploaded_parts = []
        for part_index, chunk in enumerate(chunks):
            part_path = f"{GUEST_INPUT_PATH}\\part_{part_index:05d}.b64"
            written_path = self._write_guest_file(
                vmid, part_path, chunk, unique_on_retry=True
            )
            uploaded_parts.append(written_path)
            time.sleep(0.25)

        manifest_path = self._write_guest_file(
            vmid,
            f"{GUEST_INPUT_PATH}\\parts.txt",
            "\r\n".join(uploaded_parts) + "\r\n",
            unique_on_retry=True,
        )

        safe_dir = GUEST_INPUT_PATH.replace("'", "''")
        safe_manifest = manifest_path.replace("'", "''")
        safe_dst = guest_sample_path.replace("'", "''")
        ps_cmd = (
            f"$dir = '{safe_dir}'; "
            f"$manifest = '{safe_manifest}'; "
            f"$out = '{safe_dst}'; "
            f"$sb = New-Object System.Text.StringBuilder; "
            f"foreach ($p in (Get-Content -LiteralPath $manifest)) {{ "
            f"  $p = $p.Trim(); "
            f"  if ($p) {{ [void]$sb.Append([IO.File]::ReadAllText($p)) }} "
            f"}}; "
            f"[IO.File]::WriteAllBytes($out, [Convert]::FromBase64String($sb.ToString())); "
            f"Get-ChildItem -LiteralPath $dir -Filter 'part_*.b64' -ErrorAction SilentlyContinue | Remove-Item -Force -ErrorAction SilentlyContinue; "
            f"Remove-Item -LiteralPath $manifest -Force -ErrorAction SilentlyContinue"
        )

        exec_result = self._request(
            "POST",
            f"/nodes/{self.node}/qemu/{vmid}/agent/exec",
            json={"command": ["powershell.exe", "-NoProfile", "-Command", ps_cmd]},
        )
        ps_status = self._wait_for_exec(vmid, exec_result["pid"], timeout=60)
        if ps_status is None:
            raise TimeoutError("Timed out reassembling uploaded sample inside guest VM")

        exit_code = ps_status.get("exitcode", 0)
        if exit_code != 0:
            err_text = (ps_status.get("err-data") or "").strip()
            out_text = (ps_status.get("out-data") or "").strip()
            raise RuntimeError(
                f"Failed to reassemble sample in guest VM (exit {exit_code}): "
                f"stderr={err_text or '(empty)'} | stdout={out_text or '(empty)'}"
            )

    def _ensure_guest_dirs(self, vmid):
        output_dir = GUEST_OUTPUT_LOG_PATH.rsplit("\\", 1)[0]
        dirs = [GUEST_INPUT_PATH, output_dir]
        escaped = [d.replace("'", "''") for d in dirs]
        quoted_dirs = ", ".join(f"'{d}'" for d in escaped)

        ps_cmd = f"New-Item -ItemType Directory -Force -Path {quoted_dirs} | Out-Null"
        exec_result = self._request(
            "POST",
            f"/nodes/{self.node}/qemu/{vmid}/agent/exec",
            json={"command": ["powershell.exe", "-NoProfile", "-Command", ps_cmd]},
        )
        status = self._wait_for_exec(vmid, exec_result["pid"], timeout=30)
        if status is None:
            raise TimeoutError("Timed out creating sandbox directories inside guest VM")

        exit_code = status.get("exitcode", 0)
        if exit_code != 0:
            err_text = (status.get("err-data") or "").strip()
            out_text = (status.get("out-data") or "").strip()
            raise RuntimeError(
                f"Failed to create sandbox directories (exit {exit_code}): "
                f"stderr={err_text or '(empty)'} | stdout={out_text or '(empty)'}"
            )

    def _upload_run_script(self, vmid):
        print(f"[sandbox] Uploading {GUEST_RUN_SCRIPT}...")
        self._write_guest_file(vmid, GUEST_RUN_SCRIPT, CAPTURE_SCRIPT)

    def _log_prefix(self, vmid, file_path, sample_sha256):
        stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        stem = re.sub(r"[^A-Za-z0-9._-]+", "_", Path(file_path).stem).strip("._") or "sample"
        return f"{stamp}_{vmid}_{stem}_{sample_sha256[:12]}"

    def _save_raw_csv(self, prefix, csv_text):
        try:
            self.log_dir.mkdir(parents=True, exist_ok=True)
            csv_path = self.log_dir / f"{prefix}.csv"
            csv_path.write_text(csv_text, encoding="utf-8", errors="replace")
            return str(csv_path)
        except OSError as exc:
            print(f"[sandbox] Warning: could not save raw CSV log: {exc}")
            return None

    def _save_json_report(self, prefix, report):
        try:
            self.log_dir.mkdir(parents=True, exist_ok=True)
            json_path = self.log_dir / f"{prefix}.json"
            json_path.write_text(
                json.dumps(report, indent=2, default=str),
                encoding="utf-8",
            )
            return str(json_path)
        except OSError as exc:
            print(f"[sandbox] Warning: could not save JSON report: {exc}")
            return None

    def _destroy_vm(self, vmid, clone_upid=None, clone_finished=False, retries=3):
        # 1. Cancel and wait if the clone task is still running (prevents "VM is locked")
        if clone_upid and not clone_finished:
            try:
                self._request("DELETE", f"/nodes/{self.node}/tasks/{clone_upid}")
            except Exception as exc:
                print(f"[sandbox] Could not cancel clone task {clone_upid}: {exc}")
            try:
                self._wait_for_task(clone_upid, timeout=60)
            except Exception as exc:
                print(f"[sandbox] Clone task {clone_upid} wait ended with: {exc}")

        # 2. Stop VM and wait for the stop task to finish before deleting
        try:
            stop_upid = self._request(
                "POST", f"/nodes/{self.node}/qemu/{vmid}/status/stop"
            )
            if stop_upid:
                self._wait_for_task(stop_upid, timeout=120)
        except Exception as exc:
            print(f"[sandbox] Stop failed for VM {vmid} (may already be stopped): {exc}")

        # 3. Delete VM + disks and wait for deletion to finish, retrying if locked
        last_err = None
        for attempt in range(1, retries + 1):
            try:
                del_upid = self._request(
                    "DELETE",
                    f"/nodes/{self.node}/qemu/{vmid}",
                    params={"purge": 1, "destroy-unreferenced-disks": 1},
                )
                if del_upid:
                    self._wait_for_task(del_upid, timeout=120)
                print(f"[sandbox] Destroyed VM {vmid}")
                return
            except Exception as exc:
                last_err = exc
                print(
                    f"[sandbox] Delete attempt {attempt}/{retries} failed for VM {vmid}: {exc}"
                )
                time.sleep(3)

        print(f"[sandbox] Failed to destroy VM {vmid}: {last_err}")

    def detonate(self, file_path, timeout=180):
        vmid = None
        clone_upid = None
        clone_finished = False
        raw_csv_path = None

        try:
            new_vmid = 900000 + (int(time.time() * 1000) % 100000)
            clone_upid = self._request(
                "POST",
                f"/nodes/{self.node}/qemu/{self.template_vmid}/clone",
                data={
                    "newid": new_vmid,
                    "full": 0,  # Linked clone (fast, minimal LVM-thin usage)
                    "name": f"sandbox-{new_vmid}",
                },
            )
            # Track immediately so finally: always cleans up even if waiting fails
            vmid = new_vmid

            self._wait_for_task(clone_upid, timeout=180)
            clone_finished = True

            start_upid = self._request(
                "POST", f"/nodes/{self.node}/qemu/{vmid}/status/start"
            )
            if start_upid:
                self._wait_for_task(start_upid, timeout=120)

            if not self._wait_for_guest_agent(vmid):
                return {
                    **_empty_buckets(),
                    "status": "error",
                    "error": "Guest agent never came up",
                }

            sample_sha256 = _sha256_file(file_path)
            sample_name = os.path.basename(file_path)
            guest_sample_path = f"{GUEST_INPUT_PATH}\\{sample_name}"
            self._upload_sample(vmid, file_path, guest_sample_path)
            self._upload_run_script(vmid)

            exec_result = self._request(
                "POST",
                f"/nodes/{self.node}/qemu/{vmid}/agent/exec",
                json={"command": ["cmd.exe", "/c", GUEST_RUN_SCRIPT, guest_sample_path]},
            )

            exit_status = self._wait_for_exec(vmid, exec_result["pid"], timeout)
            if exit_status is None:
                return {**_empty_buckets(), "status": "timeout", "error": None}

            exit_code = exit_status.get("exitcode", 0)
            stdout = (exit_status.get("out-data") or "").strip()
            stderr = (exit_status.get("err-data") or "").strip()
            print(
                f"[sandbox] run_capture exit={exit_code} "
                f"stdout={stdout!r} stderr={stderr!r}"
            )

            if exit_code != 0:
                return {
                    **_empty_buckets(),
                    "status": "error",
                    "error": (
                        f"run_capture.bat failed (exit {exit_code}). "
                        f"stderr: {stderr or '(empty)'} | stdout: {stdout or '(empty)'}"
                    ),
                }

            log_result = self._request(
                "GET",
                f"/nodes/{self.node}/qemu/{vmid}/agent/file-read",
                params={"file": GUEST_OUTPUT_LOG_PATH},
                request_timeout=60,
            )

            csv_text = log_result.get("content") or ""

            # Save raw CSV before parsing so it's preserved even if parsing fails
            prefix = self._log_prefix(vmid, file_path, sample_sha256)
            raw_csv_path = self._save_raw_csv(prefix, csv_text)

            report = parse_procmon_csv(csv_text)
            report["truncated"] = bool(report.get("truncated")) or bool(
                log_result.get("truncated")
            )
            report["status"] = "completed"
            report["error"] = None
            report["vmid"] = vmid
            report["sample_name"] = sample_name
            report["sample_sha256"] = sample_sha256
            report["raw_csv_path"] = raw_csv_path
            report["report_path"] = str(self.log_dir / f"{prefix}.json")

            saved_json = self._save_json_report(prefix, report)
            report["report_path"] = saved_json
            if saved_json:
                print(f"[sandbox] Saved logs: csv={raw_csv_path} json={saved_json}")

            return report
        except Exception as exc:
            traceback.print_exc()
            if vmid is not None:
                status, qmpstatus = self._get_vm_status(vmid)
                print(
                    f"[sandbox] Error on VM {vmid} (status={status}, qmpstatus={qmpstatus}): {exc}"
                )
            return {
                **_empty_buckets(),
                "status": "error",
                "error": str(exc),
                "raw_csv_path": raw_csv_path,
            }
        finally:
            if vmid is not None:
                self._destroy_vm(
                    vmid,
                    clone_upid=clone_upid,
                    clone_finished=clone_finished,
                )


def _sha256_file(file_path):
    digest = hashlib.sha256()
    with open(file_path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _empty_buckets():
    return {
        "processes": [],
        "files_touched": [],
        "registry_touched": [],
        "network_attempts": [],
        "truncated": False,
        "raw_csv_path": None,
        "report_path": None,
    }