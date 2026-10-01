import os

# Standardized report shape every SandboxProvider.detonate() must return,
# so procmon_parser output and the UI template don't care which backend ran.
REPORT_SCHEMA_EXAMPLE = {
    "status": "completed",  # or "timeout" / "error"
    "processes": [],
    "files_touched": [],
    "registry_touched": [],
    "network_attempts": [],
    "truncated": False,
    "error": None,
}


class SandboxProvider:
    def detonate(self, file_path, timeout=180):
        raise NotImplementedError


def get_sandbox_provider():
    provider_name = os.getenv("SANDBOX_PROVIDER", "").strip().lower()

    if provider_name == "proxmox":
        from app.sandbox.proxmox_provider import ProxmoxSandboxProvider
        return ProxmoxSandboxProvider()

    raise ValueError(
        f"Unknown or unset SANDBOX_PROVIDER: {provider_name!r} (expected \"proxmox\")"
    )
