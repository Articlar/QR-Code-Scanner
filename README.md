# QR-Code-Scanner

A Flask web app that scans a QR code and analyzes whatever it points to -
a URL or a local file - for signs of being malicious, before you open it.

## How it works

1. Upload (or camera-capture) a QR code image at `/`.
2. The decoded payload is classified as a `url` or a local `file` path
   (`app/payload_utils.py`).
3. **URLs** are checked against VirusTotal and a locally-trained XGBoost
   phishing-detection model (`app/ml.py`, `ml/trained_models/`). A live HTTP
   request to the URL itself is never made automatically - only if you click
   "Check dynamically?" on the result page, since visiting a possibly-malicious
   link automatically has its own risk (tipping off the attacker, tracking
   pixels, drive-by exploits).
4. **Files** are identified by header bytes and hashed (SHA-256), then looked
   up on VirusTotal. If it's an unrecognized Windows executable (not already
   in VirusTotal), VT's own sandbox and an optional Hybrid Analysis submission
   are kicked off automatically.
5. **Local VM sandbox detonation** (`app/sandbox/`) is opt-in only: the result
   page shows a "Run Local Sandbox Analysis?" button rather than starting it
   automatically, because it actually clones and boots a real VM on a
   configured Proxmox host - not something that should happen silently on
   every scan.

## Setup

1. Create a virtualenv and install dependencies: Flask, pyzbar, Pillow,
   requests, python-dotenv, pyOpenSSL, numpy, pandas, scikit-learn, xgboost,
   opencv-python.
2. Create a `.env` file in the project root (see `.env.example`):
   ```
   VIRUSTOTAL_API_KEY=your-virustotal-api-key
   ```
3. (Optional) To enable Hybrid Analysis submission, add:
   ```
   HYBRID_ANALYSIS_API_KEY=your-hybrid-analysis-api-key
   ```
4. (Optional) To enable local sandbox detonation, set up a Proxmox VE host
   with a template VM (see [Preparing the QEMU Guest Template](#preparing-the-qemu-guest-template)),
   then add:
   ```
   SANDBOX_PROVIDER=proxmox
   PROXMOX_HOST=your-proxmox-host-or-ip
   PROXMOX_API_TOKEN_ID=user@pam!tokenname
   PROXMOX_API_TOKEN_SECRET=xxxxxxxx-xxxx-...
   PROXMOX_NODE=pve
   PROXMOX_TEMPLATE_VMID=9000
   PROXMOX_VERIFY_SSL=false
   ```

## OPTIONAL Proxmox Setup Preparing the QEMU Guest Template

Local sandbox runs work by cloning a prepared Windows template VM on Proxmox
and controlling it through the **QEMU Guest Agent** (so no SSH or RDP access
into the guest is needed).

### 1. Create the Windows VM on Proxmox

1. Create a new Windows 10/11 VM on your Proxmox node (for example, VMID `9000`
   to match `PROXMOX_TEMPLATE_VMID`).
2. Enable **QEMU Guest Agent** in the VM's **Options** tab (or from the Proxmox
   host shell):
   ```
   qm set 9000 --agent 1
   ```
3. Attach both your Windows ISO and the **VirtIO Windows Drivers ISO**
   (`virtio-win.iso`) as CD/DVD drives, then install Windows.
4. **Isolate the network:** Attach the VM to an isolated/host-only Linux bridge
   or block access to your LAN and internet with Proxmox firewall rules so
   detonated samples cannot pivot onto your local network.

### 2. Install VirtIO Drivers and the QEMU Guest Agent

1. Inside Windows, open the mounted `virtio-win` CD drive in File Explorer.
2. Run `virtio-win-guest-tools.exe` (or install `virtio-win-gt-x64.msi` for the
   VirtIO serial/disk/network drivers and `guest-agent\qemu-ga-x86_64.msi` for
   the 64-bit guest agent), then reboot the VM.
3. Open **Services** (`services.msc`) and verify that **QEMU Guest Agent** is
   **Running** with startup type set to **Automatic**.
4. Confirm Proxmox can talk to the guest from the Proxmox host shell:
   ```
   qm agent 9000 ping
   ```
   If the agent is working, this command exits silently with no error.

### 3. Configure Procmon and the Sandbox Environment

1. Create the sandbox directory expected by `app/sandbox/` (for example,
   `C:\sandbox\`).
2. Download Sysinternals **Process Monitor** (`Procmon.exe` / `Procmon64.exe`)
   and place it inside that directory.
3. Run Procmon once interactively (or pass `-accepteula` on launch) so the
   Sysinternals EULA prompt does not hang automated captures.
4. Disable Windows Defender real-time protection, cloud-delivered protection,
   and automatic sample submission (plus Windows Update) so samples are not
   quarantined before detonation and background OS noise is minimized.

### 4. Convert to a Template and Configure API Access

1. Unmount the Windows and `virtio-win` ISOs from the VM hardware tab and shut
   down Windows cleanly.
2. Convert the VM into a template in the Proxmox web UI (**Right-click VM →
   Convert to template**) or via CLI:
   ```
   qm template 9000
   ```
3. In Proxmox (**Datacenter → Permissions → API Tokens**), create an API token
   matching `PROXMOX_API_TOKEN_ID` and `PROXMOX_API_TOKEN_SECRET` with
   privileges to clone, start, stop, destroy VMs, and invoke Guest Agent
   commands (such as `VM.Clone`, `VM.Audit`, `VM.PowerMgmt`, `VM.Allocate`,
   `VM.Monitor`, and `Datastore.AllocateSpace`).

## Running

There are two ways to start the app:

1. Run the executable launcher script in the project root (e.g., `./run.sh` or `run.bat`).
2. Or start the Flask server directly with Python:
   ```
   python -m app.gui
   ```

Serves at `https://localhost:5000` (self-signed cert - your browser will warn about this, which is expected for local development).

## Testing

```
python -m pytest
```