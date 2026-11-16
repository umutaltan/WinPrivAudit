# WinPrivAudit v1.0

WinPrivAudit is a modular Windows Privilege Escalation auditing tool designed for security professionals and system administrators. It performs a comprehensive scan of common configuration weaknesses and suggests potential exploitability through chain analysis.

## Features

### 🛡️ Stage 1: Registry Audit
- **AlwaysInstallElevated**: Checks if MSI packages can be installed with SYSTEM privileges.
- **UAC Settings**: Analyzes User Account Control configurations (`EnableLUA`, `ConsentPromptBehaviorAdmin`).
- **Autologon Credentials**: Searches for plaintext passwords stored in the registry.

### ⚙️ Stage 2: Service Analysis
- **Unquoted Service Paths**: Identifies services with unquoted executable paths containing spaces.
- **SOC-Standard Filters**: Implements specialized filters to ignore default Windows services (e.g., `svchost.exe`, `C:\Windows`) to reduce false positives.
- **Security Software Detection**: Identifies installed EDR/AV solutions (Defender, Sysmon, CrowdStrike, etc.).

### 🚨 Stage 3: ACL Permission Audit
- **Folder Permission Check**: Chained with Stage 2, it automatically checks if unquoted service directories are writable by standard users (`Users`, `Everyone`, `Authenticated Users`).
- **icacls Integration**: Uses native Windows `icacls` to perform real-time permission analysis without external dependencies.

## Installation

No external dependencies are required. The tool runs on pure Python 3.x using built-in libraries (`winreg`, `subprocess`, `os`, `json`).

```bash
git clone https://github.com/umutaltan/WinPrivAudit.git
cd WinPrivAudit
python winprivaudit.py
```

## Usage

Run the main script to start the full audit:

```bash
python winprivaudit.py
```

After completion, a detailed report will be generated as `winprivaudit_report.json`.

## Sample Output

```json
{
    "version": "1.0",
    "scan_time": "2026-04-17 19:27:37",
    "results": {
        "registry_audit": {
            "AlwaysInstallElevated": [],
            "UAC_Settings": {
                "EnableLUA": 1,
                "ConsentPromptBehaviorAdmin": 5
            },
            "Autologon_Credentials": {}
        },
        "service_audit": {
            "UnquotedServicePaths": [
                "Service: ExampleSvc | Path: C:\\Program Files (x86)\\Example Vendor\\Example Service\\ExampleHost.exe"
            ],
            "SecuritySoftwareDetected": [
                "Detected: Defender (Service Name: MDCoreSvc)",
                "Detected: Defender (Service Name: WdNisSvc)",
                "Detected: Defender (Service Name: WinDefend)"
            ]
        },
        "permission_audit": {
            "WritableDirectories": []
        }
    }
}
```

An unquoted service path is only exploitable when the `permission_audit` stage also reports that directory as writable by a standard user — the tool chains the two checks automatically.

## Project Structure

- `winprivaudit.py`: The main orchestrator and entry point.
- `modules/`: Contains separate audit logic for Registry, Services, and Permissions.
- `utils/logger.py`: Handles professional console output and color-coded logging.

## Disclaimer

This tool is for educational and authorized security auditing purposes only. Unauthorized use against systems you do not have permission to test is illegal and unethical.

## License

MIT — see [LICENSE](LICENSE).

---
**Author:** [umutaltan](https://github.com/umutaltan)
**Version:** 1.0
