import json
import os
import sys
from datetime import datetime

# Add module paths
sys.path.append(os.path.dirname(os.path.abspath(__file__)))

from modules.registry import RegistryScanner
from modules.services import ServiceScanner
from modules.permissions import PermissionScanner
from utils.logger import Logger

BANNER = r"""
  __      __.__      __________        .__                .___.__  __   
 /  \    /  \__| ____\______   \_______|__|__  _______  __| _/|__|/  |_ 
 \   \/\/   /  |/    \|     ___/\_  __ \  \  \/ /\__  \/ __ | |  \   __\
  \        /|  |   |  \    |     |  | \/  |\   /  / __ \/_/ / |  ||  |  
   \__/\  / |__|___|  /____|     |__|  |__| \_/  (____  /____ |__|||__|  
        \/          \/                                \/     \/          
                          Windows Privilege Escalation Auditor v1.0
                          Created by: Umut
"""

class WinPrivAuditEngine:
    """
    WinPrivAuditEngine: Main orchestrator engine managing all scanning modules,
    data flow, and centralized reporting.
    """
    def __init__(self):
        self.start_time = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        self.reg_scanner = RegistryScanner()
        self.svc_scanner = ServiceScanner()
        self.perm_scanner = PermissionScanner()
        self.report_data = {
            "version": "1.0",
            "scan_time": self.start_time,
            "results": {}
        }

    def print_banner(self):
        # Print banner in green
        print(f"{Logger.GREEN}{BANNER}{Logger.RESET}")

    def run(self):
        self.print_banner()
        Logger.info(f"Audit Started: {self.start_time}\n")

        # --- STAGE 1: REGISTRY ---
        Logger.info("[*] Stage 1: Initiating Registry Scan...")
        self.reg_scanner.run_all()
        Logger.success("[+] Registry audit completed.")

        # --- STAGE 2: SERVICES ---
        Logger.info("[*] Stage 2: Initiating Windows Service Analysis...")
        self.svc_scanner.run_all()
        Logger.success("[+] Service analysis completed.")

        # --- STAGE 3: PERMISSIONS (CHAINED DATA FLOW) ---
        Logger.info("[*] Stage 3: Initiating ACL Permission Audit...")
        vulnerable_paths = self.svc_scanner.vulnerable_paths
        
        if vulnerable_paths:
            Logger.info(f"    - Checking exploitability for {len(vulnerable_paths)} potential paths...")
            self.perm_scanner.run_all(vulnerable_paths)
            Logger.success("[+] Permission audit completed.")
        else:
            Logger.info("    - No risky service paths found. Stage 3 skipped.")

        self._finalize_report()

    def _finalize_report(self):
        """
        Merges data from all modules and generates the final report.
        """
        print("\n" + "="*60)
        Logger.info("AUDIT RESULTS SUMMARY")
        print("="*60)

        # Output all vulnerabilities to console
        all_vulns = self.reg_scanner.vulns + self.svc_scanner.vulns + self.perm_scanner.vulns
        
        if all_vulns:
            for v in all_vulns:
                Logger.vuln(v)
        else:
            Logger.info("No critical vulnerabilities detected.")

        # Detect Security Software
        if self.svc_scanner.report["SecuritySoftwareDetected"]:
            print("\n[*] Active Security Products/EDR:")
            for sw in self.svc_scanner.report["SecuritySoftwareDetected"]:
                print(f"  - {sw}")

        # Prepare Report Data
        self.report_data["results"] = {
            "registry_audit": self.reg_scanner.report,
            "service_audit": self.svc_scanner.report,
            "permission_audit": self.perm_scanner.report
        }

        # Save to File
        filename = "winprivaudit_report.json"
        try:
            with open(filename, "w", encoding="utf-8") as f:
                json.dump(self.report_data, f, indent=4, ensure_ascii=False)
            print(f"\n[+] Final Report Generated: {os.path.abspath(filename)}")
        except Exception as e:
            Logger.error(f"Error saving report: {e}")

def main():
    try:
        engine = WinPrivAuditEngine()
        engine.run()
    except KeyboardInterrupt:
        Logger.error("\n[!] Stopped by user.")
    except Exception as e:
        Logger.error(f"\n[!] Unexpected error: {e}")

if __name__ == "__main__":
    main()
