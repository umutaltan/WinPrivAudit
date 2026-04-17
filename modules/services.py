import winreg
import os

class ServiceScanner:
    """
    ServiceScanner: Scans Windows services for vulnerabilities and 
    identifies security software.
    """
    def __init__(self):
        self.report = {
            "UnquotedServicePaths": [],
            "SecuritySoftwareDetected": []
        }
        self.vulns = []
        self.vulnerable_paths = [] # Stores raw file paths for Stage 3
        self.keywords = ["Defender", "Sysmon", "CrowdStrike", "FireEye", "CarbonBlack", "McAfee", "Kaspersky", "Cortex", "Sentinel"]

    def _get_services(self):
        """
        Collects all service information from the Registry.
        """
        services = []
        path = r"SYSTEM\CurrentControlSet\Services"
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path) as key:
                for i in range(winreg.QueryInfoKey(key)[0]):
                    try:
                        service_name = winreg.EnumKey(key, i)
                        with winreg.OpenKey(key, service_name) as service_key:
                            try:
                                image_path, _ = winreg.QueryValueEx(service_key, "ImagePath")
                                services.append({"name": service_name, "path": image_path})
                            except FileNotFoundError:
                                continue
                    except OSError:
                        continue
        except Exception:
            pass
        return services

    def check_unquoted_service_paths(self):
        """
        Checks for Unquoted Service Path vulnerabilities.
        Includes SOC-standard False-Positive filters.
        """
        services = self._get_services()
        
        # Trusted system directories and files where standard users cannot write (SOC Standards)
        blacklist = ["svchost.exe", "%systemroot%", "%windir%", "c:\\windows"]

        for svc in services:
            path = svc["path"].strip()
            path_lower = path.lower()
            
            # --- FALSE-POSITIVE FILTERING LOGIC ---
            # 1. Skip if path is already quoted
            if path.startswith('"'):
                continue
            
            # 2. Skip if path contains no spaces (no vulnerability)
            if " " not in path:
                continue

            # 3. Check for blacklisted system paths that cannot be manipulated by standard users
            is_fp = False
            for item in blacklist:
                if item in path_lower:
                    is_fp = True
                    break
            
            if is_fp:
                continue

            # 4. Report only third-party or risky directory services
            msg = f"Service: {svc['name']} | Path: {path}"
            self.report["UnquotedServicePaths"].append(msg)
            self.vulnerable_paths.append(path) # Store raw path
            self.vulns.append(f"Unquoted Service Path (Third-Party/Custom): {msg}")

    def detect_security_software(self):
        """
        Detects security software (AV/EDR) running on the system.
        """
        services = self._get_services()
        for svc in services:
            for kw in self.keywords:
                if kw.lower() in svc["name"].lower() or kw.lower() in svc["path"].lower():
                    entry = f"Detected: {kw} (Service Name: {svc['name']})"
                    if entry not in self.report["SecuritySoftwareDetected"]:
                        self.report["SecuritySoftwareDetected"].append(entry)

    def run_all(self):
        self.check_unquoted_service_paths()
        self.detect_security_software()
