import winreg

class RegistryScanner:
    """
    RegistryScanner: Module for scanning Windows Registry for potential 
    Privilege Escalation vulnerabilities.
    """
    def __init__(self):
        # Report dictionary for storing findings
        self.report = {
            "AlwaysInstallElevated": [],
            "UAC_Settings": {},
            "Autologon_Credentials": {}
        }
        # Summary list of vulnerabilities for green console output
        self.vulns = []

    def _read_registry_key(self, hive, subkey, value_name):
        """
        Helper method to securely read a registry value.
        Silently manages Access Denied or File Not Found errors.
        """
        try:
            with winreg.OpenKey(hive, subkey, 0, winreg.KEY_READ) as key:
                value, reg_type = winreg.QueryValueEx(key, value_name)
                return value
        except (FileNotFoundError, PermissionError, OSError):
            return None

    def check_always_install_elevated(self):
        """
        Checks for AlwaysInstallElevated vulnerability. 
        If set to 1 in both HKLM and HKCU, MSI packages can be installed with SYSTEM privileges.
        """
        path = r"Software\Policies\Microsoft\Windows\Installer"
        value_name = "AlwaysInstallElevated"

        hklm_val = self._read_registry_key(winreg.HKEY_LOCAL_MACHINE, path, value_name)
        hkcu_val = self._read_registry_key(winreg.HKEY_CURRENT_USER, path, value_name)

        if hklm_val == 1:
            self.report["AlwaysInstallElevated"].append("Warning: Value set to 1 under HKLM.")
            self.vulns.append("AlwaysInstallElevated (HKLM - System-wide MSI elevation active)")
        if hkcu_val == 1:
            self.report["AlwaysInstallElevated"].append("Warning: Value set to 1 under HKCU.")
            self.vulns.append("AlwaysInstallElevated (HKCU - User-specific MSI elevation active)")
            
        if hklm_val == 1 and hkcu_val == 1:
            self.report["AlwaysInstallElevated"].append("CRITICAL: Both HKLM and HKCU are set to 1. System is vulnerable.")
            self.vulns.append("AlwaysInstallElevated (CRITICAL: Combined HKLM/HKCU Elevation active)")

    def check_uac_settings(self):
        """
        Checks the User Account Control (UAC) level on the system.
        """
        path = r"Software\Microsoft\Windows\CurrentVersion\Policies\System"
        
        enable_lua = self._read_registry_key(winreg.HKEY_LOCAL_MACHINE, path, "EnableLUA")
        consent_prompt = self._read_registry_key(winreg.HKEY_LOCAL_MACHINE, path, "ConsentPromptBehaviorAdmin")

        self.report["UAC_Settings"]["EnableLUA"] = enable_lua
        self.report["UAC_Settings"]["ConsentPromptBehaviorAdmin"] = consent_prompt

        if enable_lua == 0:
            self.report["UAC_Settings"]["Warning"] = "CRITICAL: UAC is completely disabled (EnableLUA=0)."
            self.vulns.append("UAC Disabled (EnableLUA=0) -> Privilege escalation will not trigger UAC prompt.")
        elif consent_prompt == 0:
            self.report["UAC_Settings"]["Warning"] = "CRITICAL: UAC does not prompt for administrators (ConsentPromptBehaviorAdmin=0)."
            self.vulns.append("UAC Auto-Elevate Active (ConsentPromptBehaviorAdmin=0) -> Silent privilege escalation!")

    def check_autologon_credentials(self):
        """
        Searches for forgotten cleartext passwords and usernames in the registry 
        used by the AutoLogon feature.
        """
        path = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"
        
        default_user = self._read_registry_key(winreg.HKEY_LOCAL_MACHINE, path, "DefaultUserName")
        default_domain = self._read_registry_key(winreg.HKEY_LOCAL_MACHINE, path, "DefaultDomainName")
        default_password = self._read_registry_key(winreg.HKEY_LOCAL_MACHINE, path, "DefaultPassword")

        if default_user:
            self.report["Autologon_Credentials"]["DefaultUserName"] = default_user
        if default_domain:
            self.report["Autologon_Credentials"]["DefaultDomainName"] = default_domain
        if default_password:
            self.report["Autologon_Credentials"]["DefaultPassword"] = default_password
            self.report["Autologon_Credentials"]["Warning"] = "CRITICAL: 'DefaultPassword' found in cleartext!"
            self.vulns.append(f"Cleartext Credential Found! User: {default_user} | Pass: {default_password}")

    def run_all(self):
        self.check_always_install_elevated()
        self.check_uac_settings()
        self.check_autologon_credentials()
