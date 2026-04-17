import subprocess
import os

class PermissionScanner:
    """
    PermissionScanner: Analyzes file and directory permissions (ACL) to 
    identify writable directories.
    """
    def __init__(self):
        self.report = {
            "WritableDirectories": []
        }
        self.vulns = []
        # Risky groups to be checked
        self.risky_groups = ["BUILTIN\\Users", "Everyone", "Authenticated Users"]
        # Critical permissions: (W)rite, (M)odify, (F)ullControl
        self.critical_perms = ["(W)", "(M)", "(F)"]

    def _check_path_permissions(self, folder_path):
        """
        Checks the permissions of a path using icacls.
        """
        if not os.path.exists(folder_path):
            return None

        try:
            # Run icacls command (Windows built-in)
            result = subprocess.run(
                f'icacls "{folder_path}"', 
                capture_output=True, 
                text=True, 
                encoding='cp850' # Windows console encoding
            )
            return result.stdout
        except Exception:
            return None

    def check_directory_permissions(self, service_paths):
        """
        Checks the directory permissions of paths originating from Stage 2.
        """
        # Track checked directories to avoid duplication
        checked_dirs = set()

        for full_path in service_paths:
            # ImagePath may contain parameters; extract the parent directory of the binary
            target_dir = os.path.dirname(full_path.replace('"', ''))
            
            if not target_dir or target_dir in checked_dirs:
                continue
                
            checked_dirs.add(target_dir)
            stdout = self._check_path_permissions(target_dir)

            if stdout:
                is_vulnerable = False
                found_group = ""
                found_perm = ""

                # Search for risky groups and permissions in output
                for group in self.risky_groups:
                    if group in stdout:
                        # Group found, check for permissions
                        for perm in self.critical_perms:
                            if f"{group}:" in stdout and perm in stdout.split(f"{group}:")[1].split('\n')[0]:
                                is_vulnerable = True
                                found_group = group
                                found_perm = perm
                                break
                    if is_vulnerable: break

                if is_vulnerable:
                    msg = f"🚨 CRITICAL: Writable Directory Permission Found! | Group: {found_group} | Perm: {found_perm} | Path: {target_dir}"
                    self.report["WritableDirectories"].append({
                        "path": target_dir,
                        "group": found_group,
                        "permission": found_perm,
                        "raw_output": stdout.strip()
                    })
                    self.vulns.append(msg)

    def run_all(self, service_paths):
        if service_paths:
            self.check_directory_permissions(service_paths)
