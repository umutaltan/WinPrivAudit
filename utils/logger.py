import os

# Windows sistemlerde ANSI renk kodlarının çalışması için terminali hazırla
if os.name == 'nt':
    os.system('color')

class Logger:
    GREEN = "\033[92m"
    RESET = "\033[0m"
    YELLOW = "\033[93m"
    RED = "\033[91m"

    @staticmethod
    def info(msg):
        print(f"[*] {msg}")

    @staticmethod
    def success(msg):
        print(f"[+] {msg}")

    @staticmethod
    def vuln(msg):
        # Print detected potential privilege escalation vulnerabilities in green
        print(f"[!] {Logger.GREEN}VULNERABILITY: {msg}{Logger.RESET}")

    @staticmethod
    def error(msg):
        print(f"[-] {Logger.RED}{msg}{Logger.RESET}")
