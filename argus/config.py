from dotenv import load_dotenv
load_dotenv()

import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent

APP_NAME    = "argus.ai"
APP_VERSION = "2.0"
APP_TAGLINE = "Automated Reverse Engineering Intelligence"
APP_SHORT   = "argus.ai"

OUTPUT_DIR = BASE_DIR / "output"
YARA_RULES_DIR = BASE_DIR / "yara_rules"
DATA_DIR = BASE_DIR / "data"
COMMUNITY_RULES_DIR = BASE_DIR / "yara_rules" / "community"
ENABLE_COMMUNITY_RULES = True

LLM_API_KEY = os.environ.get("GLM_API_KEY", os.environ.get("OPENAI_API_KEY", "sk-B3HzcfHFe5IVfap9k13p-g"))
LLM_BASE_URL = os.environ.get("LLM_BASE_URL", "https://api.ai.oac/v1")
LLM_MODEL = os.environ.get("LLM_MODEL", "Basic_no_think")
CHAT_MODEL = os.environ.get("CHAT_MODEL", "Basic_no_think")
CHAT_MAX_HISTORY = 20
LLM_VERIFY_SSL = os.environ.get("LLM_VERIFY_SSL", "true").lower() == "true"

SECRET_KEY = os.environ.get("FLASK_SECRET_KEY", "")

DB_PATH = DATA_DIR / "argus.db"

GHIDRA_INSTALL_DIR = os.path.expanduser(os.environ.get("GHIDRA_INSTALL_DIR") or "~/Downloads/ghidra_12.1_PUBLIC")
os.environ["GHIDRA_INSTALL_DIR"] = GHIDRA_INSTALL_DIR
GHIDRA_ENABLED = os.environ.get("GHIDRA_ENABLED", "auto")

VIKOR_THRESHOLD = 0.85
SCC_SIZE_LIMIT = 20
LLM_MAX_CHARS = int(os.environ.get("LLM_MAX_CHARS", "20000"))

LARGE_FILE_THRESHOLD = int(os.environ.get("LARGE_FILE_THRESHOLD", "50"))
LARGE_FILE_GHIDRA_TIMEOUT = int(os.environ.get("LARGE_FILE_GHIDRA_TIMEOUT", "1800")) #1800 seconds provide to ghidra before crashing
LARGE_FILE_MAX_FUNCTIONS = int(os.environ.get("LARGE_FILE_MAX_FUNCTIONS", "5000"))
LARGE_FILE_BFS_BASE_DEPTH = int(os.environ.get("LARGE_FILE_BFS_BASE_DEPTH", "2"))
LARGE_FILE_BFS_MAX_DEPTH = int(os.environ.get("LARGE_FILE_BFS_MAX_DEPTH", "5"))
LARGE_FILE_ENTROPY_GATE = float(os.environ.get("LARGE_FILE_ENTROPY_GATE", "7.2"))
LARGE_FILE_CONCURRENCY = int(os.environ.get("LARGE_FILE_CONCURRENCY", "1"))
MAX_CONCURRENT_JOBS = int(os.environ.get("MAX_CONCURRENT_JOBS", "2"))
SECTION_ENTROPY_SAMPLE_SIZE = int(os.environ.get("SECTION_ENTROPY_SAMPLE_SIZE", "16")) * 1024 * 1024
STRING_EXTRACT_MAX = int(os.environ.get("STRING_EXTRACT_MAX", "50000"))
STRING_EXTRACT_CHUNK_SIZE = int(os.environ.get("STRING_EXTRACT_CHUNK_SIZE", "4")) * 1024 * 1024
MAX_STRING_LENGTH = int(os.environ.get("MAX_STRING_LENGTH", "4096"))

PIPELINE_PARALLEL = os.environ.get("PIPELINE_PARALLEL", "true").lower() == "true"
PIPELINE_MAX_WORKERS = int(os.environ.get("PIPELINE_MAX_WORKERS", "4"))

LLM_FUNCTION_MAX_FUNCS = int(os.environ.get("LLM_FUNCTION_MAX_FUNCS", "300"))
FUNCTION_COUNT_THRESHOLD = int(os.environ.get("FUNCTION_COUNT_THRESHOLD", "500"))

SUSPICIOUS_KEYWORDS = [
    "decrypt", "encrypt", "inject", "hook", "payload", "dispatch",
    "alloc", "virtual", "process", "thread", "registry", "key",
    "socket", "connect", "send", "recv", "download", "upload",
    "persist", "startup", "mutex", "token", "privilege", "dump",
    "capture", "screen", "keylog", "clipboard", "wipe", "delete",
    "shell", "exec", "command", "system", "base64", "decode",
]

MITRE_TTP_DB = {
    "T1059": {
        "name": "Command and Scripting Interpreter",
        "tactic": "Execution",
        "keywords": ["ShellExecute", "CreateProcess", "WinExec", "cmd.exe", "powershell.exe", "wscript", "cscript", "system("],
    },
    "T1059.001": {
        "name": "Command and Scripting Interpreter: PowerShell",
        "tactic": "Execution",
        "keywords": ["powershell", "PowerShell", "ps1", "IEX", "Invoke-Expression"],
    },
    "T1059.003": {
        "name": "Command and Scripting Interpreter: Windows Command Shell",
        "tactic": "Execution",
        "keywords": ["cmd.exe", "cmd /c", "command.com"],
    },
    "T1106": {
        "name": "Native API",
        "tactic": "Execution",
        "keywords": ["NtCreateFile", "NtOpenProcess", "NtWriteFile", "NtReadFile", "NtProtectVirtualMemory", "NtCreateThread", "NtQueueApcThread", "RtlCreateUserThread", "GetCurrentProcess", "GetSystemMetrics", "GetActiveWindow", "ShowWindow", "SetFocus"],
    },
    "T1204": {
        "name": "User Execution",
        "tactic": "Execution",
        "keywords": ["User Execution", "malicious link", "malicious attachment", "malicious file"],
    },
    "T1566": {
        "name": "Phishing",
        "tactic": "Initial Access",
        "keywords": ["phishing", "spearphishing", "malicious attachment", "malicious link"],
    },
    "T1566.001": {
        "name": "Phishing: Spearphishing Attachment",
        "tactic": "Initial Access",
        "keywords": ["malicious attachment", "spearphishing attachment", ".exe", ".doc", ".xls"],
    },
    "T1547": {
        "name": "Boot or Logon Autostart Execution",
        "tactic": "Persistence",
        "keywords": ["autostart", "startup", "AutoStartUp", "CurrentVersion\\Run", "RunOnce", "Winlogon"],
    },
    "T1547.001": {
        "name": "Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder",
        "tactic": "Persistence",
        "keywords": ["CurrentVersion\\Run", "CurrentVersion\\RunOnce", "setAutoStartUpRegistry", "RegSetValueExW"],
    },
    "T1136": {
        "name": "Create Account",
        "tactic": "Persistence",
        "keywords": ["CreateAccount", "net user", "net localgroup"],
    },
    "T1055": {
        "name": "Process Injection",
        "tactic": "Privilege Escalation",
        "keywords": ["VirtualAlloc", "WriteProcessMemory", "CreateRemoteThread", "OpenProcess", "VirtualAllocEx", "NtUnmapViewOfSection"],
    },
    "T1055.001": {
        "name": "Process Injection: Dynamic-link Library Injection",
        "tactic": "Privilege Escalation",
        "keywords": ["VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread", "LoadLibrary"],
    },
    "T1055.012": {
        "name": "Process Injection: Process Hollowing",
        "tactic": "Privilege Escalation",
        "keywords": ["NtUnmapViewOfSection", "CreateProcess", "SUSPENDED", "ResumeThread"],
    },
    "T1068": {
        "name": "Exploitation for Privilege Escalation",
        "tactic": "Privilege Escalation",
        "keywords": ["exploit", "EoP", "privilege escalation exploit", "kernel exploit"],
    },
    "T1134": {
        "name": "Access Token Manipulation",
        "tactic": "Privilege Escalation",
        "keywords": ["AdjustTokenPrivileges", "OpenProcessToken", "LookupPrivilegeValue", "ImpersonateLoggedOnUser"],
    },
    "T1134.001": {
        "name": "Access Token Manipulation: Token Impersonation/Theft",
        "tactic": "Privilege Escalation",
        "keywords": ["AdjustTokenPrivileges", "OpenProcessToken", "DuplicateTokenEx", "ImpersonateLoggedOnUser"],
    },
    "T1548": {
        "name": "Abuse Elevation Control Mechanism",
        "tactic": "Privilege Escalation",
        "keywords": ["AdjustTokenPrivileges", "CreateProcessWithTokenW", "DuplicateToken", "DuplicateTokenEx"],
    },
    "T1548.002": {
        "name": "Abuse Elevation Control Mechanism: Bypass User Account Control",
        "tactic": "Privilege Escalation",
        "keywords": ["IsUserAnAdmin", "CheckTokenMembership", "OpenProcessToken", "SHELLEXECUTEINFO"],
    },
    "T1027": {
        "name": "Obfuscated Files or Information",
        "tactic": "Defense Evasion",
        "keywords": ["PACKED/VIRTUALIZED STUB", "UPX", "Themida", "VMProtect", "ASPack", "confuser"],
    },
    "T1027.002": {
        "name": "Obfuscated Files or Information: Software Packing",
        "tactic": "Defense Evasion",
        "keywords": ["PACKED/VIRTUALIZED STUB", "UPX", "Themida", "VMProtect", "ASPack", "packed", "virtualized"],
    },
    "T1027.007": {
        "name": "Obfuscated Files or Information: Dynamic API Resolution",
        "tactic": "Defense Evasion",
        "keywords": ["LoadLibrary", "GetProcAddress", "FreeLibrary", "GetModuleHandle", "GetModuleFileName"],
    },
    "T1070": {
        "name": "Indicator Removal",
        "tactic": "Defense Evasion",
        "keywords": ["DeleteFile", "remove(", "unlink", "SetFileAttributes", "ClearEventLog"],
    },
    "T1070.004": {
        "name": "Indicator Removal: File Deletion",
        "tactic": "Defense Evasion",
        "keywords": ["DeleteFile", "DeleteFileW", "remove(", "unlink", "silentDelete"],
    },
    "T1036": {
        "name": "Masquerading",
        "tactic": "Defense Evasion",
        "keywords": ["SetFileAttributes", "svchost", "explorer", "hide", "HIDE_APP", "taskmgr"],
    },
    "T1140": {
        "name": "Deobfuscate/Decode Files or Information",
        "tactic": "Defense Evasion",
        "keywords": ["unpack", "decrypt", "decode", "xor", "Base64", "Rot13", "decompress"],
    },
    "T1112": {
        "name": "Modify Registry",
        "tactic": "Defense Evasion",
        "keywords": ["RegSetValue", "RegOpenKey", "RegDeleteValue", "RegCreateKey", "RegSetValueExW", "RegOpenKeyExW", "RegDeleteValueW", "RegCloseKey", "RegCreateKeyExW"],
    },
    "T1056": {
        "name": "Input Capture",
        "tactic": "Credential Access",
        "keywords": ["GetAsyncKeyState", "GetKeyState", "SetWindowsHookEx", "MapVirtualKey", "keylog"],
    },
    "T1056.001": {
        "name": "Input Capture: Keylogging",
        "tactic": "Credential Access",
        "keywords": ["GetAsyncKeyState", "SetWindowsHookEx", "GetKeyState", "MapVirtualKey", "keylog"],
    },
    "T1003": {
        "name": "OS Credential Dumping",
        "tactic": "Credential Access",
        "keywords": ["LSASS", "SAM", "wdigest", "msv1_0", "CryptUnprotectData", "LsaCallUntrustedMode", "SamConnect", "SamQuerySampler"],
    },
    "T1082": {
        "name": "System Information Discovery",
        "tactic": "Discovery",
        "keywords": ["GetSystemMetrics", "GetVersion", "GetVersionEx", "GetComputerName", "GetUserName", "hostname"],
    },
    "T1083": {
        "name": "File and Directory Discovery",
        "tactic": "Discovery",
        "keywords": ["FindFirstFile", "FindNextFile", "GetWindowsDirectory", "SHGetFolderPath", "GetSystemDirectory"],
    },
    "T1046": {
        "name": "Network Service Discovery",
        "tactic": "Discovery",
        "keywords": ["scan", "port scan", "SMB", "NBT", "network discovery"],
    },
    "T1210": {
        "name": "Exploitation of Remote Services",
        "tactic": "Lateral Movement",
        "keywords": ["psexec", "WMI", "WinRM", "remote exploit", "SMB", "EternalBlue"],
    },
    "T1113": {
        "name": "Screen Capture",
        "tactic": "Collection",
        "keywords": ["GetDC", "BitBlt", "StretchBlt", "CopyFromScreen", "screenshot"],
    },
    "T1123": {
        "name": "Audio Capture",
        "tactic": "Collection",
        "keywords": ["waveInOpen", "waveInStart", "waveInPrepareHeader", "microphone"],
    },
    "T1005": {
        "name": "Data from Local System",
        "tactic": "Collection",
        "keywords": ["file stealing", "data theft", "sensitive data collection"],
    },
    "T1071": {
        "name": "Application Layer Protocol",
        "tactic": "Command and Control",
        "keywords": ["InternetConnect", "HttpOpenRequest", "HttpSendRequest", "InternetReadFile", "InternetWriteFile", "InternetOpen"],
    },
    "T1071.001": {
        "name": "Application Layer Protocol: Web Protocols",
        "tactic": "Command and Control",
        "keywords": ["InternetConnect", "HttpOpenRequest", "HttpSendRequest", "InternetReadFile", "InternetWriteFile"],
    },
    "T1105": {
        "name": "Ingress Tool Transfer",
        "tactic": "Command and Control",
        "keywords": ["URLDownloadToFile", "WinHttpSendRequest", "WinHttpGetProxyForUrl", "InternetOpenUrl"],
    },
    "T1095": {
        "name": "Non-Application Layer Protocol",
        "tactic": "Command and Control",
        "keywords": ["WSAStartup", "socket", "bind(", "listen(", "connect(", "send(", "recv(", "WSASocket"],
    },
    "T1041": {
        "name": "Exfiltration Over C2 Channel",
        "tactic": "Exfiltration",
        "keywords": ["send(", "recv(", "upload", "InternetWriteFile"],
    },
    "T1048": {
        "name": "Exfiltration Over Alternative Protocol",
        "tactic": "Exfiltration",
        "keywords": ["exfiltration", "alternative protocol", "FTP", "SFTP", "SCP"],
    },
    "T1498": {
        "name": "Network Denial of Service",
        "tactic": "Impact",
        "keywords": ["DoS", "denial of service", "SYN flood", "DDoS"],
    },
    "T1486": {
        "name": "Data Encrypted for Impact",
        "tactic": "Impact",
        "keywords": ["CryptEncrypt", "BCryptEncrypt", "encrypt_file", "WNCRY", ".locked", ".encrypted", "ransom"],
    },
    "T1489": {
        "name": "System Shutdown/Reboot",
        "tactic": "Impact",
        "keywords": ["ExitWindowsEx", "shutdown", "reboot", "InitiateSystemShutdown", "NtShutdownSystem"],
    },
    "T1490": {
        "name": "Inhibit System Recovery",
        "tactic": "Impact",
        "keywords": ["vssadmin", "wbadmin", "DeleteShadow", "bcdedit", "delete shadows", "shadowcopy", "wmic shadowcopy delete"],
    },
    "T1003.001": {
        "name": "OS Credential Dumping: LSASS Memory",
        "tactic": "Credential Access",
        "keywords": ["OpenProcess", "ReadProcessMemory", "MiniDumpWriteDump", "lsass.exe", "sekurlsa", "mimikatz", "procdump", "SeDebugPrivilege"],
    },
    "T1010": {
        "name": "Application Window Discovery",
        "tactic": "Discovery",
        "keywords": ["FindWindowA", "FindWindowW", "EnumWindows", "EnumChildWindows", "GetWindowTextA", "GetWindowTextW", "GetClassName", "ollydbg", "x64dbg", "ida", "wireshark", "processhacker", "procmon", "fiddler", "pestudio"],
    },
    "T1012": {
        "name": "Query Registry",
        "tactic": "Discovery",
        "keywords": ["RegOpenKeyEx", "RegQueryValueEx", "RegEnumKey", "RegEnumValue", "RegCloseKey", "CurrentVersion\\Run", "CurrentControlSet", "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion"],
    },
    "T1047": {
        "name": "Windows Management Instrumentation",
        "tactic": "Execution",
        "keywords": ["CoCreateInstance", "IWbemServices", "IWbemLocator", "Win32_ShadowCopy", "wmic", "WMI"],
    },
    "T1055.003": {
        "name": "Process Injection: Thread Execution Hijacking",
        "tactic": "Privilege Escalation",
        "keywords": ["CreateRemoteThread", "VirtualAllocEx", "WriteProcessMemory", "VirtualProtectEx", "NtCreateThreadEx", "OpenProcess"],
    },
    "T1055.015": {
        "name": "Process Injection: ListPlanting",
        "tactic": "Privilege Escalation",
        "keywords": ["CreateFileMapping", "MapViewOfFile", "NtCreateSection", "NtMapViewOfSection", "ZwMapViewOfSection"],
    },
    "T1057": {
        "name": "Process Discovery",
        "tactic": "Discovery",
        "keywords": ["EnumProcesses", "Process32FirstW", "Process32NextW", "CreateToolhelp32Snapshot", "NtQuerySystemInformation", "tasklist", "pslist"],
    },
    "T1070.001": {
        "name": "Indicator Removal: Clear Windows Event Logs",
        "tactic": "Defense Evasion",
        "keywords": ["ClearEventLog", "OpenEventLog", "CloseEventLog", "wevtutil", "Security", "System", "Application"],
    },
    "T1071.004": {
        "name": "Application Layer Protocol: DNS",
        "tactic": "Command and Control",
        "keywords": ["gethostbyname", "getaddrinfo", "DnsQuery_A", "DnsQuery_W", "WSALookupServiceBegin"],
    },
    "T1115": {
        "name": "Clipboard Data",
        "tactic": "Collection",
        "keywords": ["OpenClipboard", "GetClipboardData", "SetClipboardData", "CloseClipboard", "EmptyClipboard"],
    },
    "T1136.001": {
        "name": "Create Account: Local Account",
        "tactic": "Persistence",
        "keywords": ["NetUserAdd", "NetLocalGroupAddMembers", "NetUserSetInfo", "net user", "net localgroup", "administrators"],
    },
    "T1480": {
        "name": "Execution Guardrails",
        "tactic": "Defense Evasion",
        "keywords": ["CreateMutex", "CreateMutexEx", "OpenMutex", "ERROR_ALREADY_EXISTS"],
    },
    "T1497.001": {
        "name": "Virtualization/Sandbox Evasion: System Checks",
        "tactic": "Defense Evasion",
        "keywords": ["IsDebuggerPresent", "CheckRemoteDebuggerPresent", "NtQueryInformationProcess", "OutputDebugString", "QueryPerformanceCounter", "GetTickCount", "GetTickCount64", "ProcessDebugPort"],
    },
    "T1497.003": {
        "name": "Virtualization/Sandbox Evasion: Time Based Evasion",
        "tactic": "Defense Evasion",
        "keywords": ["Sleep", "NtDelayExecution", "WaitForSingleObject", "SetTimer", "GetTickCount64"],
    },
    "T1543.003": {
        "name": "Create or Modify System Process: Windows Service",
        "tactic": "Persistence",
        "keywords": ["OpenSCManager", "CreateService", "StartService", "ChangeServiceConfig", "SERVICE_AUTO_START", "binPath"],
    },
    "T1559.001": {
        "name": "Inter-Process Communication: Named Pipes",
        "tactic": "Execution",
        "keywords": ["CreateNamedPipe", "ConnectNamedPipe", "WaitNamedPipe", "CallNamedPipe", "\\\\.\\pipe\\", "\\pipe\\"],
    },
    "T1049": {
        "name": "System Network Connections",
        "tactic": "Discovery",
        "keywords": ["socket", "connect", "getpeername", "getsockname", "WSAConnect"],
    },
    "T1087": {
        "name": "Account Discovery",
        "tactic": "Discovery",
        "keywords": ["NetUserEnum", "NetUserGetInfo", "NetLocalGroupEnum", "LookupAccountName", "LookupAccountSid"],
    },
    "T1135": {
        "name": "Network Share Discovery",
        "tactic": "Discovery",
        "keywords": ["NetShareEnum", "NetShareGetInfo", "WNetEnumResource", "WNetOpenEnum"],
    },
    "T1518": {
        "name": "Software Discovery",
        "tactic": "Discovery",
        "keywords": ["RegOpenKeyEx", "RegEnumKey", "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall", "GetFileVersionInfo"],
    },
    "T1499": {
        "name": "Endpoint Denial of Service",
        "tactic": "Impact",
        "keywords": ["TerminateProcess", "DeviceIoControl", "NtTerminateProcess"],
    },
    "T1003.002": {
        "name": "OS Credential Dumping: Security Account Manager",
        "tactic": "Credential Access",
        "keywords": ["SAM", "SYSTEM", "RegSaveKey", "RegRestoreKey", "CopyFile"],
    },
    "T1529": {
        "name": "System Shutdown/Reboot",
        "tactic": "Impact",
        "keywords": ["ExitWindowsEx", "InitiateSystemShutdown", "InitiateSystemShutdownEx", "ShutdownBlockReasonCreate"],
    },
    "T1485": {
        "name": "Data Destruction",
        "tactic": "Impact",
        "keywords": ["DeleteFile", "RemoveDirectory", "SetFileAttributes", "DeviceIoControl"],
    },
    "T1055.004": {
        "name": "Process Injection: Asynchronous Procedure Call",
        "tactic": "Privilege Escalation",
        "keywords": ["QueueUserAPC", "NtQueueApcThread", "OpenThread", "CreateRemoteThread"],
    },
    "T1571": {
        "name": "Non-Standard Port",
        "tactic": "Command and Control",
        "keywords": ["socket", "connect", "htons", "WSAConnect"],
    },
    "T1572": {
        "name": "Protocol Tunneling",
        "tactic": "Command and Control",
        "keywords": ["socket", "WSASocket", "connect", "CreateNamedPipe"],
    },
    "T1573": {
        "name": "Encrypted Channel",
        "tactic": "Command and Control",
        "keywords": ["CryptEncrypt", "CryptDecrypt", "BCryptEncrypt", "BCryptDecrypt", "SSL"],
    },
    "T1021": {
        "name": "Remote Services",
        "tactic": "Lateral Movement",
        "keywords": ["WNetAddConnection", "CreateProcessWithLogon", "CreateProcessWithToken", "ImpersonateLoggedOnUser"],
    },
}

API_TTP_MAP = {
    "VirtualAlloc": "T1055",
    "WriteProcessMemory": "T1055",
    "CreateRemoteThread": "T1055",
    "OpenProcess": "T1055",
    "VirtualAllocEx": "T1055.001",
    "NtUnmapViewOfSection": "T1055.012",
    "RegSetValueExW": "T1112",
    "RegOpenKeyExW": "T1112",
    "RegCreateKeyExW": "T1112",
    "RegDeleteValueW": "T1112",
    "RegCloseKey": "T1112",
    "GetAsyncKeyState": "T1056.001",
    "SetWindowsHookEx": "T1056.001",
    "GetKeyState": "T1056.001",
    "ShellExecuteW": "T1059",
    "CreateProcessW": "T1059",
    "WinExec": "T1059",
    "AdjustTokenPrivileges": "T1134",
    "OpenProcessToken": "T1134",
    "LookupPrivilegeValueW": "T1134",
    "InternetConnectA": "T1071.001",
    "InternetConnectW": "T1071.001",
    "HttpSendRequestA": "T1071.001",
    "HttpSendRequestW": "T1071.001",
    "InternetReadFile": "T1071.001",
    "URLDownloadToFileW": "T1105",
    "WinHttpSendRequest": "T1105",
    "SetFileAttributesW": "T1036",
    "DeleteFileW": "T1070.004",
    "LoadLibraryW": "T1027.007",
    "GetProcAddress": "T1027.007",
    "FreeLibrary": "T1027.007",
    "CryptEncrypt": "T1486",
    "BCryptEncrypt": "T1486",
    "CryptDecrypt": "T1486",
    "BCryptDecrypt": "T1486",
    "SHGetFolderPathW": "T1083",
    "FindFirstFileW": "T1083",
    "FindNextFileW": "T1083",
    "GetWindowsDirectoryW": "T1083",
    "GetDC": "T1113",
    "BitBlt": "T1113",
    "waveInOpen": "T1123",
    "WSAStartup": "T1095",
    "WSASocketW": "T1095",
    "ExitWindowsEx": "T1489",
    "GetSystemMetrics": "T1082",
    "GetVersionExW": "T1082",
    "GetComputerNameW": "T1082",
    "GetUserNameW": "T1082",
    "VirtualProtect": "T1055",
    "VirtualProtectEx": "T1055",
    "CreateThread": "T1055",
    "GetThreadContext": "T1055.012",
    "SetThreadContext": "T1055.012",
    "ZwUnmapViewOfSection": "T1055.012",
    "ResumeThread": "T1055.012",
    "SuspendThread": "T1055.012",
    "CreateFileMapping": "T1055.015",
    "MapViewOfFile": "T1055.015",
    "NtCreateSection": "T1055.015",
    "NtMapViewOfSection": "T1055.015",
    "ZwMapViewOfSection": "T1055.015",
    "RtlMoveMemory": "T1055",
    "NtWriteVirtualMemory": "T1055",
    "NtReadVirtualMemory": "T1055",
    "OpenSCManager": "T1543.003",
    "CreateService": "T1543.003",
    "StartService": "T1543.003",
    "ChangeServiceConfig": "T1543.003",
    "DuplicateTokenEx": "T1134",
    "ImpersonateLoggedOnUser": "T1134",
    "SetThreadToken": "T1134",
    "LogonUser": "T1134",
    "OpenThreadToken": "T1134",
    "CreateMutex": "T1480",
    "CreateMutexEx": "T1480",
    "OpenMutex": "T1480",
    "EnumProcesses": "T1057",
    "Process32FirstW": "T1057",
    "Process32NextW": "T1057",
    "CreateToolhelp32Snapshot": "T1057",
    "NtQuerySystemInformation": "T1057",
    "WinHttpOpen": "T1071.001",
    "WinHttpConnect": "T1071.001",
    "WinHttpReceiveResponse": "T1071.001",
    "WinHttpReadData": "T1071.001",
    "WinHttpAddRequestHeaders": "T1071.001",
    "InternetOpenA": "T1071.001",
    "InternetOpenW": "T1071.001",
    "HttpOpenRequest": "T1071.001",
    "HttpSendRequest": "T1071.001",
    "OpenClipboard": "T1115",
    "GetClipboardData": "T1115",
    "SetClipboardData": "T1115",
    "CloseClipboard": "T1115",
    "CreateNamedPipe": "T1559.001",
    "ConnectNamedPipe": "T1559.001",
    "WaitNamedPipe": "T1559.001",
    "CallNamedPipe": "T1559.001",
    "WriteFile": "T1559.001",
    "ReadFile": "T1559.001",
    "gethostbyname": "T1071.004",
    "getaddrinfo": "T1071.004",
    "DnsQuery_A": "T1071.004",
    "DnsQuery_W": "T1071.004",
    "ClearEventLog": "T1070.001",
    "OpenEventLog": "T1070.001",
    "IsDebuggerPresent": "T1497.001",
    "CheckRemoteDebuggerPresent": "T1497.001",
    "NtQueryInformationProcess": "T1497.001",
    "OutputDebugString": "T1497.001",
    "QueryPerformanceCounter": "T1497.001",
    "GetTickCount": "T1497.001",
    "RegQueryValueEx": "T1012",
    "RegEnumKey": "T1012",
    "RegEnumValue": "T1012",
    "RegOpenKeyEx": "T1012",
    "RegSetValueEx": "T1547.001",
    "RegCreateKeyEx": "T1547.001",
    "RegDeleteKey": "T1547.001",
    "RegDeleteValue": "T1547.001",
    "NetUserAdd": "T1136.001",
    "NetLocalGroupAddMembers": "T1136.001",
    "NetUserSetInfo": "T1136.001",
    "FindWindowA": "T1010",
    "FindWindowW": "T1010",
    "EnumWindows": "T1010",
    "EnumChildWindows": "T1010",
    "GetWindowTextA": "T1010",
    "GetWindowTextW": "T1010",
    "GetModuleHandleA": "T1082",
    "GetModuleHandleW": "T1082",
    "GetModuleFileNameA": "T1082",
    "GetModuleFileNameW": "T1082",
    "Sleep": "T1497.003",
    "NtDelayExecution": "T1497.003",
    "WaitForSingleObject": "T1497.003",
    "SetTimer": "T1497.003",
    "send": "T1041",
    "recv": "T1041",
    "connect": "T1041",
    "bind": "T1041",
    "listen": "T1041",
    "accept": "T1041",
    "ShellExecuteA": "T1059",
    "ShellExecuteExA": "T1059",
    "ShellExecuteExW": "T1059",
    "CreateProcessA": "T1059",
    "CoCreateInstance": "T1047",
    "IWbemServices": "T1047",
    "IWbemLocator": "T1047",

    # --- NT-layer process injection ---
    "NtCreateThreadEx": "T1055",
    "NtOpenProcess": "T1055",
    "NtProtectVirtualMemory": "T1055",
    "NtAllocateVirtualMemory": "T1055",
    "NtFreeVirtualMemory": "T1055",
    "NtQueryVirtualMemory": "T1055",
    "NtCreateThread": "T1055",
    "QueueUserAPC": "T1055.004",
    "RtlCreateUserThread": "T1055",
    "ZwCreateThread": "T1055",
    "ZwOpenProcess": "T1055",
    "ZwProtectVirtualMemory": "T1055",
    "ReadProcessMemory": "T1055",

    # --- Virtual memory operations ---
    "VirtualFree": "T1055",
    "VirtualFreeEx": "T1055",
    "VirtualLock": "T1055",
    "VirtualUnlock": "T1055",

    # --- File operations (create/read/write) ---
    "CreateFileA": "T1083",
    "fopen": "T1083",
    "fwrite": "T1083",
    "fread": "T1083",
    "GetFileSize": "T1083",
    "GetFileSizeEx": "T1083",
    "SetFilePointer": "T1083",
    "FlushFileBuffers": "T1083",

    # --- File operations (copy/move/delete) ---
    "CopyFileA": "T1070.004",
    "CopyFileW": "T1070.004",
    "MoveFileA": "T1070.004",
    "MoveFileW": "T1070.004",
    "CreateDirectoryA": "T1083",
    "CreateDirectoryW": "T1083",
    "RemoveDirectoryW": "T1485",
    "LockFile": "T1083",
    "UnlockFile": "T1083",

    # --- Registry A/W variants ---
    "RegCreateKeyExA": "T1112",
    "RegCreateKeyW": "T1112",
    "RegOpenKeyA": "T1012",
    "RegOpenKeyW": "T1012",
    "RegSetValueExA": "T1112",
    "RegQueryValueExA": "T1012",
    "RegQueryValueExW": "T1012",
    "RegFlushKey": "T1112",
    "RegLoadKeyW": "T1112",
    "RegReplaceKeyW": "T1112",
    "RegRestoreKeyW": "T1112",
    "RegSaveKeyW": "T1112",
    "RegNotifyChangeKeyValue": "T1012",

    # --- Raw sockets ---
    "socket": "T1041",
    "closesocket": "T1041",
    "shutdown": "T1041",
    "setsockopt": "T1041",
    "getsockopt": "T1041",
    "getpeername": "T1049",
    "getsockname": "T1049",
    "ioctlsocket": "T1041",
    "WSACleanup": "T1095",
    "WSAGetLastError": "T1095",
    "WSARecv": "T1041",
    "WSASend": "T1041",
    "WSAConnect": "T1041",
    "gethostname": "T1082",
    "htons": "T1041",
    "htonl": "T1041",
    "ntohs": "T1041",
    "ntohl": "T1041",
    "inet_addr": "T1041",
    "inet_ntoa": "T1041",
    "inet_pton": "T1041",
    "inet_ntop": "T1041",
    "gethostbyaddr": "T1082",

    # --- CryptoAPI ---
    "CryptAcquireContextA": "T1486",
    "CryptAcquireContextW": "T1486",
    "CryptGenKey": "T1486",
    "CryptDeriveKey": "T1486",
    "CryptHashData": "T1486",
    "CryptCreateHash": "T1486",
    "CryptVerifySignature": "T1486",
    "CryptSignHash": "T1486",
    "CryptExportKey": "T1486",
    "CryptImportKey": "T1486",
    "CryptGenRandom": "T1486",
    "CryptGetHashParam": "T1486",
    "CryptDestroyKey": "T1486",
    "CryptDestroyHash": "T1486",
    "CryptReleaseContext": "T1486",

    # --- GDI / screen capture ---
    "GetForegroundWindow": "T1113",
    "GetWindowDC": "T1113",
    "ReleaseDC": "T1113",
    "CreateCompatibleDC": "T1113",
    "CreateCompatibleBitmap": "T1113",
    "SelectObject": "T1113",
    "DeleteObject": "T1113",
    "DeleteDC": "T1113",
    "StretchBlt": "T1113",
    "GetDIBits": "T1113",
    "SetDIBitsToDevice": "T1113",

    # --- Keylogging (A/W variants) ---
    "SetWindowsHookExA": "T1056.001",
    "SetWindowsHookExW": "T1056.001",
    "UnhookWindowsHookEx": "T1056.001",
    "GetKeyboardLayout": "T1056.001",
    "GetKeyboardState": "T1056.001",
    "ToAscii": "T1056.001",
    "ToUnicode": "T1056.001",
    "MapVirtualKeyA": "T1056.001",
    "MapVirtualKeyW": "T1056.001",
    "VkKeyScanW": "T1056.001",

    # --- DLL loading ---
    "LoadLibraryA": "T1027.007",
    "LoadLibraryExA": "T1027.007",
    "LoadLibraryExW": "T1027.007",
    "GetModuleHandleExW": "T1027.007",
    "FreeLibraryAndExitThread": "T1027.007",

    # --- Memory allocation (heap/global) ---
    "HeapCreate": "T1057",
    "HeapAlloc": "T1057",
    "HeapFree": "T1057",
    "GlobalAlloc": "T1057",
    "GlobalFree": "T1057",
    "LocalAlloc": "T1057",
    "LocalFree": "T1057",

    # --- Process/thread control ---
    "TerminateProcess": "T1485",
    "TerminateThread": "T1485",
    "OpenThread": "T1055",
    "SetThreadPriority": "T1055",
    "GetThreadPriority": "T1055",
    "GetExitCodeProcess": "T1057",
    "GetExitCodeThread": "T1057",
    "GetCurrentProcess": "T1057",
    "GetCurrentProcessId": "T1057",
    "GetCurrentThread": "T1057",
    "GetCurrentThreadId": "T1057",
    "GetThreadId": "T1057",
    "GetProcessId": "T1057",
    "NtTerminateProcess": "T1485",
    "NtClose": "T1055",

    # --- COM/WMI ---
    "CoInitializeEx": "T1047",
    "CoInitialize": "T1047",
    "CoUninitialize": "T1047",
    "CoCreateInstanceEx": "T1047",
    "CoSetProxyBlanket": "T1047",
    "CoInitializeSecurity": "T1047",
    "CoGetClassObject": "T1047",
    "CoGetInstance": "T1047",
    "CLSIDFromProgID": "T1047",
    "ProgIDFromCLSID": "T1047",

    # --- Service control ---
    "ControlService": "T1543.003",
    "DeleteService": "T1543.003",
    "EnumServicesStatusA": "T1543.003",
    "EnumServicesStatusW": "T1543.003",
    "QueryServiceStatus": "T1543.003",
    "QueryServiceConfig": "T1543.003",
    "QueryServiceConfig2": "T1543.003",
    "StartServiceCtrlDispatcher": "T1543.003",
    "OpenService": "T1543.003",

    # --- Anti-analysis ---
    "NtSetInformationThread": "T1497.001",
    "NtQueryInformationThread": "T1497.001",
    "IsProcessorFeaturePresent": "T1497.001",
    "IsWow64Process": "T1497.001",
    "IsWow64Process2": "T1497.001",
    "GetNativeSystemInfo": "T1082",
    "GetSystemInfo": "T1082",

    # --- Environment/system info ---
    "GetTempPathA": "T1082",
    "GetTempPathW": "T1082",
    "GetTempFileNameA": "T1082",
    "GetTempFileNameW": "T1082",
    "GetSystemDirectoryA": "T1082",
    "GetSystemDirectoryW": "T1082",
    "GetEnvironmentVariableA": "T1082",
    "GetEnvironmentVariableW": "T1082",
    "GetVolumeInformationA": "T1082",
    "GetVolumeInformationW": "T1082",
    "GetLogicalDriveStringsW": "T1082",
    "GetDriveTypeW": "T1082",
    "GetCurrentDirectoryA": "T1082",
    "GetCurrentDirectoryW": "T1082",
    "GetVersionExA": "T1082",
    "GetWindowsDirectoryA": "T1083",

    # --- Mutex (A/W variants) ---
    "CreateMutexW": "T1480",
    "CreateMutexA": "T1480",
    "OpenMutexW": "T1480",
    "OpenMutexA": "T1480",

    # --- Synchronization primitives ---
    "CreateEventW": "T1480",
    "CreateEventA": "T1480",
    "OpenEventW": "T1480",
    "SetEvent": "T1480",
    "ResetEvent": "T1480",
    "CreateSemaphoreW": "T1480",
    "ReleaseSemaphore": "T1480",
    "CreateWaitableTimerW": "T1480",
    "SetWaitableTimer": "T1480",
    "CancelWaitableTimer": "T1480",

    # --- Process enumeration (A variants) ---
    "Process32FirstA": "T1057",
    "Process32NextA": "T1057",

    # --- Wait functions ---
    "WaitForMultipleObjects": "T1497.003",
    "WaitForMultipleObjectsEx": "T1497.003",
    "WaitForSingleObjectEx": "T1497.003",
    "MsgWaitForMultipleObjects": "T1497.003",

    # --- Clipboard (additional) ---
    "EmptyClipboard": "T1115",
    "GetClipboardFormatName": "T1115",
    "CountClipboardFormats": "T1115",
    "EnumClipboardFormats": "T1115",
    "RegisterClipboardFormatW": "T1115",

    # --- Pipe operations (additional) ---
    "CreatePipe": "T1559.001",
    "PeekNamedPipe": "T1559.001",
    "TransactNamedPipe": "T1559.001",
    "DisconnectNamedPipe": "T1559.001",

    # --- File mapping (A/W) ---
    "CreateFileMappingW": "T1055.015",
    "CreateFileMappingA": "T1055.015",
    "MapViewOfFileEx": "T1055.015",
    "UnmapViewOfFile": "T1055.015",

    # --- Token operations (additional) ---
    "GetTokenInformation": "T1134",
    "SetTokenInformation": "T1134",
    "AdjustTokenGroups": "T1134",
    "LookupPrivilegeValueA": "T1134",
    "LookupPrivilegeValue": "T1134",

    # --- Credential / user info ---
    "GetUserNameA": "T1082",
    "LogonUserA": "T1134",
    "LogonUserW": "T1134",
    "LookupAccountNameW": "T1087",
    "LookupAccountSidW": "T1087",

    # --- Shell exec (additional) ---
    "CreateProcessAsUserW": "T1059",
    "CreateProcessWithLogonW": "T1021",
    "CreateProcessWithTokenW": "T1021",

    # --- File attributes ---
    "SetFileAttributesA": "T1036",
    "GetFileAttributesW": "T1083",
    "GetFileAttributesA": "T1083",
    "SetFileTime": "T1070.004",

    # --- Disk/volume ---
    "GetDiskFreeSpaceExW": "T1082",
    "DeviceIoControl": "T1046",

    # --- MiniDump ---
    "MiniDumpWriteDump": "T1003.001",

    # --- Additional WinHTTP ---
    "WinHttpSetOption": "T1071.001",
    "WinHttpQueryHeaders": "T1071.001",
    "WinHttpWriteData": "T1105",

    # --- Additional WinINet ---
    "HttpSendRequestEx": "T1071.001",
    "InternetConnect": "T1071.001",

    # --- Additional patterns APIs ---
    "CreateProcess": "T1059",
    "CloseEventLog": "T1070.001",
    "GetClassName": "T1010",
    "GetTickCount64": "T1497.001",
    "ImpersonateNamedPipeClient": "T1559.001",
    "WSALookupServiceBegin": "T1071.004",
    "NetUserGetInfo": "T1087",
    "memcpy": "T1055",

    # --- FindFirstFile A variants ---
    "FindFirstFileA": "T1083",
    "FindNextFileA": "T1083",
    "FindNextFileW": "T1083",

    # --- CreateFile W variant ---
    "CreateFileW": "T1083",

    # --- WMI additional ---
    "WNetAddConnection2W": "T1021",

    # --- Additional shutdown ---
    "InitiateSystemShutdownW": "T1529",
    "InitiateSystemShutdownExW": "T1529",

    # --- RtlCreateUserThread already above ---

    # --- POSIX: Process Injection (Linux) ---
    "ptrace": "T1055",
    "mmap": "T1055",
    "mprotect": "T1055",
    "mremap": "T1055",
    "process_vm_readv": "T1055",
    "process_vm_writev": "T1055",

    # --- POSIX: Dynamic Library Resolution ---
    "dlopen": "T1129",
    "dlsym": "T1129",
    "dlclose": "T1129",

    # --- POSIX: Process Execution ---
    "execve": "T1106",
    "execvp": "T1106",
    "execl": "T1106",
    "execlp": "T1106",
    "execle": "T1106",
    "execv": "T1106",
    "system": "T1059",
    "popen": "T1059",
    "posix_spawn": "T1106",
    "posix_spawnp": "T1106",
    "fork": "T1106",
    "vfork": "T1106",

    # --- POSIX: File and Directory Discovery ---
    "opendir": "T1083",
    "readdir": "T1083",
    "scandir": "T1083",
    "readlink": "T1083",
    "readlinkat": "T1083",
    "stat": "T1083",
    "fstat": "T1083",
    "lstat": "T1083",
    "fstatat": "T1083",
    "access": "T1083",
    "realpath": "T1083",

    # --- POSIX: File Deletion / Anti-Forensics ---
    "unlink": "T1070.004",
    "unlinkat": "T1070.004",
    "remove": "T1070.004",

    # --- POSIX: File Renaming (Ransomware) ---
    "rename": "T1486",
    "renameat": "T1486",
    "renameat2": "T1486",

    # --- POSIX: File Destruction ---
    "truncate": "T1485",
    "ftruncate": "T1485",

    # --- POSIX: File Permissions / Owner Modification ---
    "chmod": "T1222.002",
    "fchmod": "T1222.002",
    "fchmodat": "T1222.002",
    "chown": "T1222.002",
    "fchown": "T1222.002",
    "lchown": "T1222.002",
    "fchownat": "T1222.002",

    # --- POSIX: Credential Access ---
    "getpwuid": "T1003.008",
    "getpwnam": "T1003.008",
    "getspnam": "T1003.008",
    "getpwent": "T1003.008",
    "getspent": "T1003.008",

    # --- POSIX: Privilege Escalation ---
    "setuid": "T1548.001",
    "setgid": "T1548.001",
    "seteuid": "T1548.001",
    "setegid": "T1548.001",
    "setreuid": "T1548.001",
    "setregid": "T1548.001",
    "setresuid": "T1548.001",
    "setresgid": "T1548.001",

    # --- POSIX: System Information Discovery ---
    "uname": "T1082",
    "sysconf": "T1082",
    "sysctl": "T1082",
    "sysctlbyname": "T1082",
    "getuid": "T1082",
    "geteuid": "T1082",
    "getgid": "T1082",
    "getegid": "T1082",

    # --- POSIX: Process Discovery ---
    "getpid": "T1057",
    "getppid": "T1057",
    "getsid": "T1057",

    # --- POSIX: Network Configuration Discovery ---
    "getifaddrs": "T1016",

    # --- POSIX: Time Based Evasion ---
    "usleep": "T1497.003",
    "nanosleep": "T1497.003",
    "clock_gettime": "T1497.003",
    "gettimeofday": "T1497.003",
    "setitimer": "T1497.003",
    "alarm": "T1497.003",

    # --- POSIX: IPC via Pipes ---
    "pipe": "T1559",
    "pipe2": "T1559",

    # --- POSIX: IPC via Shared Memory ---
    "shmget": "T1559",
    "shmctl": "T1559",
    "shmat": "T1559",
    "shmdt": "T1559",

    # --- POSIX: IPC via Message Queues (System V) ---
    "msgget": "T1559",
    "msgsnd": "T1559",
    "msgrcv": "T1559",

    # --- POSIX: IPC via POSIX Message Queues ---
    "mq_open": "T1559",
    "mq_send": "T1559",
    "mq_receive": "T1559",

    # --- POSIX: Kernel Modules (Linux Rootkit) ---
    "init_module": "T1547.006",
    "finit_module": "T1547.006",
    "delete_module": "T1547.006",

    # --- POSIX: Impair Defenses ---
    "kill": "T1562",
    "killpg": "T1562",
    "tgkill": "T1562",

    # --- POSIX: Process Name Masquerading ---
    "prctl": "T1036",

    # --- POSIX: Data Staging ---
    "mkdir": "T1074",
    "mkdirat": "T1074",
    "rmdir": "T1074",

    # --- POSIX: Masquerading via Symlinks ---
    "symlink": "T1036",
    "symlinkat": "T1036",

    # --- POSIX: Account/Group Discovery ---
    "getgrnam": "T1087",
    "getgrgid": "T1087",
    "getgrent": "T1087",

    # --- macOS: Process Injection ---
    "task_for_pid": "T1055",
    "mach_msg": "T1055",
    "vm_allocate": "T1055",
    "vm_write": "T1055",
    "vm_read": "T1055",
    "vm_protect": "T1055",
    "vm_deallocate": "T1055",

    # --- macOS: System Information Discovery ---
    "IORegistryEntryCreateCFProperty": "T1082",
    "mach_host_self": "T1082",
    "host_info": "T1082",

    # --- macOS: Keylogging ---
    "CGEventTapCreate": "T1056.001",
    "CGEventTapEnable": "T1056.001",
}

API_TTP_ENTRIES = [
    {"id": 1, "apis": ["VirtualProtect", "VirtualProtectEx"], "technique": "T1055", "tactic": "Defense Evasion / Privilege Escalation", "name": "Process Injection", "description": "Changes memory permissions (RW to RX). Used by every shellcode loader to make allocated memory executable.", "severity": "critical"},
    {"id": 2, "apis": ["VirtualAlloc", "VirtualAllocEx"], "technique": "T1055", "tactic": "Defense Evasion / Privilege Escalation", "name": "Process Injection - Memory Allocation", "description": "Allocates memory in local or remote process for shellcode or PE injection.", "severity": "critical"},
    {"id": 3, "apis": ["CreateThread"], "technique": "T1055", "tactic": "Defense Evasion / Privilege Escalation", "name": "Process Injection - Local Thread Execution", "description": "Creates a thread in the current process. In-process shellcode execution, distinct from remote injection.", "severity": "critical"},
    {"id": 4, "apis": ["CreateRemoteThread"], "technique": "T1055.003", "tactic": "Defense Evasion / Privilege Escalation", "name": "Thread Execution Hijacking", "description": "Creates a thread in a remote process. Classic remote process injection.", "severity": "critical"},
    {"id": 5, "apis": ["WriteProcessMemory"], "technique": "T1055", "tactic": "Defense Evasion / Privilege Escalation", "name": "Process Injection - Memory Write", "description": "Writes shellcode or PE payload into target process memory.", "severity": "critical"},
    {"id": 6, "apis": ["GetThreadContext", "SetThreadContext"], "technique": "T1055.012", "tactic": "Defense Evasion / Privilege Escalation", "name": "Process Hollowing - Thread Context Hijack", "description": "Gets and sets thread context to redirect EIP/RIP to injected payload. Required step in process hollowing.", "severity": "critical"},
    {"id": 7, "apis": ["NtUnmapViewOfSection", "ZwUnmapViewOfSection"], "technique": "T1055.012", "tactic": "Defense Evasion / Privilege Escalation", "name": "Process Hollowing - Unmap", "description": "Unmaps the original executable from a suspended process before injecting a malicious payload.", "severity": "critical"},
    {"id": 8, "apis": ["ResumeThread", "SuspendThread"], "technique": "T1055.012", "tactic": "Defense Evasion / Privilege Escalation", "name": "Process Hollowing - Thread Control", "description": "Suspends and resumes threads during process hollowing to control execution flow.", "severity": "high"},
    {"id": 9, "apis": ["CreateFileMapping", "MapViewOfFile", "NtCreateSection", "NtMapViewOfSection", "ZwMapViewOfSection"], "technique": "T1055.015", "tactic": "Defense Evasion / Privilege Escalation", "name": "ListPlanting / Section-based Injection", "description": "Memory-mapped file section injection. Alternative to VirtualAlloc+WriteProcessMemory. NT-layer variants (NtCreateSection, NtMapViewOfSection) bypass Win32 API hooks.", "severity": "high"},
    {"id": 10, "apis": ["RtlMoveMemory", "NtWriteVirtualMemory", "NtReadVirtualMemory"], "technique": "T1055", "tactic": "Defense Evasion / Privilege Escalation", "name": "Process Injection - Memory Copy", "description": "Copies shellcode into allocated memory regions. RtlMoveMemory and NT-layer variants used to avoid user-mode hooks. Note: memcpy is a C runtime function, not a Win32/NT API.", "severity": "high"},
    {"id": 11, "apis": ["OpenSCManager", "CreateService", "StartService", "ChangeServiceConfig"], "technique": "T1543.003", "tactic": "Persistence / Privilege Escalation", "name": "Create or Modify System Process: Windows Service", "description": "Creates or modifies a Windows service for persistence or privilege escalation. NOTE: correct sub-technique is T1543.003 (Windows Service), NOT T1543.002 (Kernel Modules).", "severity": "critical"},
    {"id": 12, "apis": ["DuplicateTokenEx", "ImpersonateLoggedOnUser", "SetThreadToken", "LogonUser", "OpenProcessToken", "OpenThreadToken"], "technique": "T1134", "tactic": "Defense Evasion / Privilege Escalation", "name": "Access Token Manipulation", "description": "Token theft and impersonation. OpenProcessToken/OpenThreadToken used to obtain token handle; DuplicateTokenEx duplicates it; ImpersonateLoggedOnUser/SetThreadToken applies it. Used in pass-the-hash and lateral movement.", "severity": "critical"},
    {"id": 13, "apis": ["AdjustTokenPrivileges"], "technique": "T1134.001", "tactic": "Defense Evasion / Privilege Escalation", "name": "Token Impersonation/Theft - Privilege Adjustment", "description": "Enables or disables privileges in an access token. Distinct from token duplication.", "severity": "high"},
    {"id": 14, "apis": ["CreateMutex", "CreateMutexEx", "OpenMutex"], "technique": "T1480", "tactic": "Defense Evasion", "name": "Execution Guardrails / Single-Instance Check", "description": "Mutex creation used by virtually all malware as a single-instance enforcement mechanism. NOTE: T1480 (Execution Guardrails) is the closest MITRE match but is not a perfect fit.", "severity": "medium"},
    {"id": 15, "apis": ["EnumProcesses", "Process32FirstW", "Process32NextW", "CreateToolhelp32Snapshot", "NtQuerySystemInformation"], "technique": "T1057", "tactic": "Discovery", "name": "Process Discovery", "description": "Enumerates running processes to find injection targets, detect security products, or map the environment.", "severity": "high"},
    {"id": 16, "apis": ["WinHttpOpen", "WinHttpConnect", "WinHttpSendRequest", "WinHttpReceiveResponse", "WinHttpReadData", "WinHttpAddRequestHeaders"], "technique": "T1071.001", "tactic": "Command and Control", "name": "Application Layer Protocol: Web Protocols (WinHTTP)", "description": "Full WinHTTP C2 communication stack. Modern malware prefers WinHTTP over WinINet. All five core APIs required for a complete HTTP request/response cycle.", "severity": "critical"},
    {"id": 17, "apis": ["InternetOpenA", "InternetOpenW", "InternetConnectA", "InternetConnectW", "HttpOpenRequest", "HttpSendRequest", "InternetReadFile"], "technique": "T1071.001", "tactic": "Command and Control", "name": "Application Layer Protocol: Web Protocols (WinINet)", "description": "Legacy WinINet HTTP C2 stack. Still used by older malware families.", "severity": "high"},
    {"id": 18, "apis": ["OpenClipboard", "GetClipboardData", "SetClipboardData", "CloseClipboard"], "technique": "T1115", "tactic": "Collection", "name": "Clipboard Data", "description": "Clipboard access for stealing crypto wallet addresses, passwords, and other sensitive data copied by the user.", "severity": "high"},
    {"id": 19, "apis": ["CreateNamedPipe", "ConnectNamedPipe", "WaitNamedPipe", "CallNamedPipe", "WriteFile", "ReadFile"], "technique": "T1559.001", "tactic": "Execution / Command and Control", "name": "Inter-Process Communication: Named Pipes", "description": "Named pipe creation and communication for C2 channels, SMB lateral movement, and pipe impersonation attacks.", "severity": "high"},
    {"id": 20, "apis": ["gethostbyname", "getaddrinfo", "DnsQuery_A", "DnsQuery_W"], "technique": "T1071.004", "tactic": "Command and Control", "name": "Application Layer Protocol: DNS", "description": "DNS resolution for C2 domain lookup. Malware must resolve domains before establishing C2 connections.", "severity": "high"},
    {"id": 21, "apis": ["ClearEventLog", "OpenEventLog"], "technique": "T1070.001", "tactic": "Defense Evasion", "name": "Indicator Removal: Clear Windows Event Logs", "description": "Clears Windows event logs for anti-forensics. Covers tracks of malicious activity.", "severity": "high"},
    {"id": 22, "apis": ["IsDebuggerPresent", "CheckRemoteDebuggerPresent", "NtQueryInformationProcess", "OutputDebugString", "QueryPerformanceCounter", "GetTickCount"], "technique": "T1497.001", "tactic": "Defense Evasion / Discovery", "name": "Virtualization/Sandbox Evasion: System Checks (Anti-Debug)", "description": "Anti-debugging checks. NtQueryInformationProcess with ProcessDebugPort is the most evasion-resistant check.", "severity": "high"},
    {"id": 23, "apis": ["RegQueryValueEx", "RegEnumKey", "RegEnumValue", "RegOpenKeyEx"], "technique": "T1012", "tactic": "Discovery", "name": "Query Registry", "description": "Registry enumeration and query for discovery. Reads persistence keys, installed software, system configuration.", "severity": "medium"},
    {"id": 24, "apis": ["RegSetValueEx", "RegCreateKeyEx", "RegDeleteKey", "RegDeleteValue"], "technique": "T1547.001", "tactic": "Persistence / Privilege Escalation", "name": "Boot or Logon Autostart: Registry Run Keys", "description": "Registry write/delete for persistence via Run keys and other autostart locations.", "severity": "high"},
    {"id": 25, "apis": ["NetUserAdd", "NetLocalGroupAddMembers", "NetUserSetInfo"], "technique": "T1136.001", "tactic": "Persistence", "name": "Create Account: Local Account", "description": "Creates local user accounts for persistence. Often combined with NetLocalGroupAddMembers to add the new account to Administrators.", "severity": "critical"},
    {"id": 26, "apis": ["FindWindowA", "FindWindowW", "EnumWindows", "EnumChildWindows", "GetWindowTextA", "GetWindowTextW"], "technique": "T1010", "tactic": "Discovery / Defense Evasion", "name": "Application Window Discovery / Anti-Analysis", "description": "Enumerates windows to detect RE tools (IDA, x64dbg, OllyDbg, Wireshark, Process Monitor) or for UI manipulation.", "severity": "medium"},
    {"id": 27, "apis": ["GetModuleHandleA", "GetModuleHandleW", "GetModuleFileNameA", "GetModuleFileNameW", "GetProcAddress"], "technique": "T1082", "tactic": "Discovery", "name": "System Information Discovery / API Resolution", "description": "Used for DLL enumeration, API resolution, and syscall resolution in shellcode. GetModuleHandle(ntdll) + GetProcAddress is the standard pattern for resolving NT-layer functions at runtime.", "severity": "medium"},
    {"id": 28, "apis": ["Sleep", "NtDelayExecution", "WaitForSingleObject", "SetTimer"], "technique": "T1497.003", "tactic": "Defense Evasion / Discovery", "name": "Virtualization/Sandbox Evasion: Time Based Evasion", "description": "Execution delay to evade sandbox time limits. NtDelayExecution is the NT-layer Sleep equivalent.", "severity": "medium"},
    {"id": 29, "apis": ["WSAStartup", "WSASocketW", "send", "recv", "connect", "bind", "listen", "accept"], "technique": "T1041", "tactic": "Exfiltration / Command and Control", "name": "Exfiltration Over C2 Channel (Raw Sockets)", "description": "Raw Winsock data transfer for C2 communication and data exfiltration. send/recv complete the socket API map beyond WSA* initialization.", "severity": "high"},
    {"id": 30, "apis": ["ShellExecuteA", "ShellExecuteW", "ShellExecuteExA", "ShellExecuteExW", "CreateProcessA", "CreateProcessW"], "technique": "T1059", "tactic": "Execution", "name": "Command and Scripting Interpreter / Process Execution", "description": "Spawns child processes. Used for LOLBin abuse, shadow copy deletion via vssadmin, and lateral movement commands.", "severity": "high"},
    {"id": 31, "apis": ["CoCreateInstance", "IWbemServices", "IWbemLocator"], "technique": "T1047", "tactic": "Execution", "name": "Windows Management Instrumentation (WMI)", "description": "WMI COM API used for shadow copy deletion (Win32_ShadowCopy.Delete), process creation, lateral movement, and persistence. Critical to detect WMI-based ransomware that avoids spawning vssadmin.exe.", "severity": "high"},
    {"id": 32, "apis": ["CryptAcquireContextW", "CryptAcquireContextA", "CryptDeriveKey", "CryptEncrypt", "CryptHashData", "CryptCreateHash"], "technique": "T1486", "tactic": "Impact", "name": "File Encryption (CryptoAPI)", "description": "Classic CryptoAPI encryption chain used by ransomware. CryptAcquireContext initializes a CSP, CryptDeriveKey derives a symmetric key from a password, CryptEncrypt encrypts data in place. CryptCreateHash + CryptHashData are used for key derivation from passwords.", "severity": "critical"},
    {"id": 33, "apis": ["FindFirstFileW", "FindFirstFileA", "FindNextFileW", "FindNextFileA", "GetFileSize", "GetFileSizeEx"], "technique": "T1083", "tactic": "Discovery", "name": "File and Directory Discovery", "description": "File enumeration via FindFirstFile/FindNextFile loop. Used by ransomware to find encryption targets, by info-stealers to find documents, and by wipers to find deletion targets. GetFileSize is used to check file sizes before processing.", "severity": "high"},
    {"id": 34, "apis": ["socket", "connect", "send", "recv", "closesocket", "WSASend", "WSARecv", "WSAConnect"], "technique": "T1041", "tactic": "Exfiltration / Command and Control", "name": "Raw Socket C2 Communication", "description": "Custom-protocol C2 over raw TCP/UDP sockets. Bypasses HTTP-based network inspection. Malware using socket/connect/send directly instead of WinHTTP/WinINet is harder to detect at the application layer.", "severity": "critical"},
    {"id": 35, "apis": ["TerminateProcess", "TerminateThread", "NtTerminateProcess"], "technique": "T1485", "tactic": "Impact", "name": "Data Destruction / Process Termination", "description": "Terminates processes. Used to kill security products (AV/EDR), competing malware, or to cause service disruption. NtTerminateProcess is the NT-layer variant that bypasses user-mode hooks on TerminateProcess.", "severity": "high"},
    {"id": 36, "apis": ["GetComputerNameW", "GetUserNameW", "GetVolumeInformationW", "IsWow64Process", "GetSystemDirectoryW", "GetEnvironmentVariableW"], "technique": "T1082", "tactic": "Discovery", "name": "System Information Discovery", "description": "Collects system fingerprint: hostname, username, OS version, architecture (IsWow64Process), volume serial number. Used for targeting, anti-analysis (VM/sandbox detection), and C2 registration.", "severity": "medium"},
    {"id": 37, "apis": ["LoadLibraryA", "LoadLibraryExW", "LoadLibraryExA", "GetModuleHandleExW"], "technique": "T1027.007", "tactic": "Defense Evasion", "name": "Dynamic API Resolution / DLL Loading", "description": "Runtime DLL loading and API resolution. LoadLibraryA loads DLLs by name, GetProcAddress resolves function addresses. Used by shellcode and packed malware to resolve APIs dynamically, avoiding static import table analysis.", "severity": "high"},
    {"id": 38, "apis": ["CreateCompatibleDC", "CreateCompatibleBitmap", "SelectObject", "GetDIBits", "StretchBlt", "BitBlt", "GetDC", "GetWindowDC"], "technique": "T1113", "tactic": "Collection", "name": "Screen Capture (GDI)", "description": "Full GDI screen capture chain. CreateCompatibleDC creates a memory DC, CreateCompatibleBitmap creates a bitmap compatible with the screen, BitBlt/StretchBlt copies screen pixels, GetDIBits converts to raw data. More sophisticated than just GetDC+BitBlt.", "severity": "high"},
    {"id": 39, "apis": ["CoInitializeEx", "CoInitialize", "CoUninitialize", "CoSetProxyBlanket", "CoInitializeSecurity"], "technique": "T1047", "tactic": "Execution", "name": "COM Initialization (WMI prerequisite)", "description": "COM initialization is required before any WMI or COM-based operation. CoInitializeEx initializes the COM library, CoCreateInstance creates WMI objects, CoSetProxyBlanket sets authentication for remote WMI. Absence of these means WMI is not used.", "severity": "medium"},
    {"id": 40, "apis": ["HeapCreate", "HeapAlloc", "HeapFree", "GlobalAlloc", "LocalAlloc"], "technique": "T1057", "tactic": "Defense Evasion", "name": "Memory Allocation (Heap)", "description": "Heap and global memory allocation. Used by shellcode and packed malware for dynamic memory management. HeapAlloc is preferred over malloc in Windows malware for shellcode buffers. Low severity alone but contextual indicator.", "severity": "low"},
    {"id": 41, "apis": ["ControlService", "DeleteService", "EnumServicesStatusW", "EnumServicesStatusA", "QueryServiceStatus", "StartServiceCtrlDispatcher"], "technique": "T1543.003", "tactic": "Persistence / Defense Evasion", "name": "Service Control (beyond creation)", "description": "Service manipulation beyond creation. ControlService sends control commands (stop/pause/continue), DeleteService removes services (anti-AV), EnumServicesStatus enumerates installed services (discovery), StartServiceCtrlDispatcher is required for service processes.", "severity": "high"},
    {"id": 42, "apis": ["CreateEventW", "SetEvent", "CreateSemaphoreW", "ReleaseSemaphore", "CreateWaitableTimerW", "SetWaitableTimer"], "technique": "T1480", "tactic": "Defense Evasion", "name": "Synchronization Primitives", "description": "Event, semaphore, and timer objects for thread synchronization. Used in multi-threaded malware for C2 heartbeat timing, mutex-like behavior, and execution gating. CreateWaitableTimer + SetWaitableTimer used for delayed execution without Sleep.", "severity": "low"},
    {"id": 43, "apis": ["CreatePipe", "PeekNamedPipe", "TransactNamedPipe", "DisconnectNamedPipe"], "technique": "T1559.001", "tactic": "Execution / Command and Control", "name": "Pipe Operations (beyond creation)", "description": "Additional named pipe operations. CreatePipe creates anonymous pipes for stdio redirection (process injection via Process Hollowing), PeekNamedPipe checks pipe data without reading, TransactNamedPipe performs combined read/write, DisconnectNamedPipe closes pipe server end.", "severity": "medium"},
    {"id": 44, "apis": ["NtCreateThreadEx", "QueueUserAPC", "RtlCreateUserThread", "NtAllocateVirtualMemory", "NtProtectVirtualMemory"], "technique": "T1055.004", "tactic": "Defense Evasion / Privilege Escalation", "name": "Advanced Process Injection (NT-layer / APC)", "description": "NT-layer injection techniques that bypass Win32 API hooks. NtCreateThreadEx is the modern replacement for CreateRemoteThread. QueueUserAPC injects code via APC queues. RtlCreateUserThread creates threads with lower-level control. NtAllocateVirtualMemory + NtProtectVirtualMemory are NT-layer memory management.", "severity": "critical"},
    {"id": 45, "apis": ["ptrace"], "technique": "T1055", "tactic": "Defense Evasion / Privilege Escalation", "name": "Process Injection (Linux)", "description": "Attaches to a process to read/write memory and set registers. ptrace(PTRACE_ATTACH/POKEDATA/POKETEXT/SETREGS) is the Linux equivalent of OpenProcess+WriteProcessMemory+SetThreadContext.", "severity": "critical"},
    {"id": 46, "apis": ["mmap", "mprotect", "mremap"], "technique": "T1055", "tactic": "Defense Evasion / Privilege Escalation", "name": "Memory Manipulation (Linux)", "description": "mmap allocates memory, mprotect changes permissions (RW to RX), mremap relocates. Equivalent to VirtualAlloc+VirtualProtect on Windows.", "severity": "critical"},
    {"id": 47, "apis": ["process_vm_readv", "process_vm_writev"], "technique": "T1055", "tactic": "Defense Evasion / Privilege Escalation", "name": "Cross-Process Memory Access (Linux)", "description": "Read/write another process memory without ptrace. Faster and stealthier than ptrace for injecting into remote processes.", "severity": "critical"},
    {"id": 48, "apis": ["dlopen", "dlsym", "dlclose"], "technique": "T1129", "tactic": "Execution / Defense Evasion", "name": "Shared Modules (Linux/macOS)", "description": "Dynamic library loading and symbol resolution. dlopen loads a shared library, dlsym resolves function addresses. Equivalent to LoadLibrary+GetProcAddress on Windows.", "severity": "high"},
    {"id": 49, "apis": ["execve", "execvp", "execl", "execlp", "execle", "execv"], "technique": "T1106", "tactic": "Execution", "name": "Native API (Linux/macOS)", "description": "Direct process execution via exec syscall family. Replaces current process image. Used by malware droppers and loaders to spawn child processes.", "severity": "high"},
    {"id": 50, "apis": ["system", "popen"], "technique": "T1059", "tactic": "Execution", "name": "Shell Command Execution (Linux/macOS)", "description": "system() invokes /bin/sh to execute a command string. popen() pipes to/from a command. Used for downloading payloads, running shell commands, and lateral movement.", "severity": "high"},
    {"id": 51, "apis": ["posix_spawn", "posix_spawnp"], "technique": "T1106", "tactic": "Execution", "name": "Process Spawning (Linux/macOS)", "description": "Modern alternative to fork+exec for process creation. Used by macOS malware (e.g., OceanLotus) to spawn child processes with specific attributes.", "severity": "high"},
    {"id": 52, "apis": ["fork", "vfork"], "technique": "T1106", "tactic": "Execution", "name": "Process Creation (Linux/macOS)", "description": "fork creates a child process. Typically a precursor to an exec call. Fork bombs specifically map to T1499.004 (Application Exhaustion Flood). Alone it executes nothing — meaningful only combined with exec.", "severity": "medium"},
    {"id": 53, "apis": ["opendir", "readdir", "scandir"], "technique": "T1083", "tactic": "Discovery", "name": "File and Directory Discovery (Linux/macOS)", "description": "Enumerates directory contents. Used by ransomware to find encryption targets, info-stealers to find documents, and wipers to find deletion targets.", "severity": "high"},
    {"id": 54, "apis": ["readlink", "readlinkat"], "technique": "T1083", "tactic": "Discovery", "name": "Symbolic Link Resolution (Linux/macOS)", "description": "Follows symlinks to discover true paths. Used by malware to locate real binaries, libraries, and configuration files behind symlinks.", "severity": "medium"},
    {"id": 55, "apis": ["stat", "fstat", "lstat", "fstatat", "access"], "technique": "T1083", "tactic": "Discovery", "name": "File Status Check (Linux/macOS)", "description": "Checks file existence, size, permissions. Used for anti-analysis (checking for sandbox artifacts), file discovery, and targeting.", "severity": "medium"},
    {"id": 56, "apis": ["unlink", "unlinkat", "remove"], "technique": "T1070.004", "tactic": "Defense Evasion", "name": "File Deletion (Linux/macOS)", "description": "Deletes files for anti-forensics or ransomware cleanup. unlink/unlinkat are the POSIX equivalents of DeleteFileW.", "severity": "high"},
    {"id": 57, "apis": ["rename", "renameat", "renameat2"], "technique": "T1486", "tactic": "Impact", "name": "Data Encrypted for Impact (Linux/macOS)", "description": "Ransomware renames files to .encrypted/.locked extensions during encryption. renameat2 is the modern Linux syscall with atomic exchange support.", "severity": "critical"},
    {"id": 58, "apis": ["truncate", "ftruncate"], "technique": "T1485", "tactic": "Impact", "name": "File Truncation (Linux/macOS)", "description": "Destroys file contents without deletion. Sets file size to zero. Used by wipers to rapidly destroy data.", "severity": "high"},
    {"id": 59, "apis": ["chmod", "fchmod", "fchmodat"], "technique": "T1222.002", "tactic": "Defense Evasion", "name": "File Permissions Modification (Linux/macOS)", "description": "Makes files executable, locks files, or changes permissions for privilege escalation. chmod 777 on dropped payloads or chmod 000 on encrypted files.", "severity": "medium"},
    {"id": 60, "apis": ["chown", "fchown", "lchown", "fchownat"], "technique": "T1222.002", "tactic": "Defense Evasion", "name": "File Owner Modification (Linux/macOS)", "description": "Changes file ownership for privilege escalation or to impersonate legitimate system files.", "severity": "medium"},
    {"id": 61, "apis": ["getpwuid", "getpwnam", "getspnam", "getpwent", "getspent"], "technique": "T1003.008", "tactic": "Credential Access", "name": "/etc/passwd and /etc/shadow Dumping (Linux)", "description": "Reads user account and password hash databases. getspnam/getspent read /etc/shadow which contains password hashes. Linux equivalent of LSASS/SAM dumping. NOTE: macOS has no shadow file — getspnam/getspent do not exist there.", "severity": "critical"},
    {"id": 62, "apis": ["setuid", "setgid", "seteuid", "setegid", "setreuid", "setregid", "setresuid", "setresgid"], "technique": "T1548.001", "tactic": "Privilege Escalation", "name": "Setuid/Setgid Privilege Escalation (Linux/macOS)", "description": "Changes process UID/GID for privilege escalation. SUID binary abuse is the most common Linux privilege escalation vector. setuid(0) is the classic root escalation call.", "severity": "critical"},
    {"id": 63, "apis": ["uname", "sysconf", "sysctl", "sysctlbyname"], "technique": "T1082", "tactic": "Discovery", "name": "System Information Discovery (Linux/macOS)", "description": "Collects kernel version, hostname, architecture. sysctl/sysctlbyname read kernel state. Used for fingerprinting and anti-analysis (VM/sandbox detection).", "severity": "medium"},
    {"id": 64, "apis": ["getuid", "geteuid", "getgid", "getegid"], "technique": "T1082", "tactic": "Discovery", "name": "User/Group ID Discovery (Linux/macOS)", "description": "Checks if running as root (uid=0). Used by malware to detect privilege level and decide whether to attempt escalation.", "severity": "medium"},
    {"id": 65, "apis": ["getpid", "getppid", "getsid"], "technique": "T1057", "tactic": "Discovery", "name": "Process Discovery (Linux/macOS)", "description": "Gets PID, parent PID, and session ID. Used for process enumeration and anti-analysis (checking parent process).", "severity": "medium"},
    {"id": 66, "apis": ["getifaddrs"], "technique": "T1016", "tactic": "Discovery", "name": "System Network Configuration Discovery (Linux/macOS)", "description": "Enumerates local network interfaces and IP addresses. Used for fingerprinting and network discovery before C2 communication.", "severity": "medium"},
    {"id": 67, "apis": ["usleep", "nanosleep"], "technique": "T1497.003", "tactic": "Defense Evasion", "name": "Time Based Evasion (Linux/macOS)", "description": "Microsecond/nanosecond sleep to evade sandbox time limits. Equivalent to Sleep/NtDelayExecution on Windows.", "severity": "medium"},
    {"id": 68, "apis": ["clock_gettime", "gettimeofday"], "technique": "T1497.003", "tactic": "Defense Evasion", "name": "Time Based Evasion - Timing Checks (Linux/macOS)", "description": "Timing checks for sandbox detection. Malware measures execution time to detect instrumented analysis environments.", "severity": "medium"},
    {"id": 69, "apis": ["pipe", "pipe2"], "technique": "T1559", "tactic": "Execution / Command and Control", "name": "IPC via Pipes (Linux/macOS)", "description": "Creates anonymous pipes for stdio redirection and shell command piping. Used in process injection and C2 communication.", "severity": "medium"},
    {"id": 70, "apis": ["shmget", "shmctl", "shmat", "shmdt"], "technique": "T1559", "tactic": "Execution / Command and Control", "name": "IPC via Shared Memory (Linux)", "description": "System V shared memory for inter-process communication. Used by rootkits and sophisticated malware for covert C2 channels.", "severity": "medium"},
    {"id": 71, "apis": ["msgget", "msgsnd", "msgrcv"], "technique": "T1559", "tactic": "Execution / Command and Control", "name": "IPC via Message Queues (Linux)", "description": "System V message queues for inter-process communication. Stealthier than pipes and sockets — less commonly monitored by security tools.", "severity": "medium"},
    {"id": 72, "apis": ["init_module", "finit_module", "delete_module"], "technique": "T1547.006", "tactic": "Persistence", "name": "Kernel Modules and Extensions (Linux)", "description": "Loads/unloads Linux Kernel Modules (LKMs). Used by rootkits for persistence, privilege escalation, and kernel-level hooking. init_module/finit_module are the syscall interfaces.", "severity": "critical"},
    {"id": 73, "apis": ["kill", "killpg", "tgkill"], "technique": "T1562", "tactic": "Defense Evasion", "name": "Impair Defenses (Linux/macOS)", "description": "Kills security processes via signals. kill(pid, SIGKILL) terminates AV/EDR/security monitoring tools. tgkill targets specific threads.", "severity": "high"},
    {"id": 74, "apis": ["prctl"], "technique": "T1036", "tactic": "Defense Evasion", "name": "Process Name Masquerading (Linux)", "description": "prctl(PR_SET_NAME) spoofs the process name shown in /proc/PID/comm and ps output. Malware renames itself to match legitimate system processes.", "severity": "medium"},
    {"id": 75, "apis": ["realpath"], "technique": "T1083", "tactic": "Discovery", "name": "Path Resolution (Linux/macOS)", "description": "Resolves absolute paths including symlinks and relative components. Used to discover true file locations and for anti-analysis path checks.", "severity": "low"},
    {"id": 76, "apis": ["mkdir", "mkdirat", "rmdir"], "technique": "T1074", "tactic": "Collection", "name": "Data Staging (Linux/macOS)", "description": "Creates/removes directories for staging collected data before exfiltration. Temporary directories are used to aggregate stolen files.", "severity": "low"},
    {"id": 77, "apis": ["symlink", "symlinkat"], "technique": "T1036", "tactic": "Defense Evasion", "name": "Masquerading via Symlinks (Linux/macOS)", "description": "Creates fake symlinks to legitimate paths. Malware replaces system binaries with symlinks to malicious versions for persistence and hijacking.", "severity": "medium"},
    {"id": 78, "apis": ["getgrnam", "getgrgid", "getgrent"], "technique": "T1087", "tactic": "Discovery", "name": "Account/Group Discovery (Linux/macOS)", "description": "Enumerates groups and their members. Used to identify high-privilege groups (wheel, sudo, docker) for privilege escalation targeting.", "severity": "medium"},
    {"id": 79, "apis": ["setitimer", "alarm"], "technique": "T1497.003", "tactic": "Defense Evasion", "name": "Time Based Evasion - Delayed Execution (Linux/macOS)", "description": "Delayed execution without sleep. setitimer/alarm schedule SIGALRM delivery, allowing malware to delay execution while appearing dormant.", "severity": "medium"},
    {"id": 80, "apis": ["task_for_pid"], "technique": "T1055", "tactic": "Defense Evasion / Privilege Escalation", "name": "Process Injection (macOS)", "description": "Gets Mach task port for another process. task_for_pid is the macOS equivalent of OpenProcess — required for all cross-process injection on macOS. Requires root or special entitlements.", "severity": "critical"},
    {"id": 81, "apis": ["mach_msg"], "technique": "T1055", "tactic": "Defense Evasion / Privilege Escalation", "name": "Mach Message Passing (macOS)", "description": "Mach IPC message passing for code injection. mach_msg sends messages to remote task ports to execute code in another process. Core primitive for macOS process injection.", "severity": "critical"},
    {"id": 82, "apis": ["vm_allocate", "vm_write", "vm_read", "vm_protect", "vm_deallocate"], "technique": "T1055", "tactic": "Defense Evasion / Privilege Escalation", "name": "Mach VM Operations (macOS)", "description": "Allocates, writes, reads, and protects memory in a remote Mach task. vm_allocate+vm_write+vm_protect(RX) is the macOS equivalent of VirtualAllocEx+WriteProcessMemory+VirtualProtectEx.", "severity": "critical"},
    {"id": 83, "apis": ["IORegistryEntryCreateCFProperty"], "technique": "T1082", "tactic": "Discovery", "name": "System Information Discovery (macOS)", "description": "Reads IOKit registry for hardware and VM detection. macOS malware checks for VM-specific devices and properties to detect analysis environments.", "severity": "medium"},
    {"id": 84, "apis": ["mach_host_self", "host_info"], "technique": "T1082", "tactic": "Discovery / Defense Evasion", "name": "Host Information (macOS)", "description": "Checks for VM/sandbox via host characteristics. mach_host_self obtains host port, host_info queries kernel for hardware and VM indicators.", "severity": "medium"},
    {"id": 85, "apis": ["CGEventTapCreate", "CGEventTapEnable"], "technique": "T1056.001", "tactic": "Collection", "name": "Keylogging (macOS)", "description": "CoreGraphics event tap for keystroke capture. CGEventTapCreate installs a system-wide event tap, CGEventTapEnable activates it. macOS equivalent of SetWindowsHookEx(WH_KEYBOARD_LL).", "severity": "high"},
    {"id": 86, "apis": ["mq_open", "mq_send", "mq_receive"], "technique": "T1559", "tactic": "Execution / Command and Control", "name": "IPC via POSIX Message Queues (Linux/macOS)", "description": "POSIX message queues for inter-process communication. mq_open creates/opens a queue, mq_send/mq_receive transfer messages. Stealthier than System V message queues.", "severity": "medium"},
]

MALICIOUS_BEHAVIOR_PATTERNS = {
    "process_injection": {
        "apis": ["VirtualAlloc", "WriteProcessMemory", "CreateRemoteThread"],
        "min_matches": 2,
        "description": "Process Injection capability"
    },
    "registry_persistence": {
        "apis": ["RegSetValueExW", "RegOpenKeyExW"],
        "strings": ["CurrentVersion\\Run", "CurrentVersion\\RunOnce"],
        "min_matches": 1,
        "description": "Registry-based persistence"
    },
    "privilege_escalation": {
        "apis": ["AdjustTokenPrivileges", "OpenProcessToken", "LookupPrivilegeValueW"],
        "min_matches": 2,
        "description": "Privilege escalation via token manipulation"
    },
    "keylogging": {
        "apis": ["GetAsyncKeyState", "SetWindowsHookEx", "GetKeyState"],
        "min_matches": 1,
        "description": "Keystroke capture capability"
    },
    "network_c2": {
        "apis": ["InternetConnect", "HttpSendRequest", "InternetReadFile", "WinHttpSendRequest"],
        "min_matches": 2,
        "description": "HTTP-based C2 communication"
    },
    "anti_forensic": {
        "apis": ["SetFileAttributesW", "DeleteFileW"],
        "strings": ["silent", "erase", "clean"],
        "min_matches": 1,
        "description": "Anti-forensic file operations"
    },
    "dynamic_resolution": {
        "apis": ["LoadLibraryW", "GetProcAddress", "FreeLibrary"],
        "min_matches": 2,
        "description": "Dynamic API resolution (evasion)"
    },
    "ransomware": {
        "apis": ["CryptEncrypt", "BCryptEncrypt"],
        "strings": ["ransom", ".locked", ".encrypted", "WNCRY"],
        "min_matches": 1,
        "description": "File encryption for ransom"
    },
    "screen_capture": {
        "apis": ["GetDC", "BitBlt"],
        "min_matches": 1,
        "description": "Screen capture capability"
    },
    "credential_dumping": {
        "apis": ["OpenProcess", "VirtualAlloc", "memcpy"],
        "strings": ["LSASS", "SAM", "wdigest"],
        "min_matches": 1,
        "description": "OS credential dumping"
    },
    "ShellcodeExecution": {
        "technique": "T1055",
        "tactic": "Defense Evasion / Privilege Escalation",
        "description": "In-process shellcode execution. Distinct from remote injection — runs in attacker's own process.",
        "required_apis": ["VirtualAlloc", "VirtualProtect", "CreateThread"],
        "supporting_apis": ["RtlMoveMemory", "NtWriteVirtualMemory", "NtDelayExecution"],
        "string_hints": [],
        "api_sequence": "VirtualAlloc -> RtlMoveMemory/memcpy -> VirtualProtect(PAGE_EXECUTE_READ) -> CreateThread",
        "notes": "VirtualAlloc is required — memory must be allocated before it can be made executable. Without it the pattern is incomplete.",
        "apis": ["VirtualAlloc", "VirtualProtect", "CreateThread", "RtlMoveMemory", "NtWriteVirtualMemory", "NtDelayExecution"],
        "min_matches": 2,
        "strings": [],
    },
    "RemoteProcessInjection": {
        "technique": "T1055.003",
        "tactic": "Defense Evasion / Privilege Escalation",
        "description": "Classic remote injection: allocate memory in a remote process, write payload, create remote thread.",
        "required_apis": ["OpenProcess", "VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread"],
        "supporting_apis": ["VirtualProtectEx", "NtCreateThreadEx"],
        "string_hints": [],
        "api_sequence": "OpenProcess -> VirtualAllocEx -> WriteProcessMemory -> VirtualProtectEx -> CreateRemoteThread",
        "notes": "",
        "apis": ["OpenProcess", "VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread", "VirtualProtectEx", "NtCreateThreadEx"],
        "min_matches": 2,
        "strings": [],
    },
    "ProcessHollowing": {
        "technique": "T1055.012",
        "tactic": "Defense Evasion / Privilege Escalation",
        "description": "Spawns a legitimate process suspended, unmaps its image, injects malicious PE, redirects execution via thread context.",
        "required_apis": ["CreateProcess", "NtUnmapViewOfSection", "VirtualAllocEx", "WriteProcessMemory", "GetThreadContext", "SetThreadContext", "ResumeThread"],
        "supporting_apis": ["VirtualProtectEx", "ZwUnmapViewOfSection", "ReadProcessMemory"],
        "string_hints": [],
        "api_sequence": "CreateProcess(SUSPENDED) -> NtUnmapViewOfSection -> VirtualAllocEx -> WriteProcessMemory -> VirtualProtectEx -> GetThreadContext -> SetThreadContext -> ResumeThread",
        "notes": "GetThreadContext and SetThreadContext are mandatory — they redirect EIP/RIP to the injected payload entry point.",
        "apis": ["CreateProcess", "NtUnmapViewOfSection", "VirtualAllocEx", "WriteProcessMemory", "GetThreadContext", "SetThreadContext", "ResumeThread", "VirtualProtectEx", "ZwUnmapViewOfSection", "ReadProcessMemory"],
        "min_matches": 3,
        "strings": [],
    },
    "SectionInjection": {
        "technique": "T1055.015",
        "tactic": "Defense Evasion / Privilege Escalation",
        "description": "Section-based injection via memory-mapped files. Avoids VirtualAllocEx+WriteProcessMemory which are commonly hooked. NT-layer variants bypass Win32 API hooks entirely.",
        "required_apis": ["CreateFileMapping", "MapViewOfFile"],
        "supporting_apis": ["NtCreateSection", "NtMapViewOfSection", "ZwMapViewOfSection", "OpenProcess"],
        "string_hints": [],
        "api_sequence": "NtCreateSection -> NtMapViewOfSection(local) -> memcpy(payload) -> NtMapViewOfSection(remote) -> CreateRemoteThread/NtCreateThreadEx",
        "notes": "Modern malware uses NT-layer NtCreateSection/NtMapViewOfSection directly to bypass Win32 hooks.",
        "apis": ["CreateFileMapping", "MapViewOfFile", "NtCreateSection", "NtMapViewOfSection", "ZwMapViewOfSection", "OpenProcess"],
        "min_matches": 1,
        "strings": [],
    },
    "TokenImpersonation": {
        "technique": "T1134",
        "tactic": "Defense Evasion / Privilege Escalation",
        "description": "Steals and impersonates access tokens for privilege escalation or lateral movement.",
        "required_apis": ["OpenProcessToken", "DuplicateTokenEx", "ImpersonateLoggedOnUser"],
        "supporting_apis": ["OpenThreadToken", "SetThreadToken", "LogonUser", "AdjustTokenPrivileges", "LookupPrivilegeValue"],
        "string_hints": ["SeDebugPrivilege", "SeImpersonatePrivilege", "SeTcbPrivilege"],
        "api_sequence": "OpenProcessToken/OpenThreadToken -> DuplicateTokenEx -> ImpersonateLoggedOnUser or SetThreadToken",
        "notes": "",
        "apis": ["OpenProcessToken", "DuplicateTokenEx", "ImpersonateLoggedOnUser", "OpenThreadToken", "SetThreadToken", "LogonUser", "AdjustTokenPrivileges", "LookupPrivilegeValue"],
        "min_matches": 2,
        "strings": ["SeDebugPrivilege", "SeImpersonatePrivilege", "SeTcbPrivilege"],
    },
    "ServicePersistence": {
        "technique": "T1543.003",
        "tactic": "Persistence / Privilege Escalation",
        "description": "Creates or modifies a Windows service for persistence. Used by ransomware, backdoors, and RATs.",
        "required_apis": ["OpenSCManager", "CreateService", "StartService"],
        "supporting_apis": ["ChangeServiceConfig", "OpenService", "DeleteService"],
        "string_hints": ["SYSTEM\\CurrentControlSet\\Services", "binPath", "SERVICE_AUTO_START"],
        "api_sequence": "OpenSCManager -> CreateService(SERVICE_AUTO_START) -> StartService",
        "notes": "MITRE sub-technique T1543.003 (Windows Service). T1543.002 is Kernel Modules — a different and less common technique.",
        "apis": ["OpenSCManager", "CreateService", "StartService", "ChangeServiceConfig", "OpenService", "DeleteService"],
        "min_matches": 2,
        "strings": ["SYSTEM\\CurrentControlSet\\Services", "binPath", "SERVICE_AUTO_START"],
    },
    "ProcessEnumeration": {
        "technique": "T1057",
        "tactic": "Discovery",
        "description": "Enumerates running processes to find injection targets or detect security/analysis tools.",
        "required_apis": ["CreateToolhelp32Snapshot", "Process32FirstW", "Process32NextW"],
        "supporting_apis": ["EnumProcesses", "NtQuerySystemInformation", "OpenProcess"],
        "string_hints": ["tasklist", "pslist"],
        "api_sequence": "CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS) -> Process32First -> Process32Next (loop)",
        "notes": "",
        "apis": ["CreateToolhelp32Snapshot", "Process32FirstW", "Process32NextW", "EnumProcesses", "NtQuerySystemInformation", "OpenProcess"],
        "min_matches": 2,
        "strings": ["tasklist", "pslist"],
    },
    "MutexSingleInstance": {
        "technique": "T1480",
        "tactic": "Defense Evasion",
        "description": "Mutex-based single-instance enforcement. A very distinctive behavioral fingerprint present in virtually all malware families.",
        "required_apis": ["CreateMutex"],
        "supporting_apis": ["CreateMutexEx", "OpenMutex"],
        "string_hints": [],
        "api_sequence": "CreateMutex -> GetLastError(ERROR_ALREADY_EXISTS check) -> exit if already running",
        "notes": "The mutex name itself is often a high-fidelity IOC unique to a malware family.",
        "apis": ["CreateMutex", "CreateMutexEx", "OpenMutex"],
        "min_matches": 1,
        "strings": [],
    },
    "ClipboardTheft": {
        "technique": "T1115",
        "tactic": "Collection",
        "description": "Steals clipboard contents. Used by crypto-stealers to capture wallet addresses, by RATs for credential theft.",
        "required_apis": ["OpenClipboard", "GetClipboardData"],
        "supporting_apis": ["SetClipboardData", "CloseClipboard", "EmptyClipboard"],
        "string_hints": [],
        "api_sequence": "OpenClipboard(NULL) -> GetClipboardData(CF_TEXT/CF_UNICODETEXT) -> CloseClipboard",
        "notes": "",
        "apis": ["OpenClipboard", "GetClipboardData", "SetClipboardData", "CloseClipboard", "EmptyClipboard"],
        "min_matches": 1,
        "strings": [],
    },
    "WinHttpC2": {
        "technique": "T1071.001",
        "tactic": "Command and Control",
        "description": "Full HTTP/HTTPS C2 communication using WinHTTP. The preferred stack for modern malware over legacy WinINet.",
        "required_apis": ["WinHttpOpen", "WinHttpConnect", "WinHttpSendRequest", "WinHttpReceiveResponse"],
        "supporting_apis": ["WinHttpReadData", "WinHttpAddRequestHeaders", "WinHttpSetOption", "WinHttpQueryHeaders"],
        "string_hints": ["User-Agent", "Content-Type", "POST", "GET", "/api/", "/gate/", "/panel/"],
        "api_sequence": "WinHttpOpen -> WinHttpConnect -> WinHttpOpenRequest -> WinHttpSendRequest -> WinHttpReceiveResponse -> WinHttpReadData",
        "notes": "",
        "apis": ["WinHttpOpen", "WinHttpConnect", "WinHttpSendRequest", "WinHttpReceiveResponse", "WinHttpReadData", "WinHttpAddRequestHeaders", "WinHttpSetOption", "WinHttpQueryHeaders"],
        "min_matches": 2,
        "strings": ["User-Agent", "Content-Type", "POST", "GET", "/api/", "/gate/", "/panel/"],
    },
    "DNSResolution": {
        "technique": "T1071.004",
        "tactic": "Command and Control",
        "description": "DNS-based C2 domain resolution. Precedes any network C2 connection.",
        "required_apis": ["gethostbyname", "getaddrinfo"],
        "supporting_apis": ["DnsQuery_A", "DnsQuery_W", "WSALookupServiceBegin"],
        "string_hints": [],
        "api_sequence": "gethostbyname/getaddrinfo -> connect/WSAConnect",
        "notes": "",
        "apis": ["gethostbyname", "getaddrinfo", "DnsQuery_A", "DnsQuery_W", "WSALookupServiceBegin"],
        "min_matches": 1,
        "strings": [],
    },
    "NamedPipeC2": {
        "technique": "T1559.001",
        "tactic": "Execution / Command and Control",
        "description": "IPC and C2 via named pipes. Used for SMB lateral movement, pipe impersonation, and local inter-process C2.",
        "required_apis": ["CreateNamedPipe", "ConnectNamedPipe", "WriteFile", "ReadFile"],
        "supporting_apis": ["WaitNamedPipe", "CallNamedPipe", "ImpersonateNamedPipeClient"],
        "string_hints": ["\\\\.\\pipe\\", "\\pipe\\"],
        "api_sequence": "CreateNamedPipe -> ConnectNamedPipe -> ReadFile/WriteFile (data exchange)",
        "notes": "WriteFile and ReadFile are required additions — they handle the actual data flow through the pipe.",
        "apis": ["CreateNamedPipe", "ConnectNamedPipe", "WriteFile", "ReadFile", "WaitNamedPipe", "CallNamedPipe", "ImpersonateNamedPipeClient"],
        "min_matches": 2,
        "strings": ["\\\\.\\pipe\\", "\\pipe\\"],
    },
    "EventLogClearing": {
        "technique": "T1070.001",
        "tactic": "Defense Evasion",
        "description": "Clears Windows event logs to remove forensic evidence of malicious activity.",
        "required_apis": ["ClearEventLog"],
        "supporting_apis": ["OpenEventLog", "CloseEventLog"],
        "string_hints": ["Security", "System", "Application", "wevtutil"],
        "api_sequence": "OpenEventLog -> ClearEventLog -> CloseEventLog",
        "notes": "",
        "apis": ["ClearEventLog", "OpenEventLog", "CloseEventLog"],
        "min_matches": 1,
        "strings": ["Security", "System", "Application", "wevtutil"],
    },
    "AntiDebugging": {
        "technique": "T1497.001",
        "tactic": "Defense Evasion / Discovery",
        "description": "Anti-debugging and anti-analysis checks. Packed or protected malware almost always checks for debuggers before executing.",
        "required_apis": ["IsDebuggerPresent", "CheckRemoteDebuggerPresent", "NtQueryInformationProcess"],
        "supporting_apis": ["OutputDebugString", "QueryPerformanceCounter", "GetTickCount", "GetTickCount64"],
        "string_hints": [],
        "api_sequence": "IsDebuggerPresent -> CheckRemoteDebuggerPresent -> NtQueryInformationProcess(ProcessDebugPort)",
        "notes": "NtQueryInformationProcess with ProcessDebugPort (value 7) is the most evasion-resistant check and must be included.",
        "apis": ["IsDebuggerPresent", "CheckRemoteDebuggerPresent", "NtQueryInformationProcess", "OutputDebugString", "QueryPerformanceCounter", "GetTickCount", "GetTickCount64"],
        "min_matches": 2,
        "strings": [],
    },
    "RegistryQuery": {
        "technique": "T1012",
        "tactic": "Discovery",
        "description": "Registry discovery: reads persistence keys, checks installed software, reads system configuration.",
        "required_apis": ["RegOpenKeyEx", "RegQueryValueEx"],
        "supporting_apis": ["RegEnumKey", "RegEnumValue", "RegCloseKey"],
        "string_hints": ["SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run", "SYSTEM\\CurrentControlSet", "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion"],
        "api_sequence": "RegOpenKeyEx -> RegQueryValueEx/RegEnumKey/RegEnumValue -> RegCloseKey",
        "notes": "",
        "apis": ["RegOpenKeyEx", "RegQueryValueEx", "RegEnumKey", "RegEnumValue", "RegCloseKey"],
        "min_matches": 1,
        "strings": ["SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run", "SYSTEM\\CurrentControlSet", "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion"],
    },
    "AccountCreation": {
        "technique": "T1136.001",
        "tactic": "Persistence",
        "description": "Creates local user accounts for persistence. Often followed by adding the account to Administrators group.",
        "required_apis": ["NetUserAdd"],
        "supporting_apis": ["NetLocalGroupAddMembers", "NetUserSetInfo", "NetUserGetInfo"],
        "string_hints": ["net user", "net localgroup", "administrators"],
        "api_sequence": "NetUserAdd -> NetLocalGroupAddMembers(Administrators)",
        "notes": "",
        "apis": ["NetUserAdd", "NetLocalGroupAddMembers", "NetUserSetInfo", "NetUserGetInfo"],
        "min_matches": 1,
        "strings": ["net user", "net localgroup", "administrators"],
    },
    "ShadowCopyDeletion": {
        "technique": "T1490",
        "tactic": "Impact",
        "description": "Deletes volume shadow copies to prevent recovery. Standard ransomware pre-encryption step. CRITICAL: WMI-based deletion avoids spawning vssadmin.exe entirely.",
        "required_apis": ["CreateProcess", "ShellExecuteA", "ShellExecuteW"],
        "supporting_apis": ["CoCreateInstance", "IWbemServices"],
        "string_hints": ["vssadmin delete shadows", "wbadmin delete catalog", "bcdedit /set recoveryenabled no", "bcdedit /set bootstatuspolicy ignoreallfailures", "Win32_ShadowCopy", "wmic shadowcopy delete"],
        "api_sequence": "Option A: CreateProcess(vssadmin.exe 'delete shadows /all /quiet') | Option B: CoCreateInstance(WMI) -> IWbemLocator -> IWbemServices.ExecMethod(Win32_ShadowCopy.Delete)",
        "notes": "Detect BOTH process-spawn AND WMI COM API paths. WMI-based deletion is the stealthier variant.",
        "apis": ["CreateProcess", "ShellExecuteA", "ShellExecuteW", "CoCreateInstance", "IWbemServices"],
        "min_matches": 1,
        "strings": ["vssadmin delete shadows", "wbadmin delete catalog", "bcdedit /set recoveryenabled no", "bcdedit /set bootstatuspolicy ignoreallfailures", "Win32_ShadowCopy", "wmic shadowcopy delete"],
    },
    "DataExfiltration": {
        "technique": "T1041",
        "tactic": "Exfiltration",
        "description": "Data exfiltration over C2 channel via raw sockets or HTTP.",
        "required_apis": ["send", "WSASend"],
        "supporting_apis": ["recv", "WSARecv", "connect", "WinHttpSendRequest", "HttpSendRequest", "WinHttpWriteData", "HttpSendRequestEx"],
        "string_hints": [],
        "api_sequence": "connect/WinHttpConnect -> send/WinHttpSendRequest/HttpSendRequestEx -> recv confirmation",
        "notes": "Removed InternetWriteFile — replaced with WinHttpWriteData and HttpSendRequestEx which are the correct APIs for HTTP-based data upload.",
        "apis": ["send", "WSASend", "recv", "WSARecv", "connect", "WinHttpSendRequest", "HttpSendRequest", "WinHttpWriteData", "HttpSendRequestEx"],
        "min_matches": 1,
        "strings": [],
    },
    "WindowEnumeration": {
        "technique": "T1010",
        "tactic": "Discovery / Defense Evasion",
        "description": "Enumerates application windows to detect RE/analysis tools or for UI-based targeting.",
        "required_apis": ["FindWindowA", "FindWindowW", "EnumWindows"],
        "supporting_apis": ["EnumChildWindows", "GetWindowTextA", "GetWindowTextW", "GetClassName"],
        "string_hints": ["ollydbg", "x64dbg", "ida", "wireshark", "processhacker", "procmon", "fiddler", "pestudio", "die", "cff explorer"],
        "api_sequence": "EnumWindows(callback) -> GetWindowText -> compare against target list",
        "notes": "",
        "apis": ["FindWindowA", "FindWindowW", "EnumWindows", "EnumChildWindows", "GetWindowTextA", "GetWindowTextW", "GetClassName"],
        "min_matches": 2,
        "strings": ["ollydbg", "x64dbg", "ida", "wireshark", "processhacker", "procmon", "fiddler", "pestudio", "die", "cff explorer"],
    },
    "CredentialDumping": {
        "technique": "T1003.001",
        "tactic": "Credential Access",
        "description": "Dumps credentials from LSASS memory.",
        "required_apis": ["OpenProcess", "ReadProcessMemory", "MiniDumpWriteDump"],
        "supporting_apis": ["NtReadVirtualMemory", "RtlMoveMemory", "AdjustTokenPrivileges", "LookupPrivilegeValue"],
        "string_hints": ["lsass.exe", "sekurlsa", "mimikatz", "procdump"],
        "api_sequence": "OpenProcess(lsass.exe, PROCESS_VM_READ) -> ReadProcessMemory/MiniDumpWriteDump",
        "notes": "SeDebugPrivilege must be enabled via AdjustTokenPrivileges before OpenProcess on LSASS will succeed.",
        "apis": ["OpenProcess", "ReadProcessMemory", "MiniDumpWriteDump", "NtReadVirtualMemory", "RtlMoveMemory", "AdjustTokenPrivileges", "LookupPrivilegeValue"],
        "min_matches": 2,
        "strings": ["lsass.exe", "sekurlsa", "mimikatz", "procdump"],
    },
    "ExecutionDelay": {
        "technique": "T1497.003",
        "tactic": "Defense Evasion / Discovery",
        "description": "Time-based sandbox evasion using sleep calls or timing checks to outlast sandbox analysis windows.",
        "required_apis": ["Sleep", "NtDelayExecution"],
        "supporting_apis": ["WaitForSingleObject", "QueryPerformanceCounter", "GetTickCount", "GetTickCount64", "SetTimer"],
        "string_hints": [],
        "api_sequence": "Sleep(large_value) or QueryPerformanceCounter -> delta check -> exit if too fast",
        "notes": "NtDelayExecution is the NT-layer equivalent of Sleep and is used to bypass user-mode hooks on Sleep.",
        "apis": ["Sleep", "NtDelayExecution", "WaitForSingleObject", "QueryPerformanceCounter", "GetTickCount", "GetTickCount64", "SetTimer"],
        "min_matches": 1,
        "strings": [],
    },
    "FileEncryption": {
        "technique": "T1486",
        "tactic": "Impact",
        "description": "File encryption for ransom using CryptoAPI. Full chain: acquire context, derive key from password, enumerate files, encrypt each.",
        "required_apis": ["CryptAcquireContextW", "CryptDeriveKey", "CryptEncrypt"],
        "supporting_apis": ["CryptGenKey", "CryptHashData", "CryptCreateHash", "CryptImportKey", "CryptExportKey", "FindFirstFileW", "FindNextFileW", "FindFirstFileA", "CreateFileW", "CreateFileA", "WriteFile"],
        "string_hints": [".locked", ".encrypted", ".crypto", "ransom", "HOW_TO_DECRYPT", "README_DECRYPT"],
        "api_sequence": "CryptAcquireContext -> CryptCreateHash -> CryptHashData(password) -> CryptDeriveKey -> FindFirstFile/FindNextFile(loop) -> CreateFile -> CryptEncrypt -> WriteFile",
        "notes": "CryptoAPI chain is the classic ransomware encryption pattern. BCryptEncrypt variant is covered separately in ransomware pattern.",
        "apis": ["CryptAcquireContextW", "CryptAcquireContextA", "CryptDeriveKey", "CryptEncrypt", "CryptGenKey", "CryptHashData", "CryptCreateHash", "CryptImportKey", "CryptExportKey", "FindFirstFileW", "FindNextFileW", "FindFirstFileA", "CreateFileW", "CreateFileA", "WriteFile"],
        "min_matches": 2,
        "strings": [".locked", ".encrypted", ".crypto", "ransom", "HOW_TO_DECRYPT", "README_DECRYPT"],
    },
    "ProcessTermination": {
        "technique": "T1485",
        "tactic": "Impact",
        "description": "Terminates processes. Used by malware to kill security products, competing malware, or to cause service disruption.",
        "required_apis": ["TerminateProcess", "TerminateThread"],
        "supporting_apis": ["OpenProcess", "OpenThread", "NtTerminateProcess"],
        "string_hints": ["taskkill", "Stop-Process", "wmic process"],
        "api_sequence": "OpenProcess(target) -> TerminateProcess(0)",
        "notes": "",
        "apis": ["TerminateProcess", "TerminateThread", "OpenProcess", "OpenThread", "NtTerminateProcess"],
        "min_matches": 1,
        "strings": ["taskkill", "Stop-Process", "wmic process"],
    },
    "FileEnumeration": {
        "technique": "T1083",
        "tactic": "Discovery",
        "description": "Enumerates files and directories. Used by ransomware to find encryption targets, by info-stealers to find documents, by wipers to find deletion targets.",
        "required_apis": ["FindFirstFileW", "FindFirstFileA"],
        "supporting_apis": ["FindNextFileW", "FindNextFileA", "GetFileSize", "GetFileSizeEx", "CreateFileW", "CreateFileA", "SetFilePointer", "GetFileAttributesW", "GetFileAttributesA"],
        "string_hints": ["*.doc", "*.xls", "*.pdf", "*.jpg", "C:\\Users", "C:\\Documents"],
        "api_sequence": "FindFirstFile(pattern) -> loop(FindNextFile) -> GetFileSize -> CreateFile -> process",
        "notes": "FindFirstFileW + FindNextFileW loop is the standard file enumeration pattern in Windows malware.",
        "apis": ["FindFirstFileW", "FindFirstFileA", "FindNextFileW", "FindNextFileA", "GetFileSize", "GetFileSizeEx", "CreateFileW", "CreateFileA", "SetFilePointer", "GetFileAttributesW", "GetFileAttributesA"],
        "min_matches": 1,
        "strings": ["*.doc", "*.xls", "*.pdf", "*.jpg", "C:\\Users", "C:\\Documents"],
    },
    "SystemDiscovery": {
        "technique": "T1082",
        "tactic": "Discovery",
        "description": "System information discovery. Collects hostname, username, OS version, hardware info for fingerprinting and targeting.",
        "required_apis": ["GetComputerNameW", "GetUserNameW", "GetVolumeInformationW"],
        "supporting_apis": ["IsWow64Process", "IsWow64Process2", "GetSystemDirectoryW", "GetEnvironmentVariableW", "GetLogicalDriveStringsW", "GetDriveTypeW", "GetNativeSystemInfo", "GetSystemInfo", "GetVersionExW", "GetVersionExA"],
        "string_hints": ["COMPUTERNAME", "USERNAME", "OS", "PROCESSOR_ARCHITECTURE"],
        "api_sequence": "GetComputerName -> GetUserName -> GetVersionEx -> IsWow64Process -> GetVolumeInformation",
        "notes": "",
        "apis": ["GetComputerNameW", "GetUserNameW", "GetVolumeInformationW", "IsWow64Process", "IsWow64Process2", "GetSystemDirectoryW", "GetEnvironmentVariableW", "GetLogicalDriveStringsW", "GetDriveTypeW", "GetNativeSystemInfo", "GetSystemInfo", "GetVersionExW", "GetVersionExA"],
        "min_matches": 2,
        "strings": ["COMPUTERNAME", "USERNAME", "OS", "PROCESSOR_ARCHITECTURE"],
    },
    "RawSocketC2": {
        "technique": "T1041",
        "tactic": "Exfiltration / Command and Control",
        "description": "Raw socket-based C2 communication. Custom protocol over TCP/UDP, bypassing HTTP-based detection.",
        "required_apis": ["socket", "connect", "send"],
        "supporting_apis": ["recv", "closesocket", "WSASend", "WSARecv", "WSAConnect", "setsockopt", "getsockopt", "htons", "htonl", "ntohs", "ntohl", "inet_addr", "inet_pton", "bind", "listen", "accept", "shutdown"],
        "string_hints": [],
        "api_sequence": "WSAStartup -> socket -> connect -> send/recv loop -> closesocket",
        "notes": "Raw sockets are used by custom-protocol C2 implants that don't use HTTP. WSAStartup is already covered by the existing network_c2 pattern.",
        "apis": ["socket", "connect", "send", "recv", "closesocket", "WSASend", "WSARecv", "WSAConnect", "setsockopt", "getsockopt", "htons", "htonl", "ntohs", "ntohl", "inet_addr", "inet_pton", "bind", "listen", "accept", "shutdown"],
        "min_matches": 2,
        "strings": [],
    },
    "WMIPersistence": {
        "technique": "T1047",
        "tactic": "Execution / Persistence",
        "description": "WMI-based persistence and execution. Uses COM API to interact with WMI for stealthy process creation, lateral movement, and event subscription persistence.",
        "required_apis": ["CoInitializeEx", "CoCreateInstance"],
        "supporting_apis": ["CoSetProxyBlanket", "CoInitializeSecurity", "IWbemLocator", "IWbemServices", "CoUninitialize"],
        "string_hints": ["root\\cimv2", "Win32_Process", "__EventFilter", "CommandLineEventConsumer", "ActiveScriptEventConsumer"],
        "api_sequence": "CoInitializeEx -> CoCreateInstance(IWbemLocator) -> IWbemLocator.ConnectServer(root\\cimv2) -> CoSetProxyBlanket -> IWbemServices.ExecQuery / ExecMethod",
        "notes": "WMI event subscription persistence (__EventFilter + CommandLineEventConsumer) is fileless and survives reboots.",
        "apis": ["CoInitializeEx", "CoInitialize", "CoCreateInstance", "CoCreateInstanceEx", "CoSetProxyBlanket", "CoInitializeSecurity", "IWbemLocator", "IWbemServices", "CoUninitialize"],
        "min_matches": 2,
        "strings": ["root\\cimv2", "Win32_Process", "__EventFilter", "CommandLineEventConsumer", "ActiveScriptEventConsumer"],
    },
    "PipeImpersonation": {
        "technique": "T1559.001",
        "tactic": "Defense Evasion / Privilege Escalation",
        "description": "Named pipe impersonation attack. Creates a named pipe, tricks a higher-privileged process into connecting, then impersonates the client token.",
        "required_apis": ["CreateNamedPipe", "ImpersonateNamedPipeClient"],
        "supporting_apis": ["ConnectNamedPipe", "WaitNamedPipe", "ReadFile", "WriteFile", "DuplicateTokenEx", "SetThreadToken"],
        "string_hints": ["\\\\.\\pipe\\", "SeImpersonatePrivilege"],
        "api_sequence": "CreateNamedPipe -> ConnectNamedPipe (wait for privileged client) -> ImpersonateNamedPipeClient -> DuplicateTokenEx -> CreateProcessWithTokenW",
        "notes": "Requires SeImpersonatePrivilege. Used in potato-style privilege escalation attacks.",
        "apis": ["CreateNamedPipe", "ImpersonateNamedPipeClient", "ConnectNamedPipe", "WaitNamedPipe", "ReadFile", "WriteFile", "DuplicateTokenEx", "SetThreadToken"],
        "min_matches": 1,
        "strings": ["\\\\.\\pipe\\", "SeImpersonatePrivilege"],
    },
    "DLLHijacking": {
        "technique": "T1027.007",
        "tactic": "Persistence / Defense Evasion",
        "description": "DLL hijacking / search order exploitation. Places a malicious DLL in a directory where the application will load it before the legitimate one.",
        "required_apis": ["LoadLibraryA", "LoadLibraryExW"],
        "supporting_apis": ["LoadLibraryW", "LoadLibraryExA", "GetModuleHandleW", "GetProcAddress", "SetFileAttributesW", "WriteFile", "CreateFileW"],
        "string_hints": [".dll", "System32", "SysWOW64"],
        "api_sequence": "CreateFile(malicious.dll) -> WriteFile(payload) -> LoadLibrary / LoadLibraryEx (trigger)",
        "notes": "Search order hijacking exploits Windows DLL search path. Phantom DLL hijacking uses missing DLLs.",
        "apis": ["LoadLibraryA", "LoadLibraryExW", "LoadLibraryW", "LoadLibraryExA", "GetModuleHandleW", "GetProcAddress", "SetFileAttributesW", "WriteFile", "CreateFileW"],
        "min_matches": 1,
        "strings": [".dll", "System32", "SysWOW64"],
    },
    "LinuxProcessInjection": {
        "technique": "T1055",
        "tactic": "Defense Evasion / Privilege Escalation",
        "description": "Linux process injection via ptrace or cross-process memory access. ptrace attaches to target, reads/writes memory, sets registers. process_vm_writev writes without ptrace.",
        "required_apis": ["ptrace"],
        "supporting_apis": ["process_vm_readv", "process_vm_writev", "mmap", "mprotect"],
        "string_hints": ["/proc/", "/proc/self/mem", "PTRACE_ATTACH", "PTRACE_POKETEXT"],
        "api_sequence": "ptrace(PTRACE_ATTACH, pid) -> ptrace(PTRACE_POKETEXT, pid, addr, data) -> ptrace(PTRACE_CONT, pid)",
        "notes": "ptrace is the primary Linux injection primitive. process_vm_writev is a stealthier alternative.",
        "apis": ["ptrace", "process_vm_readv", "process_vm_writev", "mmap", "mprotect"],
        "min_matches": 1,
        "strings": ["/proc/", "/proc/self/mem"],
    },
    "LinuxCredentialDumping": {
        "technique": "T1003.008",
        "tactic": "Credential Access",
        "description": "Reads /etc/passwd and /etc/shadow for password hashes. getspnam/getspent read shadow hashes directly.",
        "required_apis": ["getspnam", "getspent"],
        "supporting_apis": ["getpwuid", "getpwnam", "getpwent"],
        "string_hints": ["/etc/shadow", "/etc/passwd", "root:$", "$6$"],
        "api_sequence": "getpwent() loop -> getspent() loop -> extract password hashes",
        "notes": "Linux equivalent of LSASS/SAM dumping. /etc/shadow requires root privileges.",
        "apis": ["getspnam", "getspent", "getpwuid", "getpwnam", "getpwent"],
        "min_matches": 1,
        "strings": ["/etc/shadow", "/etc/passwd"],
    },
    "LinuxRootkitLKM": {
        "technique": "T1547.006",
        "tactic": "Persistence / Defense Evasion",
        "description": "Loads/unloads Linux Kernel Modules (LKMs) for rootkit persistence and kernel-level hooking.",
        "required_apis": ["init_module", "finit_module"],
        "supporting_apis": ["delete_module"],
        "string_hints": ["/lib/modules", "insmod", "rmmod", "modprobe"],
        "api_sequence": "init_module/finit_module(ko_data) -> hook syscalls -> delete_module on cleanup",
        "notes": "LKMs operate in kernel space and can hook syscalls, hide processes, and hide files.",
        "apis": ["init_module", "finit_module", "delete_module"],
        "min_matches": 1,
        "strings": ["/lib/modules", "insmod", "rmmod"],
    },
    "LinuxPrivilegeEscalation": {
        "technique": "T1548.001",
        "tactic": "Privilege Escalation",
        "description": "Setuid/setgid privilege escalation. Changes process UID/GID to gain root. SUID binary abuse is the most common Linux privilege escalation vector.",
        "required_apis": ["setuid", "setgid"],
        "supporting_apis": ["seteuid", "setegid", "setreuid", "setregid", "setresuid", "setresgid"],
        "string_hints": ["setuid(0)", "/etc/sudoers", "SUID"],
        "api_sequence": "setuid(0) -> setgid(0) -> execute payload as root",
        "notes": "setuid(0) is the classic root escalation call. SUID binaries that call setuid(0) are common targets.",
        "apis": ["setuid", "setgid", "seteuid", "setegid", "setreuid", "setregid", "setresuid", "setresgid"],
        "min_matches": 1,
        "strings": [],
    },
    "MacOSKeylogging": {
        "technique": "T1056.001",
        "tactic": "Collection",
        "description": "macOS keylogging via CoreGraphics event tap. CGEventTapCreate installs a system-wide keyboard event tap.",
        "required_apis": ["CGEventTapCreate"],
        "supporting_apis": ["CGEventTapEnable"],
        "string_hints": ["kCGSessionEventTap", "kCGHeadInsertEventTap", "kCGEventKeyDown"],
        "api_sequence": "CGEventTapCreate(kCGSessionEventTap, kCGHeadInsertEventTap, kCGEventTapOptionListenOnly, CGEventMaskBit(kCGEventKeyDown), callback) -> CGEventTapEnable(tap, true)",
        "notes": "macOS equivalent of SetWindowsHookEx(WH_KEYBOARD_LL). Requires Accessibility permissions.",
        "apis": ["CGEventTapCreate", "CGEventTapEnable"],
        "min_matches": 1,
        "strings": ["kCGSessionEventTap", "kCGEventKeyDown"],
    },
    "MacOSProcessInjection": {
        "technique": "T1055",
        "tactic": "Defense Evasion / Privilege Escalation",
        "description": "macOS process injection via Mach task ports. task_for_pid gets the target task port, then Mach VM APIs inject code.",
        "required_apis": ["task_for_pid"],
        "supporting_apis": ["mach_msg", "vm_allocate", "vm_write", "vm_protect", "vm_read", "vm_deallocate"],
        "string_hints": ["task_for_pid", "MACH_PORT", "mach_msg"],
        "api_sequence": "task_for_pid(pid) -> vm_allocate(remote_task) -> vm_write(payload) -> vm_protect(RX) -> mach_msg(thread_create_running)",
        "notes": "task_for_pid requires root or special entitlements. The Mach VM APIs are the macOS equivalent of VirtualAllocEx+WriteProcessMemory+VirtualProtectEx.",
        "apis": ["task_for_pid", "mach_msg", "vm_allocate", "vm_write", "vm_protect", "vm_read", "vm_deallocate"],
        "min_matches": 1,
        "strings": [],
    },
    "LinuxAntiForensics": {
        "technique": "T1070.004",
        "tactic": "Defense Evasion",
        "description": "Linux anti-forensic file operations: deleting dropped payloads, renaming encrypted files, cleaning up evidence.",
        "required_apis": ["unlink", "unlinkat"],
        "supporting_apis": ["rename", "renameat", "renameat2", "remove", "truncate"],
        "string_hints": ["/tmp/", "/dev/shm/", "rm -rf", "shred"],
        "api_sequence": "unlink(dropped_payload) -> unlink(log_file) -> rename(encrypted_file)",
        "notes": "POSIX equivalent of DeleteFileW. Ransomware uses rename to add .encrypted extensions.",
        "apis": ["unlink", "unlinkat", "rename", "renameat", "renameat2", "remove", "truncate"],
        "min_matches": 1,
        "strings": ["/tmp/", "/dev/shm/"],
    },
    "SharedLibraryLoading": {
        "technique": "T1129",
        "tactic": "Execution / Defense Evasion",
        "description": "Dynamic shared library loading on Linux/macOS. dlopen loads a library, dlsym resolves function addresses. Equivalent to LoadLibrary+GetProcAddress.",
        "required_apis": ["dlopen"],
        "supporting_apis": ["dlsym", "dlclose"],
        "string_hints": [".so", ".dylib", "LD_PRELOAD", "dlopen"],
        "api_sequence": "dlopen(lib_path) -> dlsym(handle, func_name) -> call resolved function -> dlclose(handle)",
        "notes": "Used by malware to resolve APIs at runtime, load plugins, and avoid static import table analysis. LD_PRELOAD hijacking is a common persistence/evasion technique.",
        "apis": ["dlopen", "dlsym", "dlclose"],
        "min_matches": 1,
        "strings": [".so", ".dylib", "LD_PRELOAD"],
    },
}

MALWARE_FAMILY_SIGNATURES = {
    "Tyupkin (Backdoor.Win32.Tyupkin)": {
        "indicators": [
            "GenerateSixDigitNumber", "RegenerateSixDigitNumber",
            "MasterKey", "waitForMasterKey", "getMasterKeyMask",
            "executeDispense", "getCashUnitInfo", "prepareXFSManager",
            "isPINPadBusy", "GetEPPState", "MKEY_CLOSE_AND_ERASE",
            "MKEY_HIDE_APP", "MKEY_SHOW_APP", "MKEY_EXTEND_TIME",
            "MKEY_RANDOM_KEY", "MKEY_SESSION_KEY", "MKEY_REBOOT_SYS",
            "CU_CURRENCY", "CU_NOMINAL", "CU_ITEMS_LEFT",
            "CU_VALID_NR", "CU_CHOISE", "LOGICAL_SERVICE_NAMES",
            "GetConvertedPinPadKeys", "GetMasterKeyToPinFK",
            "getPINFKDigitFromDecimalNumber", "getDecimalNumberFromPINFKDigit",
            "ClearAllCassettesInfo", "DrawCasseteInfo",
        ],
        "description": "ATM-targeting backdoor that dispenses cash via XFS API. Uses master key authentication to control ATM dispenser cassettes."
    },
    "WannaCry": {
        "indicators": ["WNCRY", "WanaDecryptor", "taskdl.exe", "START.exe", "@WanaDecryptor@", "00000000.pky", "taskse.exe", "msg/m_bulgarian.wnry", "ric4"],
        "description": "Ransomware that encrypts files and demands Bitcoin payment. Spreads via SMB vulnerability EternalBlue (MS17-010)."
    },
    "Ploutus": {
        "indicators": ["dispense", "cassette", "present", "reject", "retract", "itemsleft", "ATM", "XFS", "keypad", "dispensing"],
        "description": "ATM malware that dispenses cash via XFS middleware. Uses external keypad or SMS for activation. One of the most sophisticated ATM malware families targeting banks worldwide."
    },
    "Emotet": {
        "indicators": ["Dharma", "psbot", "exel", "regsvr32", "Outlook", "Credential", "Banking", "TrickBot"],
        "description": "Banking trojan and malware dropper distributed via phishing emails. Steals credentials and delivers secondary payloads including TrickBot and Ryuk ransomware."
    },
    "CobaltStrike": {
        "indicators": ["beacon", "cobaltstrike", "stager", "shellcode", "jitter", "sleep_mask", "post-ex", "cobaltstrike.com"],
        "description": "Commercial penetration testing tool often used by APT groups and ransomware operators for C2 communication, lateral movement, and post-exploitation."
    },
    "Ryuk": {
        "indicators": ["RYUK", "HERMES", "UNIQUE_ID_DO_NOT_REMOVE", "stop.exe", "bat", "vssadmin delete shadows"],
        "description": "Targeted ransomware deployed after initial access via TrickBot or Emotet. Uses AES and RSA encryption and deletes volume shadow copies to prevent recovery."
    },
    "TrickBot": {
        "indicators": ["trick", "pwgrab", "sharedll", "inject", "systeminfo", "outlook", "browser", "crypt"],
        "description": "Modular banking trojan with credential theft, browser hooking, and network reconnaissance capabilities. Often serves as an initial access broker for ransomware."
    },
    "QakBot": {
        "indicators": ["QakBot", "Qbot", "pstorec", "hook32", "anti", "virt", "sandbox"],
        "description": "Banking trojan with worm capabilities. Steals financial data, delivers ransomware, and can propagate via USB drives and network shares."
    },
    "Gh0stRAT": {
        "indicators": ["Gh0st", "ghost", "remote", "screen", "capture", "keylog", "command", "socket"],
        "description": "Remote access trojan used by APT groups. Supports keylogging, screen capture, audio surveillance, file exfiltration, and process control."
    },
    "DarkComet": {
        "indicators": ["DarkComet", "DC_MUTEX", "cam capture", "keylogger", "password", "finder", "taskmanager"],
        "description": "Remote access trojan with surveillance capabilities including webcam capture, keylogging, file browsing, and password theft."
    },
    "Demon (C2 Framework)": {
        "indicators": ["demon", "notepad.exe", "VirtualAlloc", "VirtualProtect", "User-Agent", "POST", "x64.exe"],
        "description": "Rust-based C2 agent from the Hak5 framework. Supports process injection, shellcode execution, and HTTP/S C2 communication."
    },
    "SmokeLoader": {
        "indicators": ["smoke", "Smoke", "SMOKE", "inject", "loader", "drop"],
        "description": "Modular dropper malware used to deliver secondary payloads including banking trojans and ransomware. Known for injecting into Internet Explorer processes."
    },
    "AsyncRAT": {
        "indicators": ["AsyncRAT", "asyncrat", "Async", "remote", "keylog", "crypt", "clipboard"],
        "description": "Open-source remote access trojan written in C#. Supports keylogging, clipboard monitoring, cryptocurrency address swapping, and process management."
    },
    "NanoCore": {
        "indicators": ["NanoCore", "nanocore", "nancore", "remote", "plugin", "client"],
        "description": ".NET-based remote access trojan with plugin architecture. Supports file transfer, registry editing, screen capture, and webcam access."
    },
    "IcedID": {
        "indicators": ["IcedID", "icedid", " BokBot", "banking", "inject", "minerd", "libeay32"],
        "description": "Banking trojan with rootkit capabilities, also known as BokBot. Steals credentials and can be used as an initial access broker for ransomware delivery."
    },
    "FormBook": {
        "indicators": ["FormBook", "formbook", "Formbook", "infosteal", "keylog", "clipboard"],
        "description": "Information stealer sold as malware-as-a-service. Harvests credentials, keystrokes, screenshots, and form data from browsers."
    },
    "Agent Tesla": {
        "indicators": ["AgentTesla", "AgenTesla", "Agen", "AgenTesla2", "keylog", "stealer", "password"],
        "description": "Advanced keylogger and information stealer written in .NET. Steals credentials, keystrokes, screenshots, and clipboard data."
    },
    "Azorult": {
        "indicators": ["Azorult", "azorult", "AZOR", "steal", "wallet", "bitcoin", "password"],
        "description": "Information stealer that harvests passwords, browsing history, cryptocurrency wallet data, and other sensitive information."
    },
    "Unknown Packed": {
        "indicators": ["UPX", "Themida", "VMProtect", "packed", "obfusc"],
        "description": "Packed or obfuscated binary. The true payload is encrypted and requires runtime unpacking for full analysis. May indicate professional malware or commercial crypter."
    },
    "Poison Ivy": {
        "indicators": ["Poison Ivy", "PoisonIvy", "0x22C0", "CreateMutex", "BitBlt", "GetDC", "GetAsyncKeyState", "WSAStartup", "socket", "connect"],
        "description": "Remote access trojan used by Chinese APT groups. Supports screen capture, keylogging, file management, and command execution via custom protocol."
    },
    "PlugX": {
        "indicators": ["PlugX", "plugx", "Korplug", "VirtualAlloc", "VirtualProtect", "RtlMoveMemory", "WSAStartup", "socket", "connect", "recv", "send"],
        "description": "Chinese APT modular backdoor. Memory-resident payload, TCP C2 communication. Targets government and enterprise networks for espionage."
    },
    "Zeus": {
        "indicators": ["Zeus", "zeus", "ZBOT", ".bin", "SOCKS", "wshook", "hooks", "VirtualAllocEx", "CreateRemoteThread", "text/html"],
        "description": "Banking trojan with HTML injection, form grabbing, and SOCKS proxy. Steals banking credentials via man-in-the-browser attacks. One of the most prolific banking malware families."
    },
    "Dridex": {
        "indicators": ["Dridex", "dridex", "Bugat", "WSAStartup", "socket", "connect", "bind", "VirtualAllocEx", "WriteProcessMemory", "HttpSendRequest"],
        "description": "Banking trojan delivered via macro-laden documents. Features web injections, P2P C2 communication, and credential theft. Often used as initial access for ransomware delivery."
    },
    "Conti": {
        "indicators": ["Conti", "vssadmin delete shadows", "wbadmin delete catalog", "DisableRealtimeMonitoring", "Windows Defender", "CryptEncrypt", "BCryptEncrypt", "net stop", "taskkill"],
        "description": "Targeted ransomware operated as affiliate model. Uses AES+RSA encryption, deletes shadow copies, disables Windows Defender. Often deployed via CobaltStrike after initial access."
    },
    "LockBit": {
        "indicators": ["LockBit", "lockbit", ".lockbit", "SystemParametersInfo", "wallpaper", "CryptEncrypt", "BCryptEncrypt", "vssadmin delete shadows", "net stop", "taskkill"],
        "description": "Ransomware-as-a-service operation. Uses AES+RSA encryption, terminates specific services before encryption, changes desktop wallpaper with ransom note. One of the most active ransomware families."
    },
    "BlackCat (ALPHV)": {
        "indicators": ["BlackCat", "blackcat", ".blackcat", "ALPHV", "alphv", "Rust", "vssadmin delete shadows", "VirtualAlloc", "VirtualProtect"],
        "description": "Rust-based ransomware-as-a-service. Uses AES-256 encryption. Gains initial access via RDP, PSExec, or compromised credentials. Deletes shadow copies and targets enterprise environments."
    },
    "REvil (Sodinokibi)": {
        "indicators": ["REvil", "revil", "Sodinokibi", "sodinokibi", ".Sodinokibi", "CryptEncrypt", "BCryptEncrypt", "vssadmin delete shadows", "YOUR FILES"],
        "description": "Ransomware-as-a-service using elliptic curve cryptography and Salsa20. Operated via affiliate model. One of the most profitable ransomware operations before takedown."
    },
    "XMRig": {
        "indicators": ["xmrig", "XMRig", "stratum", "stratum+tcp", "pool", "mine", "monero", "XMR", "\"url\"", "\"user\"", "\"pass\""],
        "description": "Open-source cryptocurrency miner for Monero. Legitimate binary often repurposed by malware operators. Uses stratum protocol for mining pool communication. Commonly bundled with other malware for persistent mining."
    },
    "RedLine": {
        "indicators": ["RedLine", "redline", "Login Data", "Cookies", "Web Data", "Local State", "wallet.dat", "Electrum", "MetaMask", "HttpSendRequest", "InternetWriteFile", "CryptUnprotectData"],
        "description": "Information stealer targeting browser profiles and cryptocurrency wallets. Exfiltrates credentials, cookies, autofill data, and wallet files via HTTP POST. Sold as malware-as-a-service."
    },
    "BumbleBee": {
        "indicators": ["BumbleBee", "bumblebee", "Bumble", "NtMapViewOfSection", "ConnectNamedPipe", "CreateNamedPipe", "VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread"],
        "description": "Loader malware that replaced BazarLoader. Uses LPC/ALPC for inter-process communication and NtMapViewOfSection for process injection. Delivers ransomware and other payloads."
    },
    "WhisperGate": {
        "indicators": ["\\\\.\\PhysicalDrive0", "\\\\.\\C:", "DeviceIoControl", "WriteFile", "CreateFile", "FSCTL_ALLOW_EXTENDED_DASD_IO", "DECRYPT", "BITCOIN"],
        "description": "Destructive wiper masquerading as ransomware. Overwrites Master Boot Record and destroys data irrecoverably. Targets critical infrastructure. Used in attacks against Ukrainian organizations."
    },
}

MALWARE_CATEGORY_PROFILES = {
    "infostealer": {
        "description": "Steals credentials, browser data, crypto wallets, and sensitive files. Exfiltrates via HTTP POST, SMTP, or FTP.",
        "typical_behaviors": ["keylogging", "clipboard_theft", "browser_data_theft", "credential_theft", "c2_communication", "data_exfiltration"],
        "typical_apis": ["GetAsyncKeyState", "GetClipboardData", "OpenClipboard", "GetForegroundWindow", "InternetConnectA", "HttpSendRequestA", "InternetReadFile", "GetUserNameW", "SHGetFolderPathW", "FindFirstFileW", "CryptUnprotectData"],
        "common_families": ["RedLine", "Agent Tesla", "FormBook", "Azorult", "Raccoon", "Vidar", "Stealc", "LummaC2"],
        "distinguishing_factors": {
            "Agent Tesla": ".NET-based; often uses SMTP exfiltration (uses System.Net.Mail); keylogging via GetAsyncKeyState",
            "RedLine": "targets browser profiles + crypto wallets; uses HTTP POST to C2; often packs with custom or UPX",
            "FormBook": "process hollowing; form grabbing via hooks; uses HTTP for C2",
            "Azorult": "crypto wallet theft; clipboard modification for address swapping; DLL-based",
            "Raccoon": "crashdumps for browser credentials; uses mutex; HTTP C2",
            "Vidar": "fork of Arkei; targets browser data + 2FA apps; uses steam API",
            "Stealc": "Vidar derivative; modular plugins; browser data + crypto wallets",
            "LummaC2": "C++ stealer; browser data + crypto; uses PowerShell for execution",
        },
        "kill_chain_hint": "Initial Access (phishing) → Execution (user execution) → Collection (keylogging, clipboard, browser data) → C2 (HTTP) → Exfiltration (HTTP POST)",
    },
    "ransomware": {
        "description": "Encrypts files and demands ransom. Often deletes shadow copies, disables recovery, and propagates via SMB or lateral movement.",
        "typical_behaviors": ["file_encryption", "shadow_copy_deletion", "persistence", "privilege_escalation", "lateral_movement", "anti_forensic"],
        "typical_apis": ["CryptEncrypt", "BCryptEncrypt", "CryptGenKey", "CreateProcessW", "ShellExecuteW", "OpenSCManager", "CreateService", "AdjustTokenPrivileges", "OpenProcessToken", "LookupPrivilegeValueW"],
        "common_families": ["WannaCry", "Ryuk", "Conti", "LockBit", "BlackCat", "REvil", "BABUK", "Hive"],
        "distinguishing_factors": {
            "WannaCry": "WNCRY extension; EternalBlue spreading; Bitcoin ransom; .wnry file resources",
            "Ryuk": "HERMES loader; stop.exe; vssadmin delete shadows; targets enterprises",
            "Conti": "uses CobaltStrike; disables Windows Defender; vssadmin + wbadmin deletion",
            "LockBit": "AES + RSA; terminates specific services before encryption; wallpaper change",
            "BlackCat": "Rust-based; uses AES-256; access via RDP/PSExec; deletes shadow copies",
            "REvil": "Sodinokibi; uses elliptic curve + Salsa20; affiliates model",
            "BABUK": "uses AES-256 + RSA; targets VMware ESXi; originally .dmp extension",
            "Hive": "AES-256 + ChaCha20; uses Rust/Go; multiple affiliates",
        },
        "kill_chain_hint": "Initial Access (phishing/RDP/exploit) → Execution → Privilege Escalation (token manipulation) → Defense Evasion (shadow copy deletion) → Impact (file encryption)",
    },
    "rat": {
        "description": "Remote access trojan providing full system control. Supports keylogging, screen capture, file management, webcam, and command execution.",
        "typical_behaviors": ["remote_control", "keylogging", "screen_capture", "file_management", "process_management", "c2_communication", "persistence"],
        "typical_apis": ["CreateRemoteThread", "VirtualAllocEx", "WriteProcessMemory", "GetDC", "BitBlt", "GetAsyncKeyState", "CreateProcessW", "InternetConnectA", "HttpSendRequestA", "RegSetValueExW", "CreateMutex", "CreateThread"],
        "common_families": ["Gh0stRAT", "DarkComet", "AsyncRAT", "NanoCore", "njRAT", "QuasarRAT", "CobaltStrike"],
        "distinguishing_factors": {
            "Gh0stRAT": "C++ based; uses custom socket protocol; screen capture + keylogging; Chinese APT origin",
            "DarkComet": "Delphi; DC_MUTEX; webcam capture; password finder; taskmanager disable",
            "AsyncRAT": "C# .NET; async TCP; keylogging + clipboard; crypt module; open-source",
            "NanoCore": ".NET; plugin architecture; file transfer; registry editing; webcam",
            "njRAT": ".NET; uses mutex; registry persistence; USB spreading; MUSLAH tag",
            "QuasarRAT": "C#; open-source; async TCP; modular plugins; often used by APTs",
            "CobaltStrike": "Java-based; beacon C2; malleable C2 profiles; sleep_mask; jitter; post-exploitation",
        },
        "kill_chain_hint": "Initial Access (phishing/dropper) → Execution (process injection) → Persistence (registry/service) → C2 (HTTP/TCP beacon) → Collection (keylogging/screen) → Exfiltration",
    },
    "loader_dropper": {
        "description": "Downloads and executes additional payloads. Often uses process injection, API hashing, and XOR/AES decryption. First-stage malware.",
        "typical_behaviors": ["process_injection", "payload_decryption", "api_hashing", "dynamic_resolution", "c2_communication", "anti_analysis"],
        "typical_apis": ["VirtualAlloc", "VirtualProtect", "CreateThread", "LoadLibraryW", "GetProcAddress", "URLDownloadToFileW", "WinHttpSendRequest", "InternetReadFile", "RtlMoveMemory", "CreateProcessW"],
        "common_families": ["SmokeLoader", "Emotet", "QakBot", "IcedID", "BumbleBee", "IcedID", "Pikabot"],
        "distinguishing_factors": {
            "SmokeLoader": "injects into IE/svchost; modular; downloads banking trojans + ransomware; XOR-encrypted config",
            "Emotet": "modular DLL; spreads via phishing; delivers TrickBot/Ryuk; uses mutex; Outlook harvesting",
            "QakBot": "worming via SMB; banking trojan + dropper; injects into explorer.exe; 30-letter mutex",
            "IcedID": "BokBot; banking + dropper; uses process hollowing; delivers ransomware",
            "BumbleBee": "replaced BazarLoader; uses LPC/ALPC; process injection via NtMapViewOfSection",
            "Pikabot": "replaced IcedID/QakBot; uses Obfuscation-LLVM; AES-128 ECB decryption",
        },
        "kill_chain_hint": "Initial Access (phishing attachment) → Execution (macro/regsvr32) → Defense Evasion (process injection) → C2 (HTTP) → Lateral Movement / Payload Delivery",
    },
    "banking_trojan": {
        "description": "Steals financial credentials, performs web injections, and intercepts banking transactions. Often modular with man-in-the-browser capabilities.",
        "typical_behaviors": ["web_injection", "credential_theft", "browser_hooking", "api_hooking", "c2_communication", "process_injection"],
        "typical_apis": ["VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread", "SetWindowsHookEx", "GetAsyncKeyState", "InternetConnectA", "HttpSendRequestA", "LoadLibraryW", "GetProcAddress", "CreateProcessW"],
        "common_families": ["TrickBot", "Zeus", "Dridex", "BankBot", "SpyEye", "Carberp", "Ursnif/Gozi"],
        "distinguishing_factors": {
            "TrickBot": "modular DLL; pwgrab module; systeminfo; injects into browser; delivers Ryuk",
            "Zeus": "HTML injection; form grabbing; SOCKS proxy; .bin config file",
            "Dridex": "macros; web injections; steals banking credentials; peer-to-peer C2",
            "Ursnif/Gozi": "steals browser data; registry-based config storage; process injection",
        },
        "kill_chain_hint": "Initial Access (phishing doc) → Execution (macro) → Defense Evasion (process injection into browser) → Collection (web injection, credential theft) → C2 (HTTP)",
    },
    "backdoor": {
        "description": "Provides persistent remote access to compromised systems. Often targets specific environments (ATM, SCADA, enterprise). Uses XFS or custom protocols.",
        "typical_behaviors": ["remote_access", "persistence", "privilege_escalation", "c2_communication", "process_enumeration", "anti_analysis"],
        "typical_apis": ["CreateMutex", "CreateProcessW", "RegSetValueExW", "OpenSCManager", "CreateService", "InternetConnectA", "WSAStartup", "socket", "connect", "send", "recv", "IsDebuggerPresent"],
        "common_families": ["Tyupkin", "Ploutus", "PoisonIvy", "ShadowPad", "PlugX", "NjRAT"],
        "distinguishing_factors": {
            "Tyupkin": "ATM-targeting; XFS API; 6-digit activation code; master key authentication; dispenses cash",
            "Ploutus": "ATM malware; XFS middleware; external keypad or SMS activation; cassette dispensing",
            "PlugX": "Chinese APT; modular; TCP C2; memory-resident; targets governments",
            "ShadowPad": "Chinese APT; modular backdoor; encrypted modules; targets infrastructure",
        },
        "kill_chain_hint": "Initial Access (supply chain/exploit) → Execution → Persistence (service/registry) → C2 (custom protocol) → Collection → Lateral Movement",
    },
    "cryptominer": {
        "description": "Cryptocurrency mining malware that hijacks CPU/GPU resources. Often uses legitimate mining binaries and hides via process names.",
        "typical_behaviors": ["resource_hijacking", "persistence", "process_termination", "c2_communication"],
        "typical_apis": ["CreateProcessW", "ShellExecuteW", "CreateMutex", "RegSetValueExW", "OpenSCManager", "CreateService", "WSAStartup", "connect"],
        "common_families": ["XMRig", "CoinMiner", "Sysrv", "LemonDuck", "PowerPool"],
        "distinguishing_factors": {
            "XMRig": "open-source; Monero mining; legitimate binary repurposed; stratum protocol",
            "LemonDuck": "cross-platform; uses PowerShell + WMI; spreads via SMB + SSH",
        },
        "kill_chain_hint": "Initial Access (exploit/dropper) → Execution (process creation) → Persistence (service/registry) → Impact (resource hijacking)",
    },
    "wiper": {
        "description": "Destroys data permanently. Often targets specific sectors or regions. May combine with destructive ransomware.",
        "typical_behaviors": ["file_deletion", "mbr_overwrite", "service_termination", "anti_forensic", "impact"],
        "typical_apis": ["CreateFileW", "WriteFile", "DeleteFileW", "DeviceIoControl", "CreateProcessW", "ExitWindowsEx", "SetFileAttributesW"],
        "common_families": ["WhisperGate", "HermeticWiper", "CaddyWiper", "AcidRain", "ZeroCleare"],
        "distinguishing_factors": {
            "WhisperGate": "targets Ukraine; MBR overwrite; masquerades as ransomware; destroys data irrecoverably",
            "HermeticWiper": "targets Ukraine; uses EaseUS driver; wipes via FSCTL_ALLOW_EXTENDED_DASD_IO",
            "AcidRain": "targets Viasat modems; MIPS architecture; wipes storage and config",
        },
        "kill_chain_hint": "Initial Access (supply chain/exploit) → Execution → Defense Evasion (masquerading) → Impact (data destruction)",
    },
}