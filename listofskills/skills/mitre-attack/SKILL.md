---
name: mitre-attack
description: Use when mapping malware behaviors to MITRE ATT&CK techniques, analyzing kill chains, generating TTP reports, or when the user mentions ATT&CK, TTP, kill chain, or MITRE. Covers technique mapping methodology, ID conventions, tactic categories, and sub-technique resolution.
---

# MITRE ATT&CK Framework for Malware Analysis

## Framework Overview

MITRE ATT&CK is a knowledge base of adversary tactics, techniques, and procedures (TTPs) based on real-world observations. It is organized into two matrices:

- **Enterprise**: Windows, macOS, Linux, Cloud, Network, Containers
- **Mobile**: Android, iOS

Each technique can have sub-techniques (e.g., T1055.001 = Process Injection: DLL Injection).

## The 14 Enterprise Tactics (Kill Chain Phases)

| # | Tactic | ID Prefix | Description |
|---|--------|-----------|-------------|
| 1 | Reconnaissance | TA0043 | Gathering information for targeting |
| 2 | Resource Development | TA0042 | Establishing resources for operations |
| 3 | Initial Access | TA0001 | Getting into the target network |
| 4 | Execution | TA0002 | Running adversary code |
| 5 | Persistence | TA0003 | Maintaining access across restarts |
| 6 | Privilege Escalation | TA0004 | Getting higher-level permissions |
| 7 | Defense Evasion | TA0005 | Avoiding detection |
| 8 | Credential Access | TA0006 | Stealing account credentials |
| 9 | Discovery | TA0007 | Understanding the environment |
| 10 | Lateral Movement | TA0008 | Moving through the network |
| 11 | Collection | TA0009 | Gathering data of interest |
| 12 | Command and Control | TA0011 | Communicating with compromised systems |
| 13 | Exfiltration | TA0010 | Stealing data |
| 14 | Impact | TA0040 | Manipulating/interrupting operations |

## High-Priority Techniques for Malware Analysis

### Execution (TA0002)
- **T1059** - Command and Scripting Interpreter (sub: .001 PowerShell, .002 Bash, .003 Windows Command Shell, .005 Visual Basic, .007 JavaScript)
- **T1053** - Scheduled Task/Job
- **T1204** - User Execution
- **T1106** - Native API
- **T1569** - System Services

### Persistence (TA0003)
- **T1547** - Boot or Logon Autostart Execution (sub: .001 Registry Run Keys, .002 Authentication Package, .003 Time Providers, .004 Winlogon Helper DLL, .005 Security Support Provider, .007 Re-opened Applications, .008 LSASS Driver, .009 Shortcut Modification, .010 Port Monitors, .011 Plist Modifications, .012 Print Processors, .013 DLL Search Order Hijacking, .014 Active Setup)
- **T1133** - External Remote Services
- **T1543** - Create or Modify System Process
- **T1136** - Create Account
- **T1574** - Hijack Execution Flow

### Privilege Escalation (TA0004)
- **T1134** - Access Token Manipulation (sub: .001 Token Impersonation/Theft, .002 Create Process with Token, .003 Make and Impersonate Token, .004 Parent PID Spoofing)
- **T1068** - Exploitation for Privilege Escalation
- **T1548** - Abuse Elevation Control Mechanism
- **T1055** - Process Injection (sub: .001 DLL Injection, .002 Portable Executable Injection, .003 Thread Execution Hijacking, .004 Asynchronous Procedure Call, .005 Thread Local Storage, .011 Extra Window Memory Injection, .012 Process Hollowing, .013 Process Doppelganging, .014 VDSO Hijacking)

### Defense Evasion (TA0005)
- **T1027** - Obfuscated Files or Information (sub: .001 Binary Padding, .002 Software Packing, .003 Steganography, .004 Compile After Delivery, .005 Indicator Removal from Tools, .006 HTML Smuggling, .007 Dynamic API Resolution, .008 Stripped Payloads, .009 Embedded Payloads, .010 Command Obfuscation, .011 Fileless Storage, .012 LNK Icon Smuggling)
- **T1070** - Indicator Removal (sub: .001 Clear Windows Event Logs, .002 Clear Linux or Mac System Logs, .003 Clear Command History, .004 File Deletion, .006 Timestomp)
- **T1036** - Masquerading (sub: .001 Invalid Code Signature, .002 Right-to-Left Override, .003 Rename System Utilities, .004 Masquerade Task or Service, .005 Match Legitimate Name or Location, .007 Double File Extension)
- **T1140** - Deobfuscate/Decode Files or Information
- **T1031** - Modify System Image
- **T1112** - Modify Registry
- **T1070.004** - Indicator Removal: File Deletion
- **T1564** - Hide Artifacts (sub: .001 Hidden Files and Directories, .003 Hidden Window, .005 Hidden File System, .006 Run Virtual Instance, .007 VBA Stomping, .008 Email Hiding Rules, .009 Resource Forking, .010 Process Argument Spoofing, .011 Hidden Users)
- **T1553** - Subvert Trust Controls (sub: .001 Gatekeeper Bypass, .002 Code Signing, .003 SIP Bypass, .004 Install Root Certificate, .005 Mark-of-the-Web Bypass, .006 Code Signing Policy Modification)

### Credential Access (TA0006)
- **T1056** - Input Capture (sub: .001 Keylogging, .002 GUI Input Capture, .003 Web Portal Capture)
- **T1003** - OS Credential Dumping (sub: .001 LSASS Memory, .002 Security Account Manager, .003 /etc/passwd and /etc/shadow, .004 LSA Secrets, .005 Cached Domain Credentials, .006 DCSync)
- **T1110** - Brute Force
- **T1552** - Unsecured Credentials
- **T1558** - Steal or Forge Kerberos Tickets

### Discovery (TA0007)
- **T1083** - File and Directory Discovery
- **T1046** - Network Service Discovery
- **T1082** - System Information Discovery
- **T1012** - Query Registry
- **T1057** - Process Discovery
- **T1010** - Application Window Discovery
- **T1518** - Software Discovery
- **T1016** - System Network Configuration Discovery
- **T1087** - Account Discovery (sub: .001 Local Account, .002 Domain Account, .003 Email Account)
- **T1049** - System Network Connections Discovery
- **T1033** - System Owner/User Discovery

### Collection (TA0009)
- **T1005** - Data from Local System
- **T1039** - Data from Network Shared Drive
- **T1025** - Data from Removable Media
- **T1113** - Screen Capture
- **T1123** - Audio Capture
- **T1115** - Clipboard Data
- **T1056** - Input Capture

### Command and Control (TA0011)
- **T1071** - Application Layer Protocol (sub: .001 Web Protocols, .002 File Transfer Protocols, .003 Mail Protocols, .004 DNS)
- **T1573** - Encrypted Channel (sub: .001 Symmetric Cryptography, .002 Asymmetric Cryptography)
- **T1105** - Ingress Tool Transfer
- **T1571** - Non-Standard Port
- **T1095** - Non-Application Layer Protocol
- **T1132** - Data Encoding (sub: .001 Standard Encoding, .002 Non-Standard Encoding)

### Exfiltration (TA0010)
- **T1041** - Exfiltration Over C2 Channel
- **T1048** - Exfiltration Over Alternative Protocol
- **T1052** - Exfiltration Over Physical Medium
- **T1567** - Exfiltration Over Web Service

### Impact (TA0040)
- **T1486** - Data Encrypted for Impact (Ransomware)
- **T1489** - Service Stop
- **T1490** - Inhibit System Recovery
- **T1498** - Network Denial of Service
- **T1529** - System Shutdown/Reboot
- **T1489** - Service Stop
- **T1529** - System Shutdown/Reboot

## TTP Mapping Methodology for Malware

### Step 1: Static API Extraction
Extract imported APIs from the binary (via Ghidra, PE headers, IAT). Each API maps to one or more techniques.

Common API-to-TTP mappings:

| API Call | TTP |
|----------|-----|
| `VirtualAlloc`, `WriteProcessMemory`, `CreateRemoteThread` | T1055 Process Injection |
| `RegSetValueExW`, `RegCreateKeyExW` | T1112 Modify Registry |
| `RegOpenKeyExW` with `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` | T1547.001 Registry Run Keys |
| `AdjustTokenPrivileges`, `OpenProcessToken` | T1134 Access Token Manipulation |
| `GetAsyncKeyState`, `SetWindowsHookEx` | T1056.001 Keylogging |
| `InternetConnectA`, `HttpSendRequestA` | T1071.001 Web Protocols |
| `URLDownloadToFile`, `WinHttpSendRequest` | T1105 Ingress Tool Transfer |
| `CryptEncrypt`, `BCryptEncrypt` | T1486 Data Encrypted for Impact |
| `SetFileAttributes`, `DeleteFileW` | T1070.004 File Deletion |
| `CreateService`, `StartService` | T1543.003 Create Service |
| `LoadLibrary`, `GetProcAddress` | T1027.007 Dynamic API Resolution |
| `ShellExecuteW`, `CreateProcessW` | T1059 Command and Scripting Interpreter |
| `vssadmin delete shadows` | T1490 Inhibit System Recovery |
| `bcdedit /set recoveryenabled No` | T1490 Inhibit System Recovery |
| `_beginthreadex`, `CreateThread` | T1055.001 Thread Injection |
| `CoCreateInstance`, `CoInitialize` | T1202 Indirect Command Execution |
| `SHGetFolderPathW`, `GetWindowsDirectory` | T1083 File and Directory Discovery |
| `EnumProcess`, `CreateToolhelp32Snapshot` | T1057 Process Discovery |
|'FindFirstFile', 'FindNextFile', 'SHGetFolderPath'|	T1083 File and Directory Discovery|
|'CreateToolhelp32Snapshot', 'Process32First', 'Process32Next'	|T1057 Process Discovery|
|'GetAdaptersInfo', 'GetNetworkParams', 'ipconfig' |	T1016 System Network Configuration Discovery|
|DeleteFileW', 'DeleteFileA', 'RemoveDirectory'	|T1070.004 Indicator Removal: File Deletion|
|SetFileAttributesW', 'MoveFileW (to hide)' |T1036 Masquerading
|ExitWindowsEx, InitiateShutdown|T1529 System Shutdown/Reboot
|ControlService, ControlHandler	| T1489 Service Stop
|URLDownloadToFile, WinHttpOpen|T1105 Ingress Tool Transfer
|CryptDecrypt, CryptAcquireContext|T1573 Encrypted Channel
|WinExec, system, popen|T1059.003 Command and Scripting Interpreter

### Step 2: Behavioral Analysis from Decompiled Code
From Ghidra decompilation, identify:
- **String artifacts**: URLs, IP addresses, file paths, registry keys, commands
- **Function names**: Descriptive names like `executeDispense`, `waitForMasterKey` reveal intent
- **Data structures**: Network packets, encryption routines, credential stores
- **Control flow**: C2 loops, anti-analysis checks, persistence mechanisms

### Step 3: Confidence Scoring
- **High**: Direct API call observed with clear malicious context (e.g., `RegSetValueExW` writing to `Run` key)
- **Medium**: Function name or string artifact suggests technique (e.g., function named `silentDeleteFile`)
- **Low**: Indirect evidence or ambiguous API usage (e.g., `LoadLibrary` could be benign or malicious)

### Step 4: Kill Chain Construction
Map all TTPs to their tactic phase and construct the full attack narrative:
1. How did the malware get in? (Initial Access)
2. How does it run? (Execution)
3. How does it survive reboots? (Persistence)
4. How does it hide? (Defense Evasion)
5. What does it steal? (Collection/Credential Access)
6. How does it communicate? (C2)
7. What is the end goal? (Impact)

## Special Cases

### ATM Malware
ATM malware uses XFS (Extensions for Financial Services) API:
- `WFSStartUp`, `WFSOpen`, `WFSExecute`, `WFSGetInfo` = T1569 System Services
- `executeDispense`, cash dispensing = T1052 Exfiltration Over Physical Medium
- `waitForMasterKey`, key authentication = T1078 Valid Accounts
- `MKEY_HIDE_APP`, `MKEY_SHOW_APP` = T1036 Masquerading

### .NET Malware
- Look for `mscoree.dll` import, `_CorExeMain` entry point
- `.cctor` (static constructor) = persistence/execution trigger
- `System.Reflection` = T1620 Reflective Code Loading
- `System.Diagnostics.Process.Start` = T1059 Command Execution

### Packed/Obfuscated Malware
- `PACKED/VIRTUALIZED STUB` in decompilation = T1027.002 Software Packing
- High `CONCAT`/`CARRY` count = T1027 Obfuscated Files
- Dynamic API resolution (`LoadLibrary`+`GetProcAddress` pattern) = T1027.007

## Output Format

When generating TTP reports, use this JSON structure:

```json
{
  "ttps": [
    {
      "ttp_id": "T1055.001",
      "ttp_name": "Process Injection: DLL Injection",
      "tactic": "Defense Evasion",
      "confidence": "High",
      "evidence": "VirtualAlloc + WriteProcessMemory + CreateRemoteThread chain in function inject_code"
    }
  ]
}
```
