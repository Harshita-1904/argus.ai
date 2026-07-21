import "pe"
import "math"
import "hash"
import "string"
import "elf"


// ============================================================================
// CATEGORY 1: FAMILY IDENTIFICATION RULES
// ============================================================================

rule Family_Tyupkin_ATM : Family ATM Tyupkin S0024
{
 meta:
 author = "Drishti Pipeline"
 description = "Detects Backdoor.Win32.Tyupkin ATM malware - cash dispensing backdoor using XFS middleware"
 severity = "critical"
 reference = "https://attack.mitre.org/software/S0024/"

    strings:
        $xfs_startup = "WFSStartUp" wide ascii
        $xfs_open = "WFSOpen" wide ascii
        $xfs_execute = "WFSExecute" wide ascii
        $xfs_close = "WFSClose" wide ascii
        $xfs_info = "WFSGetInfo" wide ascii
        $atm_master = "MasterKey" wide ascii
        $atm_dispense = "executeDispense" wide ascii
        $atm_genkey = "GenerateSixDigitNumberVector" wide ascii
        $atm_regenkey = "RegenerateSixDigitNumberVector" wide ascii
        $atm_pinbusy = "isPINPadBusy" wide ascii
        $mkey_hide = "MKEY_HIDE_APP" wide ascii
        $mkey_show = "MKEY_SHOW_APP" wide ascii
        $mkey_erase = "MKEY_CLOSE_AND_ERASE_APP" wide ascii
        $mkey_reboot = "MKEY_REBOOT_SYS" wide ascii
        $cu_nominal = "CU_NOMINAL" wide ascii
        $cu_currency = "CU_CURRENCY" wide ascii

    condition:
        uint16(0) == 0x5A4D and
        filesize < 500KB and
        (3 of ($xfs_*)) and
        (1 of ($atm_*)) and
        (2 of ($mkey_*)) and
        (1 of ($cu_*))
}

rule Family_WannaCry : Family Ransomware WannaCry S0366
{
 meta:
 author = "Drishti Pipeline"
 description = "Detects WannaCry ransomware - encrypts files and demands Bitcoin via SMB exploit EternalBlue"
 severity = "critical"
 reference = "https://attack.mitre.org/software/S0366/"

 strings:
 $wcry1 = "WNCRY@appdata" wide
 $wcry2 = "@WanaDecryptor@" wide
 $wcry3 = "START.exe" wide
 $wcry4 = "taskdl.exe" wide
 $wcry5 = "taskse.exe" wide
 $wcry6 = "00000000.pky" wide
 $wcry7 = "msg/m_bulgarian.wnry" wide
 $btc = /1[0-9A-Za-z]{25,34}/
 $xor_key = { A2 00 00 00 }

 condition:
 uint16(0) == 0x5A4D and
 (2 of ($wcry*) or ($wcry1 and $btc)) and
 $xor_key
}

rule Family_CobaltStrike : Family C2 CobaltStrike S0154
{
 meta:
 author = "Drishti Pipeline"
 description = "Detects Cobalt Strike beacon - commercial C2 framework used by APT groups"
 severity = "critical"
 reference = "https://attack.mitre.org/software/S0154/"

    strings:
        $beacon_jitter = "jitter" wide ascii
        $beacon_sleep = "sleep_mask" wide ascii
        $beacon_postex = "post-ex" wide ascii
        $beacon_stager = "stager" wide ascii
        $beacon_config = { 00 01 00 01 00 01 00 01 }
        $cobalt_watermark = { 69 68 69 61 }
        $beacon_spawn = "spawn" wide ascii
        $beacon_ssh = "ssh" wide ascii fullword

    condition:
        uint16(0) == 0x5A4D and
        (
            (2 of ($beacon_*) or ($beacon_config and 1 of ($beacon_*)) or ($cobalt_watermark and 1 of ($beacon_*)))
        ) and
        pe.number_of_imports > 0 and
        (pe.imports("ws2_32.dll", "WSAStartup") or pe.imports("wininet.dll", "InternetOpenA") or pe.imports("winhttp.dll", "WinHttpOpen"))
}

rule Family_Emotet : Family Trojan Emotet S0367
{
 meta:
 author = "Drishti Pipeline"
 description = "Detects Emotet banking trojan and malware dropper distributed via phishing"
 severity = "critical"
 reference = "https://attack.mitre.org/software/S0367/"

    strings:
        $psbot = "psbot" wide ascii
        $dharma = "Dharma" wide ascii
        $emotet_mutex1 = "552-" wide
        $emotet_mutex2 = "GLOB-" wide
        $emotet_c2 = "/panel/" wide ascii
        $emotet_exel = "exel" wide ascii
        $emotet_crypt = "/c cipher" wide ascii

    condition:
        uint16(0) == 0x5A4D and
        (
            ($psbot) or
            ($dharma and 1 of ($emotet_*)) or
            (2 of ($emotet_*))
        ) and
        filesize < 1MB
}

rule Family_TrickBot : Family Trojan TrickBot S0266
{
 meta:
 author = "Drishti Pipeline"
 description = "Detects TrickBot modular banking trojan with credential theft and recon capabilities"
 severity = "critical"
 reference = "https://attack.mitre.org/software/S0266/"

 strings:
 $pwgrab = "pwgrab" wide ascii
 $sharedll = "sharedll" wide ascii
 $inject = "inject" wide ascii
 $autolist = "autolist" wide ascii
 $trick_systeminfo = "systeminfo" wide ascii
 $trick_outlook = "outlook" wide ascii
 $trick_browser = "browser" wide ascii
 $trick_crypt = "crypt" wide ascii fullword
 $trick_dll = "DllGetClassObject" wide ascii

 condition:
 uint16(0) == 0x5A4D and
 (1 of ($pwgrab, $sharedll)) and
 (2 of ($inject, $autolist, $trick_*))
}

rule Family_QakBot : Family Trojan QakBot S0653
{
 meta:
 author = "Drishti Pipeline"
 description = "Detects QakBot/Qbot banking trojan with worm capabilities and ransomware delivery"
 severity = "critical"
 reference = "https://attack.mitre.org/software/S0653/"

 strings:
 $pstorec = "pstorec" wide ascii
 $hook32 = "hook32" wide ascii
 $qbot_anti = "anti" wide ascii
 $qbot_virt = "virt" wide ascii
 $qbot_sandbox = "sandbox" wide ascii
 $qbot_enc_loop = { B8 ?? ?? ?? ?? 35 ?? ?? ?? ?? 50 }
 $qbot_dll1 = "DLLNAME" wide ascii
 $qbot_dll2 = "dllfilename" wide ascii nocase

 condition:
 uint16(0) == 0x5A4D and
 (
 ($pstorec and $hook32) or
 ($qbot_enc_loop and 1 of ($pstorec, $hook32)) or
 (1 of ($qbot_dll*) and 2 of ($qbot_anti, $qbot_virt, $qbot_sandbox))
 )
}

rule Family_Gh0stRAT : Family RAT Gh0stRAT S0032
{
 meta:
 author = "Drishti Pipeline"
 description = "Detects Gh0st RAT remote access trojan used by APT groups for surveillance"
 severity = "critical"
 reference = "https://attack.mitre.org/software/S0032/"

 strings:
 $ghost_header = { 7C 47 48 30 53 54 7C } // |GH0ST|
 $ghost_header_wide = { 7C 00 47 00 48 00 30 00 53 00 54 00 7C 00 } // |GH0ST| wide
 $ghost_cmd = "Gh0st" wide ascii
 $ghost_socket = "socket" wide ascii
 $ghost_keylog = "keylog" wide ascii
 $ghost_screen = "screen" wide ascii
 $ghost_capture = "capture" wide ascii

 condition:
 uint16(0) == 0x5A4D and
 (
 ($ghost_header) or
 ($ghost_header_wide) or
 ($ghost_cmd and 2 of ($ghost_*))
 )
}

rule Family_DarkComet : Family RAT DarkComet S0334
{
 meta:
 author = "Drishti Pipeline"
 description = "Detects DarkComet RAT with surveillance capabilities including webcam and keylogging"
 severity = "critical"
 reference = "https://attack.mitre.org/software/S0334/"

 strings:
 $dc_mutex = "DC_MUTEX" wide ascii
 $dc_cam = "cam capture" wide ascii
 $dc_keylog = "keylogger" wide ascii
 $dc_passwords = "passwords" wide ascii
 $dc_tasks = "tasks" wide ascii
 $dc_finder = "finder" wide ascii
 $dc_taskmgr = "taskmanager" wide ascii nocase
 $dc_update = "Update" wide ascii fullword

 condition:
 uint16(0) == 0x5A4D and
 (
 ($dc_mutex) or
 ($dc_cam and 2 of ($dc_*)) or
 (3 of ($dc_keylog, $dc_passwords, $dc_tasks, $dc_finder, $dc_taskmgr))
 )
}

rule Family_Ryuk : Family Ransomware Ryuk S0447
{
 meta:
 author = "Drishti Pipeline"
 description = "Detects Ryuk targeted ransomware deployed after initial access via TrickBot or Emotet"
 severity = "critical"
 reference = "https://attack.mitre.org/software/S0447/"

 strings:
 $ryuk_hermes = "HERMES" wide ascii
 $ryuk_unique = "UNIQUE_ID_DO_NOT_REMOVE" wide ascii
 $ryuk_name = "RYUK" wide ascii
 $ryuk_vss = "vssadmin delete shadows" wide ascii nocase
 $ryuk_bcd = "bcdedit" wide ascii
 $ryuk_stop = "stop.exe" wide ascii

 condition:
 uint16(0) == 0x5A4D and
 (
 ($ryuk_hermes) or
 ($ryuk_unique) or
 ($ryuk_name and 1 of ($ryuk_vss, $ryuk_bcd, $ryuk_stop))
 )
}

rule Family_Demon : Family C2 Demon
{
 meta:
 author = "Drishti Pipeline"
 description = "Detects Demon C2 agent from Hak5 framework - Rust-based with process injection and HTTP/S C2"
 severity = "high"

    strings:
        $demon_header = "demon" wide ascii fullword
        $demon_inject = "VirtualAlloc" wide ascii
        $demon_protect = "VirtualProtect" wide ascii
        $demon_agent = "Demon" wide ascii
        $rust_magic = { 52 75 73 74 }
        $demon_post = "POST" wide ascii
        $demon_ua = "User-Agent" wide ascii

    condition:
        uint16(0) == 0x5A4D and
        (
            ($demon_header and $demon_agent) or
            ($rust_magic and $demon_inject and $demon_protect and 1 of ($demon_post, $demon_ua))
        ) and
        filesize < 5MB
}


// ============================================================================
// CATEGORY 2: BEHAVIORAL PROFILE RULES
// ============================================================================

rule Profile_BankingTrojan : Profile BankingTrojan
{
 meta:
 author = "Drishti Pipeline"
 description = "Behavioral profile: Banking Trojan - keylogging + C2 + credential/browser targeting"
 severity = "high"

 strings:
 $keylog1 = "GetAsyncKeyState" wide ascii
 $keylog2 = "SetWindowsHookEx" wide ascii
 $c2_1 = "InternetConnect" wide ascii
 $c2_2 = "HttpSendRequest" wide ascii
 $c2_3 = "InternetReadFile" wide ascii
 $cred1 = "CryptDecrypt" wide ascii
 $cred2 = "CryptEncrypt" wide ascii
 $browser1 = "InternetSetCookie" wide ascii
 $browser2 = "HTTPSETER" wide ascii
 $inject1 = "VirtualAllocEx" wide ascii
 $inject2 = "WriteProcessMemory" wide ascii

 condition:
 uint16(0) == 0x5A4D and
 (1 of ($keylog*)) and
 (1 of ($c2_*)) and
 (1 of ($cred*, $browser*, $inject*))
}

rule Profile_RAT : Profile RAT
{
 meta:
 author = "Drishti Pipeline"
 description = "Behavioral profile: Remote Access Trojan - screen capture + keylogging + C2 + evasion"
 severity = "high"

 strings:
 $screen1 = "BitBlt" wide ascii
 $screen2 = "GetDC" wide ascii
 $screen3 = "CreateCompatibleBitmap" wide ascii
 $keylog1 = "GetAsyncKeyState" wide ascii
 $keylog2 = "SetWindowsHookEx" wide ascii
 $c2_1 = "InternetConnect" wide ascii
 $c2_2 = "socket" wide ascii
 $c2_3 = "connect" wide ascii
 $evasion1 = "VMware" wide ascii nocase
 $evasion2 = "IsDebuggerPresent" wide ascii
 $exfil1 = "send" wide ascii
 $exfil2 = "InternetWriteFile" wide ascii

 condition:
 uint16(0) == 0x5A4D and
 (1 of ($screen*)) and
 (1 of ($keylog*)) and
 (1 of ($c2_*)) and
 (1 of ($evasion*, $exfil*))
}

rule Profile_Ransomware : Profile Ransomware
{
 meta:
 author = "Drishti Pipeline"
 description = "Behavioral profile: Ransomware - encryption + shadow deletion + ransom indicators"
 severity = "critical"

 strings:
 $enc1 = "CryptEncrypt" wide ascii
 $enc2 = "BCryptEncrypt" wide ascii
 $enc3 = "CryptDeriveKey" wide ascii
 $vss1 = "vssadmin" wide ascii nocase
 $vss2 = "delete shadows" wide ascii nocase
 $vss3 = "wbadmin" wide ascii nocase
 $vss4 = "bcdedit" wide ascii
 $ransom1 = "DECRYPT" wide ascii nocase
 $ransom2 = "YOUR FILES" wide ascii nocase
 $ransom3 = "BITCOIN" wide ascii nocase
 $ransom4 = "PAYMENT" wide ascii nocase
 $ext1 = ".encrypted" wide ascii nocase
 $ext2 = ".locked" wide ascii nocase
 $enum1 = "FindFirstFile" wide ascii
 $enum2 = "FindNextFile" wide ascii

 condition:
 uint16(0) == 0x5A4D and
 (1 of ($enc*)) and
 (1 of ($vss*, $ransom*, $ext*)) and
 (1 of ($enum*))
}

rule Profile_ATM_Malware : Profile ATM
{
 meta:
 author = "Drishti Pipeline"
 description = "Behavioral profile: ATM Malware - XFS middleware + dispenser control + authentication"
 severity = "critical"

 strings:
 $xfs1 = "WFSStartUp" wide ascii
 $xfs2 = "WFSOpen" wide ascii
 $xfs3 = "WFSExecute" wide ascii
 $xfs4 = "WFSGetInfo" wide ascii
 $xfs5 = "WFSClose" wide ascii
 $disp1 = "dispense" wide ascii nocase
 $disp2 = "cassette" wide ascii nocase
 $disp3 = "present" wide ascii
 $auth1 = "MasterKey" wide ascii
 $auth2 = "PIN" wide ascii fullword

 condition:
 uint16(0) == 0x5A4D and
 (2 of ($xfs*)) and
 (1 of ($disp*)) and
 (1 of ($auth*))
}

rule Profile_Dropper : Profile Dropper
{
 meta:
 author = "Drishti Pipeline"
 description = "Behavioral profile: Dropper/Loader - download + execute + low imports + LOLBIN usage"
 severity = "high"

 strings:
 $lol1 = "certutil" wide ascii nocase
 $lol2 = "mshta" wide ascii
 $lol3 = "rundll32" wide ascii
 $lol4 = "regsvr32" wide ascii
 $dl1 = "URLDownloadToFile" wide ascii
 $dl2 = "WinHttpSendRequest" wide ascii
 $exec1 = "CreateProcess" wide ascii
 $exec2 = "ShellExecute" wide ascii
 $exec3 = "WinExec" wide ascii
 $svc1 = "CreateService" wide ascii
 $svc2 = "StartService" wide ascii

 condition:
 uint16(0) == 0x5A4D and
 pe.number_of_imports < 10 and
 (1 of ($lol*, $dl*)) and
 (1 of ($exec*, $svc*))
}

rule Profile_APT_Tool : Profile APT
{
 meta:
 author = "Drishti Pipeline"
 description = "Behavioral profile: APT tooling - injection + credential theft + lateral movement + evasion"
 severity = "critical"

 strings:
 $inject1 = "VirtualAllocEx" wide ascii
 $inject2 = "WriteProcessMemory" wide ascii
 $inject3 = "CreateRemoteThread" wide ascii
 $cred1 = "MiniDumpWriteDump" wide ascii
 $cred2 = "CryptDecrypt" wide ascii
 $cred3 = "CredEnumerate" wide ascii
 $lateral1 = "IWbemLocator" wide ascii
 $lateral2 = "CreateService" wide ascii
 $lateral3 = "WNetAddConnection" wide ascii
 $evasion1 = "VMware" wide ascii nocase
 $evasion2 = "IsDebuggerPresent" wide ascii
 $evasion3 = "GetTickCount" wide ascii

 condition:
 uint16(0) == 0x5A4D and
 (1 of ($inject*)) and
 (1 of ($cred*)) and
 (1 of ($lateral*)) and
 (1 of ($evasion*))
}

rule Profile_Worm : Profile Worm
{
 meta:
 author = "Drishti Pipeline"
 description = "Behavioral profile: Worm - self-replication + network scanning + exploit + service creation"
 severity = "high"

 strings:
 $copy1 = "CopyFile" wide ascii
 $copy2 = "MoveFile" wide ascii
 $net1 = "WSAStartup" wide ascii
 $net2 = "socket" wide ascii
 $net3 = "connect" wide ascii
 $net4 = "bind" wide ascii
 $exploit1 = "exploit" wide ascii nocase
 $exploit2 = "overflow" wide ascii nocase
 $svc1 = "CreateService" wide ascii
 $svc2 = "StartService" wide ascii
 $share1 = "ADMIN$" wide ascii
 $share2 = "IPC$" wide ascii

 condition:
 uint16(0) == 0x5A4D and
 (1 of ($copy*)) and
 (2 of ($net*)) and
 (1 of ($exploit*, $svc*, $share*))
}


// ============================================================================
// CATEGORY 3: BEHAVIOR DETECTION RULES
// ============================================================================

rule Behavior_ProcessInjection : Behavior Injection
{
 meta:
 author = "Drishti Pipeline"
 description = "Detects process injection pattern - VirtualAllocEx + WriteProcessMemory + CreateRemoteThread"
 severity = "high"
 mitre = "T1055"

    strings:
        $api1 = "VirtualAllocEx" wide ascii
        $api2 = "WriteProcessMemory" wide ascii
        $api3 = "CreateRemoteThread" wide ascii

    condition:
        uint16(0) == 0x5A4D and
        all of ($api*)
}

rule Behavior_RegistryPersistence : Behavior Persistence
{
 meta:
 author = "Drishti Pipeline"
 description = "Detects registry-based persistence via Run/RunOnce keys"
 severity = "high"
 mitre = "T1547"

 strings:
 $run1 = "Software\\Microsoft\\Windows\\CurrentVersion\\Run" wide
 $run2 = "Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce" wide
 $reg_set = "RegSetValueEx" wide ascii

 condition:
 uint16(0) == 0x5A4D and
 (any of ($run*)) and
 $reg_set
}

rule Behavior_Keylogger : Behavior Keylogger
{
 meta:
 author = "Drishti Pipeline"
 description = "Detects keylogging behavior via keyboard state APIs"
 severity = "high"
 mitre = "T1056.001"

 strings:
 $api1 = "GetAsyncKeyState" wide ascii
 $api2 = "SetWindowsHookEx" wide ascii
 $api3 = "GetKeyState" wide ascii

 condition:
 uint16(0) == 0x5A4D and
 2 of ($api*)
}

rule Behavior_Ransomware : Behavior Ransomware
{
 meta:
 author = "Drishti Pipeline"
 description = "Detects file encryption behavior consistent with ransomware"
 severity = "critical"
 mitre = "T1486"

 strings:
 $enc1 = "CryptEncrypt" wide ascii
 $enc2 = "BCryptEncrypt" wide ascii
 $ext1 = ".encrypted" wide ascii nocase
 $ext2 = ".locked" wide ascii nocase
 $ransom1 = "DECRYPT" wide ascii nocase
 $ransom2 = "YOUR FILES" wide ascii nocase
 $vss1 = "vssadmin" wide ascii nocase
 $vss2 = "delete shadows" wide ascii nocase

 condition:
 uint16(0) == 0x5A4D and
 (1 of ($enc*) or 1 of ($ext*)) and
 (1 of ($ransom*) or 1 of ($vss*))
}

rule Behavior_CredentialDumping : Behavior Credential
{
 meta:
 author = "Drishti Pipeline"
 description = "Detects credential dumping via LSASS access or memory dump APIs"
 severity = "critical"
 mitre = "T1003"

 strings:
 $api1 = "MiniDumpWriteDump" wide ascii
 $api2 = "CredEnumerate" wide ascii
 $api3 = "CredRead" wide ascii
 $lsass1 = "lsass" wide ascii nocase
 $lsass2 = "LSASS" wide ascii
 $sam1 = "SAM" wide ascii fullword
 $sam2 = "\\sam" wide ascii
 $wdigest = "wdigest" wide ascii nocase
 $procdump = "ProcDump" wide ascii

 condition:
 uint16(0) == 0x5A4D and
 (
 (1 of ($api*)) or
 (1 of ($lsass*) and 1 of ($sam*, $wdigest)) or
 ($procdump and 1 of ($lsass*))
 )
}

rule Behavior_DLLSideloading : Behavior Evasion
{
 meta:
 author = "Drishti Pipeline"
 description = "Detects DLL sideloading - search order hijacking with malicious DLL"
 severity = "high"
 mitre = "T1574.002"

 strings:
 $api1 = "LoadLibraryA" wide ascii
 $api2 = "LoadLibraryW" wide ascii
 $api3 = "GetProcAddress" wide ascii
 $dll1 = "version" wide ascii nocase
 $dll2 = "uxtheme" wide ascii nocase
 $dll3 = "cryptbase" wide ascii nocase
 $dll4 = "dbgeng" wide ascii nocase

 condition:
 uint16(0) == 0x5A4D and
 (1 of ($api1, $api2)) and
 $api3 and
 (1 of ($dll*))
}

rule Behavior_LateralMovement_WMI : Behavior Lateral
{
 meta:
 author = "Drishti Pipeline"
 description = "Detects lateral movement via WMI - remote process creation"
 severity = "high"
 mitre = "T1047"

    strings:
        $wmi1 = "IWbemLocator" wide ascii
        $wmi2 = "IWbemServices" wide ascii
        $wmi3 = "CoCreateInstance" wide ascii
        $wmi4 = "Win32_Process" wide ascii
        $wmi5 = "Win32_Service" wide ascii
        $moniker = "winmgmts" wide ascii

    condition:
        uint16(0) == 0x5A4D and
        ((1 of ($wmi1, $wmi2) and $wmi3) or
        ($moniker and 1 of ($wmi4, $wmi5)))
}

rule Behavior_LateralMovement_PsExec : Behavior Lateral
{
 meta:
 author = "Drishti Pipeline"
 description = "Detects lateral movement via PsExec - remote service execution"
 severity = "high"
 mitre = "T1021.002"

    strings:
        $psexec1 = "PSEXESVC" wide ascii
        $psexec2 = "\\\\admin$" wide ascii
        $psexec3 = "\\\\ipc$" wide ascii
        $svc1 = "CreateService" wide ascii
        $svc2 = "StartService" wide ascii

    condition:
        uint16(0) == 0x5A4D and
        (
            ($psexec1) or
            (1 of ($psexec2, $psexec3) and 1 of ($svc1, $svc2))
        )
}

rule Behavior_ScheduledTask : Behavior Persistence
{
 meta:
 author = "Drishti Pipeline"
 description = "Detects scheduled task creation for persistence"
 severity = "high"
 mitre = "T1053.005"

 strings:
 $api1 = "ITaskService" wide ascii
 $api2 = "ITaskFolder" wide ascii
 $api3 = "ITaskDefinition" wide ascii
 $api4 = "IAction" wide ascii
 $cmd1 = "schtasks" wide ascii nocase
 $cmd2 = "/create" wide ascii nocase
 $cmd3 = "/run" wide ascii

 condition:
 uint16(0) == 0x5A4D and
 (
 (2 of ($api*)) or
 ($cmd1 and 1 of ($cmd2, $cmd3))
 )
}

rule Behavior_ServiceCreation : Behavior Persistence
{
 meta:
 author = "Drishti Pipeline"
 description = "Detects service creation for persistence or execution"
 severity = "high"
 mitre = "T1543.003"

 strings:
 $api1 = "CreateServiceA" wide ascii
 $api2 = "CreateServiceW" wide ascii
 $api3 = "StartServiceA" wide ascii
 $api4 = "StartServiceW" wide ascii
 $api5 = "ChangeServiceConfigA" wide ascii
 $api6 = "ChangeServiceConfigW" wide ascii

 condition:
 uint16(0) == 0x5A4D and
 (1 of ($api1, $api2)) and
 (1 of ($api3, $api4, $api5, $api6))
}

rule Behavior_ShellcodeExec : Behavior Execution
{
 meta:
 author = "Drishti Pipeline"
 description = "Detects shellcode execution via memory allocation with execute permissions"
 severity = "critical"
 mitre = "T1620"

 strings:
 $api1 = "VirtualAlloc" wide ascii
 $api2 = "VirtualProtect" wide ascii
 $api3 = "NtCreateThreadEx" wide ascii
 $api4 = "FlsAlloc" wide ascii
 $rwx = { 40 00 00 00 } // PAGE_EXECUTE_READWRITE
 $rwx2 = { 20 00 00 00 } // PAGE_EXECUTE_READ

 condition:
 uint16(0) == 0x5A4D and
 (1 of ($api1, $api2)) and
 (1 of ($api3, $api4, $rwx, $rwx2))
}

rule Behavior_ScreenCapture : Behavior Collection
{
 meta:
 author = "Drishti Pipeline"
 description = "Detects screen capture via GDI APIs"
 severity = "medium"
 mitre = "T1113"

 strings:
 $api1 = "BitBlt" wide ascii
 $api2 = "GetDC" wide ascii
 $api3 = "CreateCompatibleBitmap" wide ascii
 $api4 = "CreateCompatibleDC" wide ascii
 $api5 = "GetSystemMetrics" wide ascii
 $api6 = "SelectObject" wide ascii

 condition:
 uint16(0) == 0x5A4D and
 ($api1) and
 (2 of ($api2, $api3, $api4, $api5, $api6))
}

rule Behavior_DataExfiltration : Behavior Exfiltration
{
 meta:
 author = "Drishti Pipeline"
 description = "Detects data exfiltration via FTP or HTTP upload"
 severity = "high"
 mitre = "T1041"

 strings:
 $ftp1 = "FtpPutFile" wide ascii
 $ftp2 = "FtpOpenFile" wide ascii
 $ftp3 = "InternetWriteFile" wide ascii
 $http1 = "HttpSendRequest" wide ascii
 $http2 = "WinHttpSendRequest" wide ascii
 $find1 = "FindFirstFile" wide ascii
 $find2 = "FindNextFile" wide ascii

 condition:
 uint16(0) == 0x5A4D and
 (1 of ($ftp*, $http*)) and
 (1 of ($find*))
}

rule Behavior_LOLBIN_Abuse : Behavior Evasion
{
 meta:
 author = "Drishti Pipeline"
 description = "Detects Living-off-the-Land Binary abuse - certutil, mshta, rundll32 with download args"
 severity = "high"
 mitre = "T1218"

 strings:
 $lol1 = "certutil" wide ascii nocase
 $lol2 = "-urlcache" wide ascii
 $lol3 = "-f" wide ascii
 $mshta1 = "mshta" wide ascii
 $mshta2 = "http" wide ascii
 $rundll1 = "rundll32" wide ascii
 $rundll2 = "javascript" wide ascii nocase
 $regsvr1 = "regsvr32" wide ascii
 $regsvr2 = "/i:" wide ascii
 $regsvr3 = "scrobj.dll" wide ascii

 condition:
 uint16(0) == 0x5A4D and
 (
 ($lol1 and 1 of ($lol2, $lol3)) or
 ($mshta1 and $mshta2) or
 ($rundll1 and $rundll2) or
 ($regsvr1 and 1 of ($regsvr2, $regsvr3))
 )
}

rule Behavior_DisableSecurity : Behavior DefenseEvasion
{
 meta:
 author = "Drishti Pipeline"
 description = "Detects attempts to disable security software via registry or service manipulation"
 severity = "critical"
 mitre = "T1562.001"

 strings:
 $reg1 = "DisableAntiSpyware" wide ascii
 $reg2 = "RealtimeProtection" wide ascii nocase
 $reg3 = "Windows Defender" wide ascii
 $reg4 = "AntiVirusProduct" wide ascii
 $svc1 = "ControlService" wide ascii
 $svc2 = "DeleteService" wide ascii
 $fw1 = "NetSh" wide ascii
 $fw2 = "firewall" wide ascii nocase

 condition:
 uint16(0) == 0x5A4D and
 (1 of ($reg*)) and
 (1 of ($svc*, $fw*))
}

rule Behavior_Hollowing : Behavior Injection
{
 meta:
 author = "Drishti Pipeline"
 description = "Detects process hollowing - create suspended process + unmap + write + resume"
 severity = "critical"
 mitre = "T1055.012"

 strings:
 $api1 = "CreateProcess" wide ascii
 $api2 = "NtUnmapViewOfSection" wide ascii
 $api3 = "ResumeThread" wide ascii
 $api4 = "VirtualAllocEx" wide ascii
 $api5 = "WriteProcessMemory" wide ascii
 $suspended = "CREATE_SUSPENDED" wide ascii

 condition:
 uint16(0) == 0x5A4D and
 (1 of ($api1, $suspended)) and
 ($api2) and
 (1 of ($api3, $api4, $api5))
}


// ============================================================================
// CATEGORY 4: PACKING/OBFUSCATION DETECTION RULES
// ============================================================================

rule Packed_HighEntropy : Packed Obfuscated
{
 meta:
 author = "Drishti Pipeline"
 description = "Detects packed binaries via overall file entropy analysis"
 severity = "medium"
 mitre = "T1027.002"

 condition:
 uint16(0) == 0x5A4D and
 math.entropy(0, filesize) > 7.0
}

rule Packed_FewImports : Packed Obfuscated
{
 meta:
 author = "Drishti Pipeline"
 description = "PE with very few imports - likely packed or minimal functionality shellcode loader"
 severity = "high"
 mitre = "T1027.002"

 condition:
 uint16(0) == 0x5A4D and
 pe.number_of_imports < 5 and
 filesize < 2MB
}

rule Packed_UPX_Sections : Packed UPX
{
 meta:
 author = "Drishti Pipeline"
 description = "Detects UPX-packed binaries via section names UPX0/UPX1 or UPX2"
 severity = "medium"
 mitre = "T1027.002"

 condition:
 uint16(0) == 0x5A4D and
 (
 for any i in (0..pe.number_of_sections - 1) : (
 pe.sections[i].name contains "UPX0" or
 pe.sections[i].name contains "UPX1" or
 pe.sections[i].name contains "UPX2"
 )
 )
}

rule Packed_Themida_EP : Packed Themida
{
 meta:
 author = "Drishti Pipeline"
 description = "Detects Themida-packed binaries via entry point in last section + high entropy + markers"
 severity = "high"
 mitre = "T1027.002"

 strings:
 $themida1 = "Themida" wide ascii nocase
 $themida2 = "Oreans" wide ascii
 $themida3 = "WinLicense" wide ascii

 condition:
 uint16(0) == 0x5A4D and
 (
 (1 of ($themida*)) or
 (
 pe.number_of_sections > 2 and
 for any i in (0..pe.number_of_sections - 1) : (
 pe.entry_point >= pe.sections[i].virtual_address and
 pe.entry_point < pe.sections[i].virtual_address + pe.sections[i].virtual_size and
 i == pe.number_of_sections - 1
 ) and
 math.entropy(0, filesize) > 6.5
 )
 )
}

rule Packed_VMProtect : Packed VMProtect
{
 meta:
 author = "Drishti Pipeline"
 description = "Detects VMProtect-packed binaries via section names and markers"
 severity = "high"
 mitre = "T1027.002"

 strings:
 $vmp1 = ".vmp0" wide ascii
 $vmp2 = ".vmp1" wide ascii
 $vmp3 = "VMProtect" wide ascii

 condition:
 uint16(0) == 0x5A4D and
 (
 (1 of ($vmp1, $vmp2)) or
 ($vmp3 and pe.number_of_sections > 3 and math.entropy(0, filesize) > 6.5)
 )
}

rule Packed_EP_Anomaly : Packed Obfuscated
{
 meta:
 author = "Drishti Pipeline"
 description = "Detects entry point in non-standard section (not .text) - common in packed binaries"
 severity = "medium"
 mitre = "T1027.002"

 condition:
 uint16(0) == 0x5A4D and
 pe.number_of_sections > 0 and
 for any i in (0..pe.number_of_sections - 1) : (
 pe.entry_point >= pe.sections[i].virtual_address and
 pe.entry_point < pe.sections[i].virtual_address + pe.sections[i].virtual_size and
 not pe.sections[i].name contains ".text"
 )
}

rule Packed_ResourceEntropy : Packed Obfuscated
{
 meta:
 author = "Drishti Pipeline"
 description = "Detects high entropy in resource section - payload hidden in resources"
 severity = "high"
 mitre = "T1027.002"

 condition:
 uint16(0) == 0x5A4D and
 pe.number_of_sections > 0 and
 for any i in (0..pe.number_of_sections - 1) : (
        pe.sections[i].name contains ".rsrc" and
            pe.sections[i].raw_data_size > 10000 and
            math.entropy(pe.sections[i].raw_data_offset, pe.sections[i].raw_data_size) > 7.0
 )
}


// ============================================================================
// CATEGORY 5: ATM MALWARE RULES
// ============================================================================

rule ATM_XFS_Malware : ATM XFS Banking
{
 meta:
 author = "Drishti Pipeline"
 description = "Detects ATM malware using XFS middleware"
 severity = "critical"
 mitre = "T1569"

 strings:
 $xfs1 = "WFSStartUp" wide ascii
 $xfs2 = "WFSOpen" wide ascii
 $xfs3 = "WFSExecute" wide ascii
 $xfs4 = "WFSGetInfo" wide ascii
 $xfs5 = "WFSClose" wide ascii
 $xfs6 = "WFSCleanUp" wide ascii

 condition:
 uint16(0) == 0x5A4D and
 3 of ($xfs*)
}

rule ATM_Ploutus : ATM Ploutus
{
 meta:
 author = "Drishti Pipeline"
 description = "Detects Ploutus ATM malware variants - dispense cash via XFS keypad/SMS activation"
 severity = "critical"
 reference = "https://attack.mitre.org/software/S0vincia"

 strings:
 $s1 = "dispense" wide ascii fullword
 $s2 = "cassette" wide ascii fullword
 $s3 = "present" wide ascii fullword
 $s4 = "reject" wide ascii fullword
 $s5 = "retract" wide ascii fullword
 $s6 = "itemsleft" wide ascii fullword

 condition:
 uint16(0) == 0x5A4D and
 4 of ($s*)
}


// ============================================================================
// CATEGORY 6: C2 COMMUNICATION RULES
// ============================================================================

rule C2_HttpBeacon : C2 Network
{
 meta:
 author = "Drishti Pipeline"
 description = "Detects HTTP-based C2 beacon patterns"
 severity = "high"
 mitre = "T1071.001"

 strings:
 $api1 = "InternetConnectA" wide ascii
 $api2 = "HttpOpenRequestA" wide ascii
 $api3 = "HttpSendRequestA" wide ascii
 $api4 = "InternetReadFile" wide ascii

 condition:
 uint16(0) == 0x5A4D and
 all of ($api*)
}

rule C2_DNS_Tunnel : C2 Network
{
 meta:
 author = "Drishti Pipeline"
 description = "Detects DNS tunneling for C2 communication via encoded subdomain queries"
 severity = "high"
 mitre = "T1071.004"

 strings:
 $dns1 = "DnsQuery" wide ascii
 $dns2 = "getaddrinfo" wide ascii
 $dns3 = "nslookup" wide ascii
 $dns4 = "DnsValidateName" wide ascii
 $long_domain = /[a-zA-Z0-9]{20,}\.[a-zA-Z0-9]+\.[a-z]{2,6}/

 condition:
 uint16(0) == 0x5A4D and
 (1 of ($dns*)) and
 ($long_domain)
}

rule C2_NamedPipe : C2 Network
{
 meta:
 author = "Drishti Pipeline"
 description = "Detects named pipe C2 communication - SMB-based lateral movement or inter-process C2"
 severity = "high"
 mitre = "T1559"

 strings:
 $pipe1 = "CreateNamedPipe" wide ascii
 $pipe2 = "ConnectNamedPipe" wide ascii
 $pipe3 = "ReadFile" wide ascii
 $pipe4 = "WriteFile" wide ascii
 $sus_pipe1 = "\\\\.\\pipe\\" wide ascii
 $sus_pipe2 = "\\PIPE\\" wide ascii

 condition:
 uint16(0) == 0x5A4D and
 (1 of ($pipe1, $pipe2)) and
 (1 of ($pipe3, $pipe4)) and
 (1 of ($sus_pipe*))
}

rule C2_WebSocket : C2 Network
{
 meta:
 author = "Drishti Pipeline"
 description = "Detects WebSocket-based C2 communication"
 severity = "high"
 mitre = "T1071.001"

 strings:
 $ws1 = "WebSocket" wide ascii
 $ws2 = "Upgrade: websocket" wide ascii nocase
 $ws3 = "Sec-WebSocket-Key" wide ascii
 $ws4 = "Sec-WebSocket-Accept" wide ascii
 $ws5 = "ws://" wide ascii
 $ws6 = "wss://" wide ascii

 condition:
 uint16(0) == 0x5A4D and
 (1 of ($ws1, $ws2, $ws3, $ws4)) and
 (1 of ($ws5, $ws6))
}

rule C2_RawSocket : C2 Network
{
 meta:
 author = "Drishti Pipeline"
 description = "Detects raw socket C2 communication - non-HTTP custom protocol"
 severity = "high"
 mitre = "T1095"

    strings:
        $api1 = "WSAStartup" wide ascii
        $api2 = "socket" wide ascii
        $api3 = "connect" wide ascii
        $api4 = "send" wide ascii
        $api5 = "recv" wide ascii

    condition:
        uint16(0) == 0x5A4D and
        ($api1) and
        (2 of ($api2, $api3, $api4, $api5)) and
        not pe.imports("wininet.dll", "InternetOpenA") and
        not pe.imports("winhttp.dll", "WinHttpOpen")
}


// ============================================================================
// CATEGORY 7: ANTI-ANALYSIS RULES
// ============================================================================

rule AntiAnalysis_VM_Detection : AntiAnalysis VM
{
 meta:
 author = "Drishti Pipeline"
 description = "Detects VM/sandbox evasion strings"
 severity = "medium"
 mitre = "T1497.001"

 strings:
 $vm1 = "VMware" wide ascii nocase
 $vm2 = "VBOX" wide ascii nocase
 $vm3 = "sandbox" wide ascii nocase
 $vm4 = "qemu" wide ascii nocase
 $api1 = "IsDebuggerPresent" wide ascii
 $api2 = "CheckRemoteDebuggerPresent" wide ascii

 condition:
 uint16(0) == 0x5A4D and
 (any of ($vm*) or 2 of ($api*))
}

rule AntiAnalysis_TimingEvasion : AntiAnalysis Timing
{
 meta:
 author = "Drishti Pipeline"
 description = "Detects timing-based evasion - GetTickCount/QueryPerformanceCounter with delta checks"
 severity = "medium"
 mitre = "T1497.003"

 strings:
 $api1 = "GetTickCount" wide ascii
 $api2 = "QueryPerformanceCounter" wide ascii
 $api3 = "GetTickCount64" wide ascii
 $api4 = "timeGetTime" wide ascii
 $delay1 = "Sleep" wide ascii
 $delay2 = "NtDelayExecution" wide ascii

 condition:
 uint16(0) == 0x5A4D and
 (2 of ($api*)) and
 (1 of ($delay*))
}

rule AntiAnalysis_HardwareBreakpoint : AntiAnalysis Debug
{
 meta:
 author = "Drishti Pipeline"
 description = "Detects hardware breakpoint detection via thread context manipulation"
 severity = "medium"
 mitre = "T1622"

    strings:
        $api1 = "GetThreadContext" wide ascii
        $api2 = "SetThreadContext" wide ascii
        $api3 = "NtGetContextThread" wide ascii
        $api4 = "NtSetContextThread" wide ascii

    condition:
        uint16(0) == 0x5A4D and
        (1 of ($api1, $api3)) and
        (1 of ($api2, $api4))
}

rule AntiAnalysis_SandboxArtifacts : AntiAnalysis Sandbox
{
 meta:
 author = "Drishti Pipeline"
 description = "Detects sandbox artifact checks - usernames, driver names, MAC prefixes"
 severity = "medium"
 mitre = "T1497.001"

 strings:
 $user1 = "sandbox" wide ascii nocase
 $user2 = "malware" wide ascii nocase
 $user3 = "virus" wide ascii nocase
 $user4 = "sample" wide ascii nocase
 $drv1 = "SbieDll" wide ascii
 $drv2 = "dbghelp" wide ascii
 $mac1 = "00:0C:29" wide ascii
 $mac2 = "00:50:56" wide ascii
 $mac3 = "08:00:27" wide ascii
 $file1 = "c:\\analysis" wide ascii nocase
 $file2 = "c:\\sample" wide ascii nocase

 condition:
 uint16(0) == 0x5A4D and
 (2 of ($user*, $drv*, $mac*, $file*))
}

rule AntiAnalysis_AntiDebug_Advanced : AntiAnalysis Debug
{
 meta:
 author = "Drishti Pipeline"
 description = "Detects advanced anti-debugging techniques - NtQueryInformationProcess, rdtsc, etc."
 severity = "medium"
 mitre = "T1622"

 strings:
 $api1 = "NtQueryInformationProcess" wide ascii
 $api2 = "OutputDebugString" wide ascii
 $api3 = "RaiseException" wide ascii
 $rdtsc = { 0F 31 } // rdtsc instruction
 $api4 = "ZwQuerySystemInformation" wide ascii
 $api5 = "NtQueryObject" wide ascii
 $obj1 = "DebugObject" wide ascii

 condition:
 uint16(0) == 0x5A4D and
 (
 (2 of ($api*)) or
 ($rdtsc and 1 of ($api*)) or
 ($api1 and $obj1)
 )
}


// ============================================================================
// CATEGORY 8: IMPHASH LOOKUP
// ============================================================================

rule Known_Malware_Imphash : Malware Compilation
{
 meta:
 author = "Drishti Pipeline"
 description = "Detects known malware by import hash (imphash) - same compilation = same family"
 severity = "high"

 condition:
 uint16(0) == 0x5A4D and
 (
 pe.imphash() == "d7215245c5a8122001563a492aaf79f6" or
 pe.imphash() == "8c88f3b40d30af1bb7b9ff30f1d44842" or
 pe.imphash() == "645cd3b2a1d49725ff0dac84a894f57a" or
 pe.imphash() == "552bc4b754816adec0ce8079c17dd7cf" or
 pe.imphash() == "dce35d5cbbd93b3804f789439733cd0a" or
 pe.imphash() == "c2fe6927e1db8cf00400dbef9e5d35be" or
 pe.imphash() == "f34d5f2d4577ed6d9ceec516c1f5a744" or
 pe.imphash() == "18ddf28e7ce3e3a4a708a5e3a31a7a56" or
 pe.imphash() == "0c3e42fc8577a7e3a6c0abb8de2a9d2e" or
 pe.imphash() == "d93c5eb50f7d59c67dc5b4a5a4a2a5d5"
 )
}


// ============================================================================
// CATEGORY 9: FILE TYPE / SUSPICIOUS RULES
// ============================================================================

rule SUSPICIOUS_DotNET : Suspicious DotNET
{
 meta:
 author = "Drishti Pipeline"
 description = "Detects suspicious .NET PE with p/invoke to dangerous native APIs"
 severity = "high"
 mitre = "T1027"

 condition:
 uint16(0) == 0x5A4D and
 pe.is_pe and
 for any i in (0..pe.number_of_imports - 1) : (
 pe.import_details[i].library_name icontains "mscoree"
 ) and
 (
 pe.imports("kernel32.dll", "VirtualAlloc") or
 pe.imports("kernel32.dll", "CreateProcess") or
 pe.imports("kernel32.dll", "WriteProcessMemory") or
 pe.imports("advapi32.dll", "RegSetValueEx")
 )
}

rule SUSPICIOUS_ELF : Suspicious ELF
{
 meta:
 author = "Drishti Pipeline"
 description = "Detects suspicious ELF binary with network + exec capability"
 severity = "high"

 strings:
 $net1 = "socket" ascii
 $net2 = "connect" ascii
 $net3 = "bind" ascii
 $net4 = "send" ascii fullword
 $exec1 = "execve" ascii
 $exec2 = "system" ascii
 $exec3 = "popen" ascii
 $shell1 = "/bin/sh" ascii
 $shell2 = "/bin/bash" ascii

 condition:
 uint32(0) == 0x464C457F and
 (2 of ($net*)) and
 (1 of ($exec*, $shell*))
}


// ============================================================================
// CATEGORY 10: ADDITIONAL FAMILY IDENTIFICATION RULES
// ============================================================================

rule Family_SmokeLoader : Family Trojan SmokeLoader S0227
{
 meta:
 author = "Drishti Pipeline"
 description = "Detects SmokeLoader modular dropper - injects into IE/svchost, XOR-encrypted config, downloads banking trojans and ransomware"
 severity = "critical"
 reference = "https://attack.mitre.org/software/S0227/"

 strings:
 $smoke1 = "smoke" wide ascii nocase
 $smoke2 = "Smoke" wide ascii nocase
 $smoke3 = "SMOKE" wide ascii
 $ie_inject = "iexplore.exe" wide ascii nocase
 $svchost = "svchost.exe" wide ascii nocase
 $config_xor = { 30 ?? ?? ?? ?? 35 }
 $loader1 = "load" wide ascii
 $loader2 = "drop" wide ascii
 $bot1 = "bot" wide ascii nocase

 condition:
 uint16(0) == 0x5A4D and
 filesize < 1MB and
 (
   (1 of ($smoke*)) and
   (1 of ($ie_inject, $svchost, $loader*, $bot*))
 ) or
 (
   (1 of ($ie_inject, $svchost)) and
   (1 of ($loader*)) and
   ($config_xor)
 )
}

rule Family_AsyncRAT : Family RAT AsyncRAT S0524
{
 meta:
 author = "Drishti Pipeline"
 description = "Detects AsyncRAT open-source C# .NET remote access trojan with keylogging, clipboard, and async TCP C2"
 severity = "critical"
 reference = "https://attack.mitre.org/software/S0524/"

 strings:
 $async1 = "AsyncRAT" wide ascii nocase
 $async2 = "Async" wide ascii
 $client = "Client" wide ascii
 $keylog = "GetAsyncKeyState" wide ascii
 $clipboard = "GetClipboardData" wide ascii
 $clip_swap = "SetClipboardData" wide ascii
 $mutex_async = "AsyncRAT" wide ascii
 $tcp = "TcpClient" wide ascii

 condition:
 uint16(0) == 0x5A4D and
 (
   ($async1) or
    ($async2 and 2 of ($keylog, $clipboard, $clip_swap, $mutex_async, $tcp, $client))
 )
}

rule Family_NanoCore : Family RAT NanoCore S0364
{
 meta:
 author = "Drishti Pipeline"
 description = "Detects NanoCore .NET-based RAT with plugin architecture - file transfer, registry editing, screen capture, webcam"
 severity = "critical"
 reference = "https://attack.mitre.org/software/S0364/"

 strings:
 $nc1 = "NanoCore" wide ascii nocase
 $nc2 = "nanocore" wide ascii nocase
 $nc3 = "nancore" wide ascii nocase
 $plugin = "Plugin" wide ascii
 $server_ns = "NanoCore" wide ascii
 $client = "Client" wide ascii
 $remote = "Remote" wide ascii

 condition:
 uint16(0) == 0x5A4D and
 (
    (1 of ($nc*)) or
    ($plugin and $client and $remote and 1 of ($nc*, $server_ns))
 )
}

rule Family_IcedID : Family Trojan IcedID S0268
{
 meta:
 author = "Drishti Pipeline"
 description = "Detects IcedID/BokBot banking trojan with rootkit capabilities and process hollowing for ransomware delivery"
 severity = "critical"
 reference = "https://attack.mitre.org/software/S0268/"

 strings:
 $bokbot1 = "BokBot" wide ascii
 $bokbot2 = " BokBot" wide ascii
 $iced1 = "IcedID" wide ascii nocase
 $iced2 = "icedid" wide ascii nocase
 $libeay = "libeay32" wide ascii
 $hollow1 = "CreateProcess" wide ascii
 $hollow2 = "NtUnmapViewOfSection" wide ascii
 $banking1 = "banking" wide ascii nocase
 $inject1 = "VirtualAllocEx" wide ascii

 condition:
 uint16(0) == 0x5A4D and
 (
   (1 of ($bokbot*)) or
   (1 of ($iced*) and 1 of ($libeay, $hollow*, $banking1, $inject1)) or
   ($libeay and 1 of ($hollow*, $inject1))
 )
}

rule Family_FormBook : Family Stealer FormBook S0405
{
 meta:
 author = "Drishti Pipeline"
 description = "Detects FormBook information stealer - form grabbing, process hollowing, HTTP C2, credential/keylogging"
 severity = "critical"
 reference = "https://attack.mitre.org/software/S0405/"

 strings:
 $fb1 = "FormBook" wide ascii nocase
 $fb2 = "formbook" wide ascii nocase
 $fb3 = "Formbook" wide ascii nocase
 $form_grab1 = "GetWindowText" wide ascii
 $form_grab2 = "GetClassName" wide ascii
 $hollow1 = "VirtualAllocEx" wide ascii
 $hollow2 = "WriteProcessMemory" wide ascii
 $http1 = "HttpSendRequest" wide ascii
 $http2 = "InternetReadFile" wide ascii
 $inject_hook = "SetWindowsHookEx" wide ascii

 condition:
 uint16(0) == 0x5A4D and
 (
   (1 of ($fb*)) or
   (1 of ($form_grab*) and 1 of ($hollow*, $http*, $inject_hook))
 )
}

rule Family_AgentTesla : Family Stealer AgentTesla S0331
{
 meta:
 author = "Drishti Pipeline"
 description = "Detects Agent Tesla .NET keylogger and information stealer - SMTP exfiltration, clipboard, screenshot capture"
 severity = "critical"
 reference = "https://attack.mitre.org/software/S0331/"

 strings:
 $at1 = "AgentTesla" wide ascii nocase
 $at2 = "AgenTesla" wide ascii nocase
 $at3 = "Agen" wide ascii
 $smtp1 = "SmtpClient" wide ascii
 $smtp2 = "System.Net.Mail" wide ascii
 $keylog1 = "GetAsyncKeyState" wide ascii
 $keylog2 = "GetKeyState" wide ascii
 $clip = "GetClipboardData" wide ascii
 $screen = "BitBlt" wide ascii
 $ftp = "FtpWebRequest" wide ascii

 condition:
 uint16(0) == 0x5A4D and
 (
   (1 of ($at*)) or
   (1 of ($smtp*, $ftp)) and (2 of ($keylog*, $clip, $screen))
 )
}

rule Family_Azorult : Family Stealer Azorult S0344
{
 meta:
 author = "Drishti Pipeline"
 description = "Detects Azorult information stealer - password, browsing history, crypto wallet, clipboard address swapping"
 severity = "critical"
 reference = "https://attack.mitre.org/software/S0344/"

 strings:
 $az1 = "Azorult" wide ascii nocase
 $az2 = "azorult" wide ascii nocase
 $az3 = "AZOR" wide ascii
 $wallet1 = "wallet.dat" wide ascii
 $wallet2 = ".wallet" wide ascii
 $wallet3 = "Electrum" wide ascii
 $clip1 = "GetClipboardData" wide ascii
 $clip2 = "SetClipboardData" wide ascii
 $steal = "steal" wide ascii nocase
 $bitcoin = "bitcoin" wide ascii nocase

 condition:
 uint16(0) == 0x5A4D and
 (
   (1 of ($az*)) or
   (1 of ($wallet*)) and (1 of ($clip*, $steal, $bitcoin))
 )
}

rule Family_njRAT : Family RAT njRAT S0385
{
 meta:
 author = "Drishti Pipeline"
 description = "Detects njRAT .NET remote access trojan with mutex, registry persistence, USB spreading, MUSLAH tag"
 severity = "critical"
 reference = "https://attack.mitre.org/software/S0385/"

 strings:
 $nj1 = "njRAT" wide ascii
 $nj2 = "njrat" wide ascii
 $muslah = "MUSLAH" wide ascii
 $registry1 = "Software\\Microsoft\\Windows\\CurrentVersion\\Run" wide
 $usb1 = "GetLogicalDrives" wide ascii
 $usb2 = "CopyFile" wide ascii
 $mutex1 = "CreateMutex" wide ascii
 $c2_1 = "socket" wide ascii
 $c2_2 = "connect" wide ascii

 condition:
 uint16(0) == 0x5A4D and
 (
   (1 of ($nj*)) or
   ($muslah) or
   ($mutex1 and 1 of ($registry1, $usb*, $c2*))
 )
}

rule Family_Zeus : Family Trojan Zeus S0226
{
 meta:
 author = "Drishti Pipeline"
 description = "Detects Zeus banking trojan - HTML injection, form grabbing, SOCKS proxy, .bin config, webinjects"
 severity = "critical"
 reference = "https://attack.mitre.org/software/S0226/"

 strings:
 $zeus1 = "Zeus" wide ascii
 $zeus2 = "zeus" wide ascii
 $zeus3 = "ZBOT" wide ascii
 $config = ".bin" wide ascii
 $socks = "SOCKS" wide ascii
 $webhook1 = "wshook" wide ascii
 $webhook2 = "hooks" wide ascii
 $inject1 = "VirtualAllocEx" wide ascii
 $inject2 = "CreateRemoteThread" wide ascii
 $html1 = "text/html" wide ascii

 condition:
 uint16(0) == 0x5A4D and
 (
    (1 of ($zeus*)) or
    ($config and 1 of ($socks, $webhook*)) or
    (1 of ($webhook*) and 1 of ($inject*, $html1))
 )
}

rule Family_Dridex : Family Trojan Dridex S0383
{
 meta:
 author = "Drishti Pipeline"
 description = "Detects Dridex banking trojan - web injections, macro delivery, P2P C2, credential theft"
 severity = "critical"
 reference = "https://attack.mitre.org/software/S0383/"

 strings:
 $dridex1 = "Dridex" wide ascii
 $dridex2 = "dridex" wide ascii
 $dridex3 = "Bugat" wide ascii
 $peer1 = "WSAStartup" wide ascii
 $peer2 = "socket" wide ascii
 $peer3 = "connect" wide ascii
 $peer4 = "bind" wide ascii
 $inject1 = "VirtualAllocEx" wide ascii
 $inject2 = "WriteProcessMemory" wide ascii
 $http1 = "HttpSendRequest" wide ascii
 $reg1 = "Software\\Microsoft\\Windows\\CurrentVersion\\Run" wide

 condition:
 uint16(0) == 0x5A4D and
 (
   (1 of ($dridex*)) or
    (2 of ($peer*) and 1 of ($inject*, $http1, $reg1)) and filesize < 2MB
 )
}

rule Family_PlugX : Family Backdoor PlugX S0013
{
 meta:
 author = "Drishti Pipeline"
 description = "Detects PlugX Chinese APT modular backdoor - memory-resident, TCP C2, targets government and enterprise"
 severity = "critical"
 reference = "https://attack.mitre.org/software/S0013/"

 strings:
 $plugx1 = "PlugX" wide ascii
 $plugx2 = "plugx" wide ascii
 $plugx3 = "Korplug" wide ascii
 $mem1 = "VirtualAlloc" wide ascii
 $mem2 = "VirtualProtect" wide ascii
 $mem3 = "RtlMoveMemory" wide ascii
 $c2_1 = "WSAStartup" wide ascii
 $c2_2 = "socket" wide ascii
 $c2_3 = "connect" wide ascii
 $c2_4 = "recv" wide ascii
 $c2_5 = "send" wide ascii

 condition:
 uint16(0) == 0x5A4D and
 (
   (1 of ($plugx*)) or
   (1 of ($mem*)) and (3 of ($c2_*)) and filesize < 2MB
 )
}

rule Family_PoisonIvy : Family RAT PoisonIvy S0012
{
 meta:
 author = "Drishti Pipeline"
 description = "Detects Poison Ivy RAT - custom protocol, 0x22C0 magic, mutex, screen capture, keylogging"
 severity = "critical"
 reference = "https://attack.mitre.org/software/S0012/"

 strings:
 $pi1 = "Poison Ivy" wide ascii nocase
 $pi2 = "PoisonIvy" wide ascii nocase
 $magic = { 22 C0 }
 $mutex1 = "CreateMutex" wide ascii
 $screen1 = "BitBlt" wide ascii
 $screen2 = "GetDC" wide ascii
 $keylog = "GetAsyncKeyState" wide ascii
 $c2_1 = "WSAStartup" wide ascii
 $c2_2 = "socket" wide ascii
 $c2_3 = "connect" wide ascii

 condition:
 uint16(0) == 0x5A4D and
 (
   (1 of ($pi*)) or
    ($magic and 2 of ($screen*, $keylog, $c2_*, $mutex1))
 )
}

rule Family_Conti : Family Ransomware Conti S0575
{
 meta:
 author = "Drishti Pipeline"
 description = "Detects Conti ransomware - vssadmin+wbadmin deletion, Defender disable, CobaltStrike delivery, AES+RSA encryption"
 severity = "critical"
 reference = "https://attack.mitre.org/software/S0575/"

 strings:
 $conti1 = "Conti" wide ascii
 $vss1 = "vssadmin delete shadows" wide ascii nocase
 $vss2 = "wbadmin delete catalog" wide ascii nocase
 $defender1 = "DisableRealtimeMonitoring" wide ascii
 $defender2 = "Windows Defender" wide ascii nocase
 $enc1 = "CryptEncrypt" wide ascii
 $enc2 = "BCryptEncrypt" wide ascii
 $stop_svc = "net stop" wide ascii nocase
 $kill = "taskkill" wide ascii nocase

 condition:
 uint16(0) == 0x5A4D and
 (
   ($conti1) or
   (1 of ($vss*)) and (1 of ($defender*, $stop_svc, $kill, $enc*))
 )
}

rule Family_LockBit : Family Ransomware LockBit S1075
{
 meta:
 author = "Drishti Pipeline"
 description = "Detects LockBit ransomware - AES+RSA, terminates services before encryption, wallpaper change"
 severity = "critical"
 reference = "https://attack.mitre.org/software/S1075/"

 strings:
 $lb1 = "LockBit" wide ascii
 $lb2 = "lockbit" wide ascii
 $lb3 = ".lockbit" wide ascii nocase
 $wallpaper1 = "SystemParametersInfo" wide ascii
 $wallpaper2 = "wallpaper" wide ascii nocase
 $enc1 = "CryptEncrypt" wide ascii
 $enc2 = "BCryptEncrypt" wide ascii
 $vss = "vssadmin delete shadows" wide ascii nocase
 $svc_stop = "net stop" wide ascii nocase
 $kill = "taskkill" wide ascii nocase

 condition:
 uint16(0) == 0x5A4D and
 (
   (1 of ($lb*)) or
   (1 of ($enc*)) and (1 of ($wallpaper*, $vss, $svc_stop, $kill))
 )
}

rule Family_BlackCat : Family Ransomware BlackCat S1069
{
 meta:
 author = "Drishti Pipeline"
 description = "Detects BlackCat/ALPHV Rust-based ransomware - AES-256, RDP/PSExec access, .blackcat extension"
 severity = "critical"
 reference = "https://attack.mitre.org/software/S1069/"

 strings:
 $bc1 = "BlackCat" wide ascii
 $bc2 = "blackcat" wide ascii
 $bc3 = ".blackcat" wide ascii nocase
 $bc4 = "ALPHV" wide ascii
 $bc5 = "alphv" wide ascii
 $rust1 = { 52 75 73 74 } // "Rust"
 $vss = "vssadmin delete shadows" wide ascii nocase
 $rwx1 = "VirtualAlloc" wide ascii
 $rwx2 = "VirtualProtect" wide ascii

 condition:
 uint16(0) == 0x5A4D and
 (
   (1 of ($bc*)) or
   ($rust1 and 1 of ($vss, $rwx*) and filesize < 5MB)
 )
}

rule Family_REvil : Family Ransomware REvil S0496
{
 meta:
 author = "Drishti Pipeline"
 description = "Detects REvil/Sodinokibi ransomware - elliptic curve + Salsa20, affiliate model, .Sodinokibi extension"
 severity = "critical"
 reference = "https://attack.mitre.org/software/S0496/"

 strings:
 $revil1 = "REvil" wide ascii
 $revil2 = "revil" wide ascii
 $sodin1 = "Sodinokibi" wide ascii
 $sodin2 = "sodinokibi" wide ascii
 $ext1 = ".Sodinokibi" wide ascii nocase
 $ext2 = ".sodinokibi" wide ascii nocase
 $enc1 = "CryptEncrypt" wide ascii
 $enc2 = "BCryptEncrypt" wide ascii
 $vss = "vssadmin delete shadows" wide ascii nocase
 $ransom = "YOUR FILES" wide ascii nocase

 condition:
 uint16(0) == 0x5A4D and
 (
   (1 of ($revil*, $sodin*)) or
   (1 of ($ext*)) or
   (1 of ($enc*)) and (1 of ($vss, $ransom))
 )
}

rule Family_XMRig : Family Cryptominer XMRig S0368
{
 meta:
 author = "Drishti Pipeline"
 description = "Detects XMRig cryptocurrency miner - Monero mining, stratum protocol, pool configuration"
 severity = "high"
 reference = "https://attack.mitre.org/software/S0368/"

 strings:
 $xmrig1 = "xmrig" ascii nocase
 $xmrig2 = "XMRig" ascii
 $stratum1 = "stratum" ascii nocase
 $stratum2 = "stratum+tcp" ascii nocase
 $pool1 = "pool" ascii nocase
 $pool2 = "mine" ascii nocase
 $monero1 = "monero" ascii nocase
 $monero2 = "XMR" ascii
 $config1 = "\"url\"" ascii
 $config2 = "\"user\"" ascii
 $config3 = "\"pass\"" ascii

 condition:
 (
   (1 of ($xmrig*)) or
   (1 of ($stratum*) and 1 of ($pool*, $monero*, $config*)) or
   ((2 of ($config*)) and (1 of ($monero*, $pool*, $stratum*)))
 )
}

rule Family_RedLine : Family Stealer RedLine
{
 meta:
 author = "Drishti Pipeline"
 description = "Detects RedLine information stealer - browser profile theft, crypto wallet, HTTP POST C2"
 severity = "critical"

 strings:
 $rl1 = "RedLine" wide ascii
 $rl2 = "redline" wide ascii nocase
 $browser1 = "Login Data" wide ascii
 $browser2 = "Cookies" wide ascii
 $browser3 = "Web Data" wide ascii
 $browser4 = "Local State" wide ascii
 $wallet1 = "wallet.dat" wide ascii
 $wallet2 = "Electrum" wide ascii
 $wallet3 = "MetaMask" wide ascii
 $c2_1 = "HttpSendRequest" wide ascii
 $c2_2 = "InternetWriteFile" wide ascii
 $crypt = "CryptUnprotectData" wide ascii

 condition:
 uint16(0) == 0x5A4D and
 (
   (1 of ($rl*)) or
   (2 of ($browser*)) and (1 of ($c2_*, $crypt, $wallet*))
 )
}

rule Family_BumbleBee : Family Loader BumbleBee
{
 meta:
 author = "Drishti Pipeline"
 description = "Detects BumbleBee loader - replaced BazarLoader, LPC/ALPC, NtMapViewOfSection process injection"
 severity = "high"

 strings:
 $bb1 = "BumbleBee" wide ascii
 $bb2 = "bumblebee" wide ascii nocase
 $bb3 = "Bumble" wide ascii
 $nt_map = "NtMapViewOfSection" wide ascii
 $lpc1 = "ConnectNamedPipe" wide ascii
 $lpc2 = "CreateNamedPipe" wide ascii
 $inject1 = "VirtualAllocEx" wide ascii
 $inject2 = "WriteProcessMemory" wide ascii
 $inject3 = "CreateRemoteThread" wide ascii

 condition:
 uint16(0) == 0x5A4D and
 (
   (1 of ($bb*)) or
   ($nt_map and 1 of ($inject*)) or
   (1 of ($lpc*)) and (1 of ($inject*))
 )
}

rule Family_SUCEFUL : Family ATM SUCEFUL
{
 meta:
 author = "Drishti Pipeline"
 description = "Detects SUCEFUL ATM malware - card reader manipulation, cash dispensing via XFS"
 severity = "critical"

 strings:
 $xfs1 = "WFSStartUp" wide ascii
 $xfs2 = "WFSOpen" wide ascii
 $xfs3 = "WFSExecute" wide ascii
 $card1 = "cardReader" wide ascii nocase
 $card2 = "CardReader" wide ascii
 $card3 = "readcard" wide ascii nocase
 $card4 = "eject" wide ascii nocase
 $disp1 = "dispense" wide ascii nocase
 $disp2 = "cassette" wide ascii nocase

 condition:
 uint16(0) == 0x5A4D and
 filesize < 1MB and
 (2 of ($xfs*)) and
 (1 of ($card*)) and
 (1 of ($disp*))
}

rule Family_Padpin : Family ATM Padpin
{
 meta:
 author = "Drishti Pipeline"
 description = "Detects Padpin ATM malware - XFS, keypad activation, cassette dispensing"
 severity = "critical"

 strings:
 $xfs1 = "WFSStartUp" wide ascii
 $xfs2 = "WFSOpen" wide ascii
 $xfs3 = "WFSExecute" wide ascii
 $keypad1 = "keypad" wide ascii nocase
 $keypad2 = "PIN" wide ascii fullword
 $keypad3 = "EPP" wide ascii
 $disp1 = "dispense" wide ascii nocase
 $disp2 = "cassette" wide ascii nocase
 $disp3 = "present" wide ascii

 condition:
 uint16(0) == 0x5A4D and
 filesize < 1MB and
 (2 of ($xfs*)) and
 (1 of ($keypad*)) and
 (1 of ($disp*))
}

rule Family_GreenDispenser : Family ATM GreenDispenser
{
 meta:
 author = "Drishti Pipeline"
 description = "Detects GreenDispenser ATM malware - XFS, dispenser control, cash dispensing"
 severity = "critical"

 strings:
 $gd1 = "GreenDispenser" wide ascii
 $gd2 = "greendispenser" wide ascii nocase
 $gd3 = "Green" wide ascii
 $xfs1 = "WFSStartUp" wide ascii
 $xfs2 = "WFSOpen" wide ascii
 $xfs3 = "WFSExecute" wide ascii
 $disp1 = "dispense" wide ascii nocase
 $disp2 = "cassette" wide ascii nocase

 condition:
 uint16(0) == 0x5A4D and
 (
   (1 of ($gd*)) or
   (2 of ($xfs*)) and (1 of ($disp*)) and 1 of ($gd1, $gd2, $gd3)
 )
}

rule Family_WhisperGate : Family Wiper WhisperGate
{
 meta:
 author = "Drishti Pipeline"
 description = "Detects WhisperGate wiper - MBR overwrite, masquerades as ransomware, destroys data irrecoverably"
 severity = "critical"

 strings:
 $mbr1 = "\\\\.\\PhysicalDrive0" wide ascii
 $mbr2 = "\\\\.\\C:" wide ascii
 $ioctl = "DeviceIoControl" wide ascii
 $write = "WriteFile" wide ascii
 $create = "CreateFile" wide ascii
 $wipe1 = "FSCTL_ALLOW_EXTENDED_DASD_IO" wide ascii
 $ransom1 = "DECRYPT" wide ascii nocase
 $ransom2 = "BITCOIN" wide ascii nocase

 condition:
 uint16(0) == 0x5A4D and
 (
   (1 of ($mbr*)) and ($create) and (1 of ($write, $ioctl)) or
   (1 of ($wipe1, $mbr1)) and (1 of ($ransom*))
 )
}


// ============================================================================
// CATEGORY 11: ADDITIONAL BEHAVIORAL PROFILE RULES
// ============================================================================

rule Profile_InfoStealer : Profile InfoStealer
{
 meta:
 author = "Drishti Pipeline"
 description = "Behavioral profile: Information Stealer - keylogging + clipboard + browser data + C2 exfiltration"
 severity = "critical"

 strings:
 $keylog1 = "GetAsyncKeyState" wide ascii
 $keylog2 = "SetWindowsHookEx" wide ascii
 $clip1 = "GetClipboardData" wide ascii
 $clip2 = "OpenClipboard" wide ascii
 $clip3 = "SetClipboardData" wide ascii
 $browser1 = "Login Data" wide ascii
 $browser2 = "Web Data" wide ascii
 $browser3 = "Cookies" wide ascii
 $browser4 = "Local State" wide ascii
 $crypt = "CryptUnprotectData" wide ascii
 $c2_1 = "InternetConnect" wide ascii
 $c2_2 = "HttpSendRequest" wide ascii
 $c2_3 = "WinHttpSendRequest" wide ascii
 $exfil1 = "InternetWriteFile" wide ascii
 $exfil2 = "FtpPutFile" wide ascii

 condition:
 uint16(0) == 0x5A4D and
 (1 of ($keylog*, $clip*)) and
 (1 of ($browser*, $crypt)) and
 (1 of ($c2_*, $exfil*))
}

rule Profile_Cryptominer : Profile Cryptominer
{
 meta:
 author = "Drishti Pipeline"
 description = "Behavioral profile: Cryptocurrency Miner - mining pool connection + process creation + stratum protocol"
 severity = "high"

 strings:
 $stratum1 = "stratum" ascii nocase
 $stratum2 = "stratum+tcp" ascii nocase
 $pool1 = "pool" ascii nocase
 $pool2 = "mine" ascii nocase
 $monero1 = "monero" ascii nocase
 $monero2 = "XMR" ascii
 $config1 = "\"url\"" ascii
 $config2 = "\"user\"" ascii
 $config3 = "\"pass\"" ascii
 $cpu1 = "cpuid" ascii nocase
 $persist1 = "CreateService" wide ascii
 $persist2 = "RegSetValueEx" wide ascii
 $proc = "CreateProcess" wide ascii

 condition:
 (1 of ($stratum*, $monero*)) and
 (1 of ($pool*, $config*)) or
 (2 of ($config*)) and (1 of ($pool*, $stratum*, $monero*)) or
 (1 of ($stratum*, $monero*)) and (1 of ($cpu1, $persist*, $proc))
}

rule Profile_Wiper : Profile Wiper
{
 meta:
 author = "Drishti Pipeline"
 description = "Behavioral profile: Wiper - MBR/disk overwrite + file deletion + service termination + DeviceIoControl"
 severity = "critical"

 strings:
 $disk1 = "\\\\.\\PhysicalDrive0" wide ascii
 $disk2 = "\\\\.\\C:" wide ascii
 $disk3 = "\\\\.\\D:" wide ascii
 $ioctl = "DeviceIoControl" wide ascii
 $write = "WriteFile" wide ascii
 $create = "CreateFile" wide ascii
 $delete = "DeleteFile" wide ascii
 $svc1 = "ControlService" wide ascii
 $svc2 = "DeleteService" wide ascii
 $cmd1 = "taskkill" wide ascii nocase
 $cmd2 = "net stop" wide ascii nocase
 $wipe1 = "FSCTL_ALLOW_EXTENDED_DASD_IO" wide ascii

 condition:
 uint16(0) == 0x5A4D and
 (1 of ($disk*)) and ($create) and
 (1 of ($write, $ioctl, $wipe1, $delete, $svc*, $cmd*))
}

rule Profile_Backdoor : Profile Backdoor
{
 meta:
 author = "Drishti Pipeline"
 description = "Behavioral profile: Backdoor - persistence + C2 + process enumeration + anti-analysis"
 severity = "critical"

 strings:
 $persist1 = "CreateService" wide ascii
 $persist2 = "RegSetValueEx" wide ascii
 $persist3 = "Software\\Microsoft\\Windows\\CurrentVersion\\Run" wide
 $c2_1 = "WSAStartup" wide ascii
 $c2_2 = "socket" wide ascii
 $c2_3 = "connect" wide ascii
 $c2_4 = "recv" wide ascii
 $proc1 = "CreateToolhelp32Snapshot" wide ascii
 $proc2 = "Process32First" wide ascii
 $proc3 = "Process32Next" wide ascii
 $proc4 = "EnumProcesses" wide ascii
 $anti1 = "IsDebuggerPresent" wide ascii
 $anti2 = "VMware" wide ascii nocase
 $anti3 = "sandbox" wide ascii nocase

 condition:
 uint16(0) == 0x5A4D and
 (1 of ($persist*)) and
 (2 of ($c2_*)) and
 (1 of ($proc*)) and
 (1 of ($anti*))
}


// ============================================================================
// CATEGORY 12: ADDITIONAL BEHAVIOR DETECTION RULES
// ============================================================================

rule Behavior_ClipboardHijacking : Behavior Collection
{
 meta:
 author = "Drishti Pipeline"
 description = "Detects clipboard hijacking - monitoring and replacing clipboard data for credential/crypto theft"
 severity = "high"
 mitre = "T1115"

 strings:
 $api1 = "OpenClipboard" wide ascii
 $api2 = "GetClipboardData" wide ascii
 $api3 = "SetClipboardData" wide ascii
 $api4 = "EmptyClipboard" wide ascii
 $api5 = "CloseClipboard" wide ascii

 condition:
 uint16(0) == 0x5A4D and
 (1 of ($api1, $api4, $api5)) and
 ($api2) and
 ($api3)
}

rule Behavior_BrowserDataTheft : Behavior Credential
{
 meta:
 author = "Drishti Pipeline"
 description = "Detects browser credential/data theft - browser profile paths + CryptUnprotectData"
 severity = "critical"
 mitre = "T1555.003"

 strings:
 $api = "CryptUnprotectData" wide ascii
 $browser1 = "Login Data" wide ascii
 $browser2 = "Web Data" wide ascii
 $browser3 = "Cookies" wide ascii
 $browser4 = "Local State" wide ascii
 $path1 = "AppData\\Local\\Google\\Chrome" wide ascii nocase
 $path2 = "AppData\\Local\\Microsoft\\Edge" wide ascii nocase
 $path3 = "AppData\\Roaming\\Mozilla\\Firefox" wide ascii nocase
 $sql1 = "sqlite3" wide ascii

 condition:
 uint16(0) == 0x5A4D and
 ($api) and
 (2 of ($browser*, $path*, $sql1))
}

rule Behavior_CryptoWalletTheft : Behavior Credential
{
 meta:
 author = "Drishti Pipeline"
 description = "Detects cryptocurrency wallet theft - wallet file paths and browser extension IDs"
 severity = "critical"
 mitre = "T1552"

 strings:
 $wallet1 = "wallet.dat" wide ascii
 $wallet2 = ".wallet" wide ascii nocase
 $wallet3 = "Electrum" wide ascii
 $wallet4 = "MetaMask" wide ascii
 $ext1 = "nkbihfbeogaeaoehlefnkodbefgpgknn" wide ascii
 $ext2 = "ejbalbakoplchlghecdalmeeeajnimhm" wide ascii
 $ext3 = "ibnejdfjmmkpcnlpebklmnkbdoihaoph" wide ascii
 $find1 = "FindFirstFile" wide ascii
 $find2 = "FindNextFile" wide ascii
 $c2_1 = "HttpSendRequest" wide ascii
 $c2_2 = "InternetWriteFile" wide ascii

 condition:
 uint16(0) == 0x5A4D and
 (1 of ($wallet*, $ext*)) and
 (1 of ($find*, $c2_*))
}

rule Behavior_MBR_Overwrite : Behavior Impact
{
 meta:
 author = "Drishti Pipeline"
 description = "Detects Master Boot Record overwrite - writing to PhysicalDrive0 for destructive purposes"
 severity = "critical"
 mitre = "T1561.002"

 strings:
 $drive1 = "\\\\.\\PhysicalDrive0" wide ascii
 $drive2 = "\\\\.\\C:" wide ascii
 $api1 = "CreateFile" wide ascii
 $api2 = "WriteFile" wide ascii
 $api3 = "DeviceIoControl" wide ascii
 $ioctl1 = "FSCTL_ALLOW_EXTENDED_DASD_IO" wide ascii

 condition:
 uint16(0) == 0x5A4D and
 (1 of ($drive*)) and
 ($api1) and
 (1 of ($api2, $api3, $ioctl1))
}

rule Behavior_PrivilegeEscalation : Behavior PrivEsc
{
 meta:
 author = "Drishti Pipeline"
 description = "Detects privilege escalation via token manipulation"
 severity = "high"
 mitre = "T1134"

 strings:
 $api1 = "OpenProcessToken" wide ascii
 $api2 = "AdjustTokenPrivileges" wide ascii
 $api3 = "LookupPrivilegeValue" wide ascii
 $priv1 = "SeDebugPrivilege" wide ascii
 $priv2 = "SeTakeOwnershipPrivilege" wide ascii
 $priv3 = "SeLoadDriverPrivilege" wide ascii

 condition:
 uint16(0) == 0x5A4D and
 ($api1) and
 ($api2) and
 (1 of ($api3, $priv*))
}

rule Behavior_KernelDriverLoad : Behavior Persistence
{
 meta:
 author = "Drishti Pipeline"
 description = "Detects kernel driver loading for persistence or rootkit installation"
 severity = "critical"
 mitre = "T1067"

 strings:
 $api1 = "NtLoadDriver" wide ascii
 $api2 = "ZwLoadDriver" wide ascii
 $api3 = "NtSetSystemInformation" wide ascii
 $api4 = "SCManager" wide ascii
 $svc1 = "CreateService" wide ascii
 $svc2 = "StartService" wide ascii
 $type1 = "SERVICE_KERNEL_DRIVER" wide ascii
 $type2 = "SERVICE_FILE_SYSTEM_DRIVER" wide ascii

 condition:
 uint16(0) == 0x5A4D and
 (
   (1 of ($api1, $api2)) or
   ($api3) or
   (1 of ($api4, $svc1, $svc2)) and (1 of ($type1, $type2))
 )
}

rule Behavior_APIHashing : Behavior Evasion
{
 meta:
 author = "Drishti Pipeline"
 description = "Detects API hashing - resolving APIs at runtime via hash comparison instead of IAT imports"
 severity = "high"
 mitre = "T1027.007"

 strings:
 $load = "LoadLibrary" wide ascii
 $getproc = "GetProcAddress" wide ascii
 $hash1 = { B8 ?? ?? ?? ?? 3B ?? 74 ?? }
 $hash2 = { 81 ?? ?? ?? ?? ?? 74 ?? }
 $hash3 = { 69 ?? ?? ?? ?? ?? }
 $dll1 = "ntdll.dll" wide ascii nocase
 $dll2 = "kernel32.dll" wide ascii nocase

 condition:
 uint16(0) == 0x5A4D and
 pe.number_of_imports < 15 and
 (1 of ($load, $getproc)) and
 (1 of ($hash*)) and
 (1 of ($dll*))
}

rule Behavior_DirectSyscalls : Behavior Evasion
{
 meta:
 author = "Drishti Pipeline"
 description = "Detects direct syscall usage to bypass API hooks and EDR instrumentation"
 severity = "high"
 mitre = "T1027"

 strings:
 $syscall_stub1 = { 4C 8B D1 B8 ?? ?? ?? 00 F6 04 25 08 03 FE 7F 75 03 0F 05 C3 }
 $syscall_stub2 = { B8 ?? ?? ?? 00 F6 04 25 08 03 FE 7F 75 03 0F 05 C3 }
 $syscall_insn = { 0F 05 }
 $nt1 = "NtCreateThreadEx" wide ascii
 $nt2 = "NtAllocateVirtualMemory" wide ascii
 $nt3 = "NtWriteVirtualMemory" wide ascii
 $nt4 = "NtUnmapViewOfSection" wide ascii

 condition:
 uint16(0) == 0x5A4D and
 (
   (1 of ($syscall_stub*)) or
   ($syscall_insn and 1 of ($nt*))
 )
}


// ============================================================================
// CATEGORY 13: ADDITIONAL PACKER/OBFUSCATION RULES
// ============================================================================

rule Packed_ASPack : Packed ASPack
{
 meta:
 author = "Drishti Pipeline"
 description = "Detects ASPack-packed binaries via .aspack section name and entry point"
 severity = "medium"
 mitre = "T1027.002"

 condition:
 uint16(0) == 0x5A4D and
 pe.number_of_sections > 0 and
 for any i in (0..pe.number_of_sections - 1) : (
  pe.sections[i].name contains ".aspack"
 )
}

rule Packed_MPRESS : Packed MPRESS
{
 meta:
 author = "Drishti Pipeline"
 description = "Detects MPRESS-packed binaries via .MPRESS section and high entropy"
 severity = "medium"
 mitre = "T1027.002"

 condition:
 uint16(0) == 0x5A4D and
 pe.number_of_sections > 0 and
 for any i in (0..pe.number_of_sections - 1) : (
  pe.sections[i].name contains ".MPRESS" or
  pe.sections[i].name contains ".mpress"
 ) and
 math.entropy(0, filesize) > 6.5
}

rule Packed_Enigma : Packed Enigma
{
 meta:
 author = "Drishti Pipeline"
 description = "Detects Enigma protector-packed binaries via .enigma sections and markers"
 severity = "high"
 mitre = "T1027.002"

 strings:
 $enigma1 = ".enigma1" wide ascii
 $enigma2 = ".enigma2" wide ascii
 $enigma3 = "Enigma" wide ascii nocase
 $enigma4 = "EnigmaProtector" wide ascii

 condition:
 uint16(0) == 0x5A4D and
 (
  (1 of ($enigma*)) or
  (
   pe.number_of_sections > 0 and
   for any i in (0..pe.number_of_sections - 1) : (
    pe.sections[i].name contains ".enigma"
   ) and
   math.entropy(0, filesize) > 6.5
  )
 )
}

rule Packed_NSPack : Packed NSPack
{
 meta:
 author = "Drishti Pipeline"
 description = "Detects NSPack-packed binaries via .nsp0/.nsp1 section names"
 severity = "medium"
 mitre = "T1027.002"

 condition:
 uint16(0) == 0x5A4D and
 pe.number_of_sections > 0 and
 for any i in (0..pe.number_of_sections - 1) : (
  pe.sections[i].name contains ".nsp0" or
  pe.sections[i].name contains ".nsp1" or
  pe.sections[i].name contains ".nsp2"
 )
}


// ============================================================================
// CATEGORY 14: ADDITIONAL C2 FRAMEWORK RULES
// ============================================================================

rule C2_Sliver : C2 Sliver
{
 meta:
 author = "Drishti Pipeline"
 description = "Detects Sliver C2 framework - Go-based, implant names, mTLS/HTTP/S C2"
 severity = "critical"

 strings:
 $sliver1 = "sliver" ascii nocase
 $sliver2 = "Sliver" ascii
 $implant1 = "implant" ascii nocase
 $implant2 = "beacon" ascii nocase
 $go1 = "runtime.main" ascii
 $go2 = "go.buildid" ascii
 $mtls = "tls.Config" ascii
 $http2 = "http2" ascii
 $wg = "WireGuard" ascii

 condition:
 (1 of ($sliver*)) and
 (1 of ($go*, $implant*, $mtls, $http2, $wg))
}

rule C2_Havoc : C2 Havoc
{
 meta:
 author = "Drishti Pipeline"
 description = "Detects Havoc C2 framework - C++ based, Demon agent, HTTP/S C2"
 severity = "critical"

 strings:
 $havoc1 = "Havoc" ascii
 $havoc2 = "havoc" ascii nocase
 $demon1 = "Demon" ascii
 $demon2 = "demon" ascii
 $sleep = "Sleep" ascii
 $jitter = "jitter" ascii
 $inject1 = "VirtualAllocEx" ascii
 $inject2 = "CreateRemoteThread" ascii

 condition:
 (1 of ($havoc*)) and
 (1 of ($demon*, $jitter, $sleep, $inject*))
}

rule C2_BruteRatel : C2 BruteRatel
{
 meta:
 author = "Drishti Pipeline"
 description = "Detects Brute Ratel C2 framework - badger module, evasion-focused red team tool"
 severity = "critical"

 strings:
 $br1 = "Brute Ratel" ascii
 $br2 = "bruteratel" ascii nocase
 $badger1 = "badger" ascii nocase
 $badger2 = "Badger" ascii
 $sleep = "Sleep" ascii
 $inject1 = "VirtualAlloc" ascii
 $inject2 = "VirtualProtect" ascii
 $nt = "NtCreateThreadEx" ascii

 condition:
 (1 of ($br*, $badger*)) and
 (1 of ($sleep, $inject*, $nt))
}


// ============================================================================
// CATEGORY 15: ADDITIONAL ANTI-ANALYSIS RULES
// ============================================================================

rule AntiAnalysis_DirectSyscalls : AntiAnalysis Evasion
{
 meta:
 author = "Drishti Pipeline"
 description = "Detects direct syscall stubs used to bypass EDR and API hooking"
 severity = "high"
 mitre = "T1027"

 strings:
 $stub1 = { 4C 8B D1 B8 ?? ?? ?? 00 F6 04 25 08 03 FE 7F 75 03 0F 05 C3 }
 $stub2 = { B8 ?? ?? ?? 00 F6 04 25 08 03 FE 7F 75 03 0F 05 }
 $syscall = { 0F 05 }
 $nt1 = "NtAllocateVirtualMemory" wide ascii
 $nt2 = "NtProtectVirtualMemory" wide ascii
 $nt3 = "NtCreateThreadEx" wide ascii

 condition:
 uint16(0) == 0x5A4D and
 (
  (1 of ($stub*)) or
  ($syscall and 1 of ($nt*) and pe.number_of_imports < 10)
 )
}

rule AntiAnalysis_APIHooking : AntiAnalysis Hooking
{
 meta:
 author = "Drishti Pipeline"
 description = "Detects API hooking for interception - SetWindowsHookEx or inline hooking of system DLLs"
 severity = "high"
 mitre = "T1056.004"

 strings:
 $api1 = "SetWindowsHookEx" wide ascii
 $api2 = "UnhookWindowsHookEx" wide ascii
 $api3 = "CallNextHookEx" wide ascii
 $api4 = "VirtualProtect" wide ascii
 $api5 = "WriteProcessMemory" wide ascii
 $api6 = "GetProcAddress" wide ascii
 $dll1 = "ntdll.dll" wide ascii nocase
 $dll2 = "kernel32.dll" wide ascii nocase
 $dll3 = "user32.dll" wide ascii nocase

 condition:
 uint16(0) == 0x5A4D and
 (
  (2 of ($api1, $api2, $api3)) or
  ($api4 and $api5 and $api6 and 1 of ($dll*))
 )
}
