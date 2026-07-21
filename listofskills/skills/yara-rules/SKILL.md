---
name: yara-rules
description: Use when writing, testing, or explaining YARA rules for malware detection, when the user mentions YARA, signature detection, pattern matching, IOC rules, or malware classification. Covers YARA syntax, rule structure, modules, optimization, and integration with the malware analysis pipeline.
---

# YARA Rules for Malware Detection

## YARA Overview

YARA ("Yet Another Ridiculous Acronym") is a pattern-matching tool used by malware researchers to identify and classify malware samples. Rules consist of string patterns and boolean expressions that describe malware characteristics.

## Rule Structure

```yara
rule <rule_name> : <tags>
{
    meta:
        <metadata_key> = <metadata_value>
        
    strings:
        <string_id> = <pattern>
        
    condition:
        <boolean_expression>
}
```

### Complete Example

```yara
rule Family_Tyupkin_ATM : Family ATM Tyupkin S0024
{
    meta:
        author = "AMIP Pipeline"
        description = "Detects Backdoor.Win32.Tyupkin ATM malware"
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
```

## String Types

### Text Strings
```yara
$s1 = "malicious_string"          // Case-sensitive
$s2 = "malicious_string" nocase   // Case-insensitive
$s3 = "malware" wide              // UTF-16LE (Windows Unicode)
$s4 = "malware" wide ascii        // Match both UTF-16LE and ASCII
$s5 = "malware" fullword          // Match whole word only
```

### Hex Strings
```yara
$h1 = { 4D 5A 90 00 }                    // Exact bytes
$h2 = { 4D 5A ?? 00 }                    // ?? = wildcard single byte
$h3 = { 4D 5A [2-4] 00 }                 // [2-4] = 2 to 4 wildcard bytes
$h4 = { 4D 5A [4] 00 }                   // [4] = exactly 4 wildcard bytes
$h5 = { 4D 5A (90|91|92) 00 }            // Alternatives
$h6 = { 4D 5A 9[0-9] 00 }               // Byte range
$h7 = { E8 [4] 50 E8 [4] C3 }           // CALL xxx / PUSH / CALL xxx / RET pattern
```

### Regular Expressions
```yara
$r1 = /https?:\/\/[a-zA-Z0-9\.]+\/[a-z]+/   // URL pattern
$r2 = /regsvr32\.exe.*\/i:[a-z]+\.dll/       // regsvr32 sideloading
$r3 = /cmd\.exe \/c [a-zA-Z]/                // cmd execution
$r4 = /HKEY_[A-Z_]+\\[A-Za-z\\]+/           // Registry key pattern
```

## Condition Operators

```yara
// Boolean
any of ($s1, $s2, $s3)     // At least one matches
all of ($s1, $s2, $s3)     // All must match
2 of ($s1, $s2, $s3)       // Exactly 2 match
3 of them                   // 3 of all defined strings
any of them                 // At least 1 of all strings

// Wildcard groups
2 of ($xfs_*)               // 2 of strings matching $xfs_* pattern

// String count
$s1 at 0x1000              // String found at exact offset
$s1 in (0x1000..0x2000)    // String found within range
#s1 > 2                    // String appears more than 2 times
@s1 == 0x1000              // First occurrence at offset
!s1 == 16                  // Length of string match

// File properties
uint16(0) == 0x5A4D        // MZ header (PE file)
uint32(0) == 0x464C457F    // ELF header
filesize < 1MB             // File size check
pe.number_of_sections > 5  // PE module

// Logical
and, or, not
( condition1 ) and ( condition2 )
```

## YARA Modules

Available modules in this pipeline: **pe**, **math**, **hash**, **elf**, **string** (all confirmed working with yara-python 4.5.4).

### PE Module
```yara
import "pe"

condition:
    pe.is_pe and
    pe.number_of_sections > 5 and
    pe.imports("kernel32.dll", "VirtualAlloc") and
    pe.imports("advapi32.dll", "RegSetValueExW") and
    pe.characteristics & pe.DLL and
    for any i in (0..pe.number_of_imports - 1) : (
        pe.import_details[i].library_name icontains "mscoree"
    ) and
    pe.imphash() == "d7215245c5a8122001563a492aaf79f6"
```

PE section fields (correct for yara-python 4.5.4):
- `pe.sections[i].name` — section name string
- `pe.sections[i].virtual_address` — section VA
- `pe.sections[i].virtual_size` — section virtual size
- `pe.sections[i].raw_data_offset` — file offset of section data
- `pe.sections[i].raw_data_size` — size of section data on disk

### ELF Module
```yara
import "elf"

condition:
    elf.is_elf and
    elf.type == elf.ET_EXEC and
    for any i in (0..elf.number_of_segments - 1) : (
        elf.segments[i].type == elf.PT_LOAD
    )
```

### Math Module
```yara
import "math"

condition:
    math.entropy(0, filesize) > 7.0   // High entropy = likely packed/encrypted
```

### Hash Module
```yara
import "hash"

condition:
    hash.md5(0, filesize) == "d41d8cd98f00b204e9800998ecf8427e"
```

### String Module
```yara
import "string"

condition:
    string.contains(pe.imphash(), "f34d5f2d4577ed6d9ceec516c1f5a744")
```

## Deployed Rules Inventory

The AMIP pipeline ships **55 default YARA rules** in `yara_rules/amip_default_rules.yar`, organized into 9 categories:

| # | Category | Count | Rules |
|---|----------|-------|-------|
| 1 | Family Identification | 10 | Family_Tyupkin_ATM, Family_WannaCry, Family_CobaltStrike, Family_Emotet, Family_TrickBot, Family_QakBot, Family_Gh0stRAT, Family_DarkComet, Family_Ryuk, Family_Demon |
| 2 | Behavioral Profile | 7 | Profile_BankingTrojan, Profile_RAT, Profile_Ransomware, Profile_ATM_Malware, Profile_Dropper, Profile_APT_Tool, Profile_Worm |
| 3 | Behavior Detection | 16 | Behavior_ProcessInjection, Behavior_RegistryPersistence, Behavior_Keylogger, Behavior_Ransomware, Behavior_CredentialDumping, Behavior_DLLSideloading, Behavior_LateralMovement_WMI, Behavior_LateralMovement_PsExec, Behavior_ScheduledTask, Behavior_ServiceCreation, Behavior_ShellcodeExec, Behavior_ScreenCapture, Behavior_DataExfiltration, Behavior_LOLBIN_Abuse, Behavior_DisableSecurity, Behavior_Hollowing |
| 4 | Packing/Obfuscation | 7 | Packed_HighEntropy, Packed_FewImports, Packed_UPX_Sections, Packed_Themida_EP, Packed_VMProtect, Packed_EP_Anomaly, Packed_ResourceEntropy |
| 5 | ATM Malware | 2 | ATM_XFS_Malware, ATM_Ploutus |
| 6 | C2 Communication | 5 | C2_HttpBeacon, C2_DNS_Tunnel, C2_NamedPipe, C2_WebSocket, C2_RawSocket |
| 7 | Anti-Analysis | 5 | AntiAnalysis_VM_Detection, AntiAnalysis_TimingEvasion, AntiAnalysis_HardwareBreakpoint, AntiAnalysis_SandboxArtifacts, AntiAnalysis_AntiDebug_Advanced |
| 8 | Imphash Lookup | 1 | Known_Malware_Imphash |
| 9 | File Type | 2 | SUSPICIOUS_DotNET, SUSPICIOUS_ELF |

## Category 1: Family Identification Rules

Identify known malware families by unique strings, hex patterns, APIs, and behavioral patterns. These rules use **tight, specific indicators** to minimize false positives.

### Family_Tyupkin_ATM (S0024)
```yara
rule Family_Tyupkin_ATM : Family ATM Tyupkin S0024
{
    meta:
        author = "AMIP Pipeline"
        description = "Detects Backdoor.Win32.Tyupkin ATM malware"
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
```

### Family_WannaCry (S0366)
```yara
rule Family_WannaCry : Family Ransomware WannaCry S0366
{
    meta:
        author = "AMIP Pipeline"
        description = "Detects WannaCry ransomware"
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
```

### Family_CobaltStrike (S0154)
```yara
rule Family_CobaltStrike : Family C2 CobaltStrike S0154
{
    meta:
        author = "AMIP Pipeline"
        description = "Detects Cobalt Strike beacon"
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
        (2 of ($beacon_*) or ($beacon_config and 1 of ($beacon_*)) or
         ($cobalt_watermark and 1 of ($beacon_*))) and
        pe.number_of_imports > 0 and
        (pe.imports("ws2_32.dll", "WSAStartup") or
         pe.imports("wininet.dll", "InternetOpenA") or
         pe.imports("winhttp.dll", "WinHttpOpen"))
}
```

### Family_Emotet (S0367)
```yara
rule Family_Emotet : Family Trojan Emotet S0367
{
    meta:
        author = "AMIP Pipeline"
        description = "Detects Emotet banking trojan"
        severity = "critical"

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
        (($psbot) or ($dharma and 1 of ($emotet_*)) or
         (2 of ($emotet_*))) and
        filesize < 1MB
}
```

### Family_TrickBot (S0266)
```yara
rule Family_TrickBot : Family Trojan TrickBot S0266
{
    meta:
        author = "AMIP Pipeline"
        description = "Detects TrickBot modular banking trojan"
        severity = "critical"

    strings:
        $pwgrab = "pwgrab" wide ascii
        $sharedll = "sharedll" wide ascii
        $inject = "inject" wide ascii
        $autolist = "autolist" wide ascii
        $trick_systeminfo = "systeminfo" wide ascii
        $trick_outlook = "outlook" wide ascii
        $trick_browser = "browser" wide ascii
        $trick_crypt = "crypt" wide ascii fullword

    condition:
        uint16(0) == 0x5A4D and
        (1 of ($pwgrab, $sharedll)) and
        (2 of ($inject, $autolist, $trick_*))
}
```

### Family_QakBot (S0653)
```yara
rule Family_QakBot : Family Trojan QakBot S0653
{
    meta:
        author = "AMIP Pipeline"
        description = "Detects QakBot/Qbot banking trojan"
        severity = "critical"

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
        (($pstorec and $hook32) or
         ($qbot_enc_loop and 1 of ($pstorec, $hook32)) or
         (1 of ($qbot_dll*) and 2 of ($qbot_anti, $qbot_virt, $qbot_sandbox)))
}
```

### Family_Gh0stRAT (S0032)
```yara
rule Family_Gh0stRAT : Family RAT Gh0stRAT S0032
{
    meta:
        author = "AMIP Pipeline"
        description = "Detects Gh0st RAT"
        severity = "critical"

    strings:
        $ghost_header = { 7C 47 48 30 53 54 7C }          // |GH0ST|
        $ghost_header_wide = { 7C 00 47 00 48 00 30 00 53 00 54 00 7C 00 }
        $ghost_cmd = "Gh0st" wide ascii
        $ghost_socket = "socket" wide ascii
        $ghost_keylog = "keylog" wide ascii
        $ghost_screen = "screen" wide ascii
        $ghost_capture = "capture" wide ascii

    condition:
        uint16(0) == 0x5A4D and
        ($ghost_header or $ghost_header_wide or
         ($ghost_cmd and 2 of ($ghost_*)))
}
```

### Family_DarkComet (S0334)
```yara
rule Family_DarkComet : Family RAT DarkComet S0334
{
    meta:
        author = "AMIP Pipeline"
        description = "Detects DarkComet RAT"
        severity = "critical"

    strings:
        $dc_mutex = "DC_MUTEX" wide ascii
        $dc_cam = "cam capture" wide ascii
        $dc_keylog = "keylogger" wide ascii
        $dc_passwords = "passwords" wide ascii
        $dc_tasks = "tasks" wide ascii
        $dc_finder = "finder" wide ascii
        $dc_taskmgr = "taskmanager" wide ascii nocase

    condition:
        uint16(0) == 0x5A4D and
        ($dc_mutex or ($dc_cam and 2 of ($dc_*)) or
         (3 of ($dc_keylog, $dc_passwords, $dc_tasks, $dc_finder, $dc_taskmgr)))
}
```

### Family_Ryuk (S0447)
```yara
rule Family_Ryuk : Family Ransomware Ryuk S0447
{
    meta:
        author = "AMIP Pipeline"
        description = "Detects Ryuk targeted ransomware"
        severity = "critical"

    strings:
        $ryuk_hermes = "HERMES" wide ascii
        $ryuk_unique = "UNIQUE_ID_DO_NOT_REMOVE" wide ascii
        $ryuk_name = "RYUK" wide ascii
        $ryuk_vss = "vssadmin delete shadows" wide ascii nocase
        $ryuk_bcd = "bcdedit" wide ascii
        $ryuk_stop = "stop.exe" wide ascii

    condition:
        uint16(0) == 0x5A4D and
        ($ryuk_hermes or $ryuk_unique or
         ($ryuk_name and 1 of ($ryuk_vss, $ryuk_bcd, $ryuk_stop)))
}
```

### Family_Demon
```yara
rule Family_Demon : Family C2 Demon
{
    meta:
        author = "AMIP Pipeline"
        description = "Detects Demon C2 agent from Hak5 framework"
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
        (($demon_header and $demon_agent) or
         ($rust_magic and $demon_inject and $demon_protect and
          1 of ($demon_post, $demon_ua))) and
        filesize < 5MB
}
```

## Category 2: Behavioral Profile Rules

**Profile rules classify unknown malware by combining multiple behavioral indicators.** When no family rule matches, these rules provide a "behaves like X" classification — a 3-tier detection strategy:

1. **Tier 1 — Exact family** (10 family rules): "This IS CobaltStrike"
2. **Tier 2 — Behavioral profile** (7 profile rules): "This BEHAVES LIKE a banking trojan"
3. **Tier 3 — Auto-generated** (yara_gen.py): "This matches a previously analyzed sample"

### Profile_BankingTrojan
```yara
rule Profile_BankingTrojan : Profile BankingTrojan
{
    meta:
        author = "AMIP Pipeline"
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
```

### Profile_RAT
```yara
rule Profile_RAT : Profile RAT
{
    meta:
        author = "AMIP Pipeline"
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
```

### Profile_Ransomware
```yara
rule Profile_Ransomware : Profile Ransomware
{
    meta:
        author = "AMIP Pipeline"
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
```

### Profile_ATM_Malware
```yara
rule Profile_ATM_Malware : Profile ATM
{
    meta:
        author = "AMIP Pipeline"
        description = "Behavioral profile: ATM Malware - XFS middleware + dispenser + authentication"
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
```

### Profile_Dropper
```yara
rule Profile_Dropper : Profile Dropper
{
    meta:
        author = "AMIP Pipeline"
        description = "Behavioral profile: Dropper/Loader - download + execute + low imports + LOLBIN"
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
```

### Profile_APT_Tool
```yara
rule Profile_APT_Tool : Profile APT
{
    meta:
        author = "AMIP Pipeline"
        description = "Behavioral profile: APT tooling - injection + credential theft + lateral + evasion"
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
```

### Profile_Worm
```yara
rule Profile_Worm : Profile Worm
{
    meta:
        author = "AMIP Pipeline"
        description = "Behavioral profile: Worm - replication + network scanning + exploit + service creation"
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
```

## Category 3: Behavior Detection Rules

Detect malicious behaviors regardless of family. Each rule targets a specific MITRE ATT&CK technique.

### Behavior_ProcessInjection (T1055)
```yara
rule Behavior_ProcessInjection : Behavior Injection
{
    meta:
        author = "AMIP Pipeline"
        description = "Detects process injection - VirtualAllocEx + WriteProcessMemory + CreateRemoteThread"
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
```

### Behavior_RegistryPersistence (T1547)
```yara
rule Behavior_RegistryPersistence : Behavior Persistence
{
    meta:
        author = "AMIP Pipeline"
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
```

### Behavior_Keylogger (T1056.001)
```yara
rule Behavior_Keylogger : Behavior Keylogger
{
    meta:
        author = "AMIP Pipeline"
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
```

### Behavior_Ransomware (T1486)
```yara
rule Behavior_Ransomware : Behavior Ransomware
{
    meta:
        author = "AMIP Pipeline"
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
```

### Behavior_CredentialDumping (T1003)
```yara
rule Behavior_CredentialDumping : Behavior Credential
{
    meta:
        author = "AMIP Pipeline"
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

    condition:
        uint16(0) == 0x5A4D and
        (1 of ($api*) or
         (1 of ($lsass*) and 1 of ($sam*, $wdigest)))
}
```

### Behavior_DLLSideloading (T1574.002)
```yara
rule Behavior_DLLSideloading : Behavior Evasion
{
    meta:
        author = "AMIP Pipeline"
        description = "Detects DLL sideloading - search order hijacking"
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
        (1 of ($api1, $api2)) and $api3 and
        (1 of ($dll*))
}
```

### Behavior_LateralMovement_WMI (T1047)
```yara
rule Behavior_LateralMovement_WMI : Behavior Lateral
{
    meta:
        author = "AMIP Pipeline"
        description = "Detects lateral movement via WMI"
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
```

### Behavior_LateralMovement_PsExec (T1021.002)
```yara
rule Behavior_LateralMovement_PsExec : Behavior Lateral
{
    meta:
        author = "AMIP Pipeline"
        description = "Detects lateral movement via PsExec"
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
        ($psexec1 or
         (1 of ($psexec2, $psexec3) and 1 of ($svc1, $svc2)))
}
```

### Behavior_ScheduledTask (T1053.005)
```yara
rule Behavior_ScheduledTask : Behavior Persistence
{
    meta:
        author = "AMIP Pipeline"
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
        (2 of ($api*) or ($cmd1 and 1 of ($cmd2, $cmd3)))
}
```

### Behavior_ServiceCreation (T1543.003)
```yara
rule Behavior_ServiceCreation : Behavior Persistence
{
    meta:
        author = "AMIP Pipeline"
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
```

### Behavior_ShellcodeExec (T1620)
```yara
rule Behavior_ShellcodeExec : Behavior Execution
{
    meta:
        author = "AMIP Pipeline"
        description = "Detects shellcode execution via memory allocation with execute permissions"
        severity = "critical"
        mitre = "T1620"

    strings:
        $api1 = "VirtualAlloc" wide ascii
        $api2 = "VirtualProtect" wide ascii
        $api3 = "NtCreateThreadEx" wide ascii
        $api4 = "FlsAlloc" wide ascii
        $rwx = { 40 00 00 00 }    // PAGE_EXECUTE_READWRITE
        $rwx2 = { 20 00 00 00 }   // PAGE_EXECUTE_READ

    condition:
        uint16(0) == 0x5A4D and
        (1 of ($api1, $api2)) and
        (1 of ($api3, $api4, $rwx, $rwx2))
}
```

### Behavior_ScreenCapture (T1113)
```yara
rule Behavior_ScreenCapture : Behavior Collection
{
    meta:
        author = "AMIP Pipeline"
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
        $api1 and
        (2 of ($api2, $api3, $api4, $api5, $api6))
}
```

### Behavior_DataExfiltration (T1041)
```yara
rule Behavior_DataExfiltration : Behavior Exfiltration
{
    meta:
        author = "AMIP Pipeline"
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
```

### Behavior_LOLBIN_Abuse (T1218)
```yara
rule Behavior_LOLBIN_Abuse : Behavior Evasion
{
    meta:
        author = "AMIP Pipeline"
        description = "Detects Living-off-the-Land Binary abuse"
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
        (($lol1 and 1 of ($lol2, $lol3)) or
         ($mshta1 and $mshta2) or
         ($rundll1 and $rundll2) or
         ($regsvr1 and 1 of ($regsvr2, $regsvr3)))
}
```

### Behavior_DisableSecurity (T1562.001)
```yara
rule Behavior_DisableSecurity : Behavior DefenseEvasion
{
    meta:
        author = "AMIP Pipeline"
        description = "Detects attempts to disable security software"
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
```

### Behavior_Hollowing (T1055.012)
```yara
rule Behavior_Hollowing : Behavior Injection
{
    meta:
        author = "AMIP Pipeline"
        description = "Detects process hollowing - create suspended + unmap + write + resume"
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
        $api2 and
        (1 of ($api3, $api4, $api5))
}
```

## Category 4: Packing/Obfuscation Detection Rules

Uses the `pe` module for precise packer identification beyond entropy analysis.

### Packed_HighEntropy (T1027.002)
```yara
rule Packed_HighEntropy : Packed Obfuscated
{
    meta:
        author = "AMIP Pipeline"
        description = "Detects packed binaries via overall file entropy"
        severity = "medium"

    condition:
        uint16(0) == 0x5A4D and
        math.entropy(0, filesize) > 7.0
}
```

### Packed_FewImports (T1027.002)
```yara
rule Packed_FewImports : Packed Obfuscated
{
    meta:
        author = "AMIP Pipeline"
        description = "PE with very few imports - likely packed"
        severity = "high"

    condition:
        uint16(0) == 0x5A4D and
        pe.number_of_imports < 5 and
        filesize < 2MB
}
```

### Packed_UPX_Sections (T1027.002)
```yara
rule Packed_UPX_Sections : Packed UPX
{
    meta:
        author = "AMIP Pipeline"
        description = "Detects UPX-packed binaries via section names"
        severity = "medium"

    condition:
        uint16(0) == 0x5A4D and
        for any i in (0..pe.number_of_sections - 1) : (
            pe.sections[i].name contains "UPX0" or
            pe.sections[i].name contains "UPX1" or
            pe.sections[i].name contains "UPX2"
        )
}
```

### Packed_Themida_EP (T1027.002)
```yara
rule Packed_Themida_EP : Packed Themida
{
    meta:
        author = "AMIP Pipeline"
        description = "Detects Themida-packed binaries via EP location + markers"
        severity = "high"

    strings:
        $themida1 = "Themida" wide ascii nocase
        $themida2 = "Oreans" wide ascii
        $themida3 = "WinLicense" wide ascii

    condition:
        uint16(0) == 0x5A4D and
        (1 of ($themida*) or
         (pe.number_of_sections > 2 and
          for any i in (0..pe.number_of_sections - 1) : (
              pe.entry_point >= pe.sections[i].virtual_address and
              pe.entry_point < pe.sections[i].virtual_address + pe.sections[i].virtual_size and
              i == pe.number_of_sections - 1
          ) and
          math.entropy(0, filesize) > 6.5))
}
```

### Packed_VMProtect (T1027.002)
```yara
rule Packed_VMProtect : Packed VMProtect
{
    meta:
        author = "AMIP Pipeline"
        description = "Detects VMProtect-packed binaries via section names and markers"
        severity = "high"

    strings:
        $vmp1 = ".vmp0" wide ascii
        $vmp2 = ".vmp1" wide ascii
        $vmp3 = "VMProtect" wide ascii

    condition:
        uint16(0) == 0x5A4D and
        (1 of ($vmp1, $vmp2) or
         ($vmp3 and pe.number_of_sections > 3 and math.entropy(0, filesize) > 6.5))
}
```

### Packed_EP_Anomaly (T1027.002)
```yara
rule Packed_EP_Anomaly : Packed Obfuscated
{
    meta:
        author = "AMIP Pipeline"
        description = "Entry point in non-.text section - common in packed binaries"
        severity = "medium"

    condition:
        uint16(0) == 0x5A4D and
        pe.number_of_sections > 0 and
        for any i in (0..pe.number_of_sections - 1) : (
            pe.entry_point >= pe.sections[i].virtual_address and
            pe.entry_point < pe.sections[i].virtual_address + pe.sections[i].virtual_size and
            not pe.sections[i].name contains ".text"
        )
}
```

### Packed_ResourceEntropy (T1027.002)
```yara
rule Packed_ResourceEntropy : Packed Obfuscated
{
    meta:
        author = "AMIP Pipeline"
        description = "High entropy in resource section - payload hidden in resources"
        severity = "high"

    condition:
        uint16(0) == 0x5A4D and
        pe.number_of_sections > 0 and
        for any i in (0..pe.number_of_sections - 1) : (
            pe.sections[i].name contains ".rsrc" and
            pe.sections[i].raw_data_size > 10000 and
            math.entropy(pe.sections[i].raw_data_offset, pe.sections[i].raw_data_size) > 7.0
        )
}
```

## Category 5: ATM Malware Rules

### ATM_XFS_Malware
```yara
rule ATM_XFS_Malware : ATM XFS Banking
{
    meta:
        author = "AMIP Pipeline"
        description = "Detects ATM malware using XFS middleware"
        severity = "critical"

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
```

### ATM_Ploutus
```yara
rule ATM_Ploutus : ATM Ploutus
{
    meta:
        author = "AMIP Pipeline"
        description = "Detects Ploutus ATM malware variants"
        severity = "critical"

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
```

## Category 6: C2 Communication Rules

### C2_HttpBeacon (T1071.001)
```yara
rule C2_HttpBeacon : C2 Network
{
    meta:
        author = "AMIP Pipeline"
        description = "Detects HTTP-based C2 beacon patterns"
        severity = "high"

    strings:
        $api1 = "InternetConnectA" wide ascii
        $api2 = "HttpOpenRequestA" wide ascii
        $api3 = "HttpSendRequestA" wide ascii
        $api4 = "InternetReadFile" wide ascii

    condition:
        uint16(0) == 0x5A4D and
        all of ($api*)
}
```

### C2_DNS_Tunnel (T1071.004)
```yara
rule C2_DNS_Tunnel : C2 Network
{
    meta:
        author = "AMIP Pipeline"
        description = "Detects DNS tunneling for C2 communication"
        severity = "high"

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
```

### C2_NamedPipe (T1559)
```yara
rule C2_NamedPipe : C2 Network
{
    meta:
        author = "AMIP Pipeline"
        description = "Detects named pipe C2 communication"
        severity = "high"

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
```

### C2_WebSocket (T1071.001)
```yara
rule C2_WebSocket : C2 Network
{
    meta:
        author = "AMIP Pipeline"
        description = "Detects WebSocket-based C2 communication"
        severity = "high"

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
```

### C2_RawSocket (T1095)
```yara
rule C2_RawSocket : C2 Network
{
    meta:
        author = "AMIP Pipeline"
        description = "Detects raw socket C2 communication (non-HTTP custom protocol)"
        severity = "high"

    strings:
        $api1 = "WSAStartup" wide ascii
        $api2 = "socket" wide ascii
        $api3 = "connect" wide ascii
        $api4 = "send" wide ascii
        $api5 = "recv" wide ascii

    condition:
        uint16(0) == 0x5A4D and
        $api1 and
        (2 of ($api2, $api3, $api4, $api5)) and
        not pe.imports("wininet.dll", "InternetOpenA") and
        not pe.imports("winhttp.dll", "WinHttpOpen")
}
```

## Category 7: Anti-Analysis Rules

### AntiAnalysis_VM_Detection (T1497.001)
```yara
rule AntiAnalysis_VM_Detection : AntiAnalysis VM
{
    meta:
        author = "AMIP Pipeline"
        description = "Detects VM/sandbox evasion strings"
        severity = "medium"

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
```

### AntiAnalysis_TimingEvasion (T1497.003)
```yara
rule AntiAnalysis_TimingEvasion : AntiAnalysis Timing
{
    meta:
        author = "AMIP Pipeline"
        description = "Detects timing-based evasion"
        severity = "medium"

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
```

### AntiAnalysis_HardwareBreakpoint (T1622)
```yara
rule AntiAnalysis_HardwareBreakpoint : AntiAnalysis Debug
{
    meta:
        author = "AMIP Pipeline"
        description = "Detects hardware breakpoint detection via thread context manipulation"
        severity = "medium"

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
```

### AntiAnalysis_SandboxArtifacts (T1497.001)
```yara
rule AntiAnalysis_SandboxArtifacts : AntiAnalysis Sandbox
{
    meta:
        author = "AMIP Pipeline"
        description = "Detects sandbox artifact checks"
        severity = "medium"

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
```

### AntiAnalysis_AntiDebug_Advanced (T1622)
```yara
rule AntiAnalysis_AntiDebug_Advanced : AntiAnalysis Debug
{
    meta:
        author = "AMIP Pipeline"
        description = "Detects advanced anti-debugging techniques"
        severity = "medium"

    strings:
        $api1 = "NtQueryInformationProcess" wide ascii
        $api2 = "OutputDebugString" wide ascii
        $api3 = "RaiseException" wide ascii
        $rdtsc = { 0F 31 }
        $api4 = "ZwQuerySystemInformation" wide ascii
        $api5 = "NtQueryObject" wide ascii
        $obj1 = "DebugObject" wide ascii

    condition:
        uint16(0) == 0x5A4D and
        (2 of ($api*) or
         ($rdtsc and 1 of ($api*)) or
         ($api1 and $obj1))
}
```

## Category 8: Imphash Lookup

Same import hash = same compilation = same malware family, even if strings are modified or packed.

### Known_Malware_Imphash
```yara
rule Known_Malware_Imphash : Malware Compilation
{
    meta:
        author = "AMIP Pipeline"
        description = "Detects known malware by import hash (imphash)"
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
```

### Imphash Reference Table

| Imphash | Family | Source |
|---------|--------|--------|
| `d7215245c5a8122001563a492aaf79f6` | Tyupkin.a | AMIP sample |
| `8c88f3b40d30af1bb7b9ff30f1d44842` | Tyupkin.c | AMIP sample |
| `645cd3b2a1d49725ff0dac84a894f57a` | Tyupkin.c2 | AMIP sample |
| `552bc4b754816adec0ce8079c17dd7cf` | Tyupkin.d | AMIP sample |
| `dce35d5cbbd93b3804f789439733cd0a` | Tyupkin.h | AMIP sample |
| `c2fe6927e1db8cf00400dbef9e5d35be` | Unknown (2 imports: kernel32+crypt32) | AMIP sample |
| `f34d5f2d4577ed6d9ceec516c1f5a744` | CobaltStrike beacon | Public threat intel |
| `18ddf28e7ce3e3a4a708a5e3a31a7a56` | Emotet loader | Public threat intel |
| `0c3e42fc8577a7e3a6c0abb8de2a9d2e` | TrickBot loader | Public threat intel |
| `d93c5eb50f7d59c67dc5b4a5a4a2a5d5` | QakBot loader | Public threat intel |

To add new imphashes from analyzed samples:
```bash
source amip_env/bin/activate
python3 -c "import pefile; pe=pefile.PE('sample.exe'); print(pe.get_imphash())"
```

## Category 9: File Type / Suspicious Rules

### SUSPICIOUS_DotNET (T1027)
```yara
rule SUSPICIOUS_DotNET : Suspicious DotNET
{
    meta:
        author = "AMIP Pipeline"
        description = "Detects suspicious .NET PE with p/invoke to dangerous native APIs"
        severity = "high"

    condition:
        uint16(0) == 0x5A4D and
        pe.is_pe and
        for any i in (0..pe.number_of_imports - 1) : (
            pe.import_details[i].library_name icontains "mscoree"
        ) and
        (pe.imports("kernel32.dll", "VirtualAlloc") or
         pe.imports("kernel32.dll", "CreateProcess") or
         pe.imports("kernel32.dll", "WriteProcessMemory") or
         pe.imports("advapi32.dll", "RegSetValueEx"))
}
```

### SUSPICIOUS_ELF
```yara
rule SUSPICIOUS_ELF : Suspicious ELF
{
    meta:
        author = "AMIP Pipeline"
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
```

## MITRE ATT&CK Coverage Map

| MITRE Tactic | Technique | Rules |
|---|---|---|
| Execution | T1059 Command and Scripting | Behavior_LOLBIN_Abuse |
| Execution | T1620 Reflective Code Loading | Behavior_ShellcodeExec |
| Persistence | T1547 Boot/Logon Autostart | Behavior_RegistryPersistence |
| Persistence | T1053.005 Scheduled Task | Behavior_ScheduledTask |
| Persistence | T1543.003 Create Service | Behavior_ServiceCreation |
| Privilege Escalation | T1134 Token Manipulation | Behavior_ServiceCreation |
| Defense Evasion | T1027 Obfuscated Files | Packed_* (7 rules) |
| Defense Evasion | T1027.002 Software Packing | Packed_UPX_Sections, Packed_Themida_EP, Packed_VMProtect |
| Defense Evasion | T1218 LOLBIN Abuse | Behavior_LOLBIN_Abuse |
| Defense Evasion | T1574.002 DLL Sideloading | Behavior_DLLSideloading |
| Defense Evasion | T1562.001 Disable Security | Behavior_DisableSecurity |
| Credential Access | T1003 OS Credential Dumping | Behavior_CredentialDumping |
| Credential Access | T1056.001 Keylogging | Behavior_Keylogger |
| Discovery | T1082 System Info | AntiAnalysis_SandboxArtifacts |
| Lateral Movement | T1047 WMI | Behavior_LateralMovement_WMI |
| Lateral Movement | T1021.002 PsExec | Behavior_LateralMovement_PsExec |
| Collection | T1113 Screen Capture | Behavior_ScreenCapture |
| C2 | T1071.001 Web Protocols | C2_HttpBeacon, C2_WebSocket |
| C2 | T1071.004 DNS | C2_DNS_Tunnel |
| C2 | T1095 Non-App Protocol | C2_RawSocket |
| C2 | T1559 IPC | C2_NamedPipe |
| Exfiltration | T1041 Exfil Over C2 | Behavior_DataExfiltration |
| Impact | T1486 Data Encrypted for Impact | Behavior_Ransomware, Profile_Ransomware, Family_WannaCry, Family_Ryuk |
| Impact | T1490 Inhibit Recovery | Behavior_Ransomware |
| Anti-Analysis | T1497.001 VM/Sandbox | AntiAnalysis_VM_Detection, AntiAnalysis_SandboxArtifacts |
| Anti-Analysis | T1497.003 Timing Evasion | AntiAnalysis_TimingEvasion |
| Anti-Analysis | T1622 Debugger Evasion | AntiAnalysis_HardwareBreakpoint, AntiAnalysis_AntiDebug_Advanced |
| Process Injection | T1055 Process Injection | Behavior_ProcessInjection |
| Process Injection | T1055.012 Process Hollowing | Behavior_Hollowing |

## Pipeline Integration

### Scanner Flow

```
Sample uploaded
    → yara_scanner.run_yara_scan()
        → scan_with_yara_python()  (primary)
        → scan_with_yara_cli()     (fallback)
    → Results feed into:
        ├── packer_analyzer.analyze_packed_binary()
        ├── llm.generate_full_report()
        ├── chat._build_context_string()
        └── report builder
```

### Auto-Generated Rules (yara_gen.py)

After Ghidra analysis, `yara_gen.py` generates per-sample YARA rules from function names, API imports, and behavior patterns. These go to `output/generated_yara/`.

Key improvements in v2:
- **Fixed `$func_*` bug**: String IDs now use `$func_{safe_id}` prefix, matching the `3 of ($func_*)` condition
- **Added `severity` metadata** to behavior rules
- **Added `filesize < 5MB` limit** to family and API signature rules
- **Added `import "math"` header** for packing rules
- **Better string escaping** in behavior rules
- **Filters out generic names** (starting with `<`, `_`, `std`, `<Crt`)

### Adding New Imphashes

When a new malware sample is confirmed, add its imphash to the `Known_Malware_Imphash` rule:

```bash
source amip_env/bin/activate
python3 -c "import pefile; pe=pefile.PE('confirmed_sample.exe'); print(pe.get_imphash())"
```

Then add the hash as a new `or` clause in the condition.

## Best Practices

1. **Start with `uint16(0) == 0x5A4D`** for PE files to avoid scanning non-executables
2. **Use `wide ascii`** for Windows malware (both UTF-16LE and ASCII matching)
3. **Prefer `fullword`** to reduce false positives on short strings
4. **Use `nocase` sparingly** - it slows scanning significantly
5. **Group related strings with wildcards**: `$s*` or `$xfs_*`
6. **Set `filesize` limits** to avoid scanning huge files
7. **Use PE module** for more precise API detection than string matching
8. **Add metadata** for every rule: author, description, severity, mitre
9. **Tag rules** with category and behavior type (no periods in tags!)
10. **Test against benign samples** to reduce false positives before deployment
11. **Use entropy checks** (`math.entropy`) to detect packed sections
12. **Chain APIs logically**: VirtualAlloc + WriteProcessMemory + CreateRemoteThread = Process Injection
13. **Use `pe` module for packer detection** - section names and entry point analysis are more reliable than entropy alone
14. **Write tight family rules** with hex patterns and `fullword` - generic strings cause false positives
15. **Tags cannot contain periods** - use `T1055_012` not `T1055.012`; put MITRE IDs in `mitre` metadata instead

Section 1: "Trusted YARA Rule Sources"
## Trusted YARA Rule Sources

The pipeline can augment its 55 built-in rules with community rules from 5 trusted sources via the **YARA Rule Fetcher** (`amip/analyzers/yara_rule_fetcher.py`).

| Source | URL | Description | Rules |
|---|---|---|---|
| **YARA Official** | virustotal.github.io/yara | Engine source & docs — no rules | — |
| **Yara-Rules/rules** | github.com/Yara-Rules/rules | Community repo: anti-debug, exploit kits, maldocs, malware, packers, webshells | ~8,000+ |
| **Neo23x0/signature-base** | github.com/Neo23x0/signature-base | Florian Roth's APT & malware detection rules | ~2,000+ |
| **YARA Forge** | yarahq.github.io | Curated packages from Elastic, ESET, FireEye, Malpedia, McAfee, Volexity, JPCERTCC | ~7,000+ (Core) |
| **ReversingLabs** | github.com/reversinglabs/reversinglabs-yara-rules | 100+ rules tested against 422B+ samples, zero false positives | ~100+ |
Section 2: "Rule Fetcher Usage"
## Rule Fetcher Usage

The YARA Rule Fetcher downloads community rules from the trusted sources into `yara_rules/community/<source_name>/`.

### Commands

```bash
# Download/update all community rules
python -m amip.analyzers.yara_rule_fetcher --update

# Update only specific sources
python -m amip.analyzers.yara_rule_fetcher --update --source signature-base

# Validate syntax of all community rules
python -m amip.analyzers.yara_rule_fetcher --validate

# Deduplicate rules across sources (keeps first match)
python -m amip.analyzers.yara_rule_fetcher --dedup

# List installed sources with rule counts
python -m amip.analyzers.yara_rule_fetcher --list

# Full maintenance run
python -m amip.analyzers.yara_rule_fetcher --update --validate --dedup
How It Integrates
Community rules are loaded alongside the built-in 55 rules during run_yara_scan(). The scanner automatically discovers all .yar files in yara_rules/ and yara_rules/community/*/. Controlled by ENABLE_COMMUNITY_RULES = True in amip/config.py.
Priority for Unknown Data
1. YARA Forge Core — broad behavioral coverage, low false positives
2. Neo23x0 gen_\* — generic threat hunting patterns
3. Yara-Rules capabilities/ — capability detection (network, crypto, injection)
4. Yara-Rules antidebug_antivm/ — anti-analysis detection (strong signal for unknowns)
5. Yara-Rules packers/ — packer identification
6. ReversingLabs — zero-FP confirmation of findings
