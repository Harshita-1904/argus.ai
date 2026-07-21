rule Backdoor_Win32_Tyupkin_h_exe_ViR_Family : Malware Family
{
    meta:
        author = "AMIP Pipeline Auto-Generated"
        description = "Detects Backdoor.Win32.Tyupkin.h.exe.ViR malware family based on function name signatures"
        severity = "high"
        
    strings:
        $func_GenerateSixDigitNumberVector = "GenerateSixDigitNumberVector" wide ascii
        $func_RegenerateSixDigitNumberVector = "RegenerateSixDigitNumberVector" wide ascii
        $func_EnableConnection = "EnableConnection" wide ascii
        $func__Form1 = "~Form1" wide ascii
        $func_InitializeComponent = "InitializeComponent" wide ascii
        $func_prepareXFSManagerAndOpenServiceProviders = "prepareXFSManagerAndOpenServiceProviders" wide ascii
        $func_isPINPadBusy = "isPINPadBusy" wide ascii
        $func_Form1_Shown = "Form1_Shown" wide ascii
        $func_executeOpen = "executeOpen" wide ascii
        $func_executeStartUp = "executeStartUp" wide ascii
        $func_ClearAllCassettesInfo = "ClearAllCassettesInfo" wide ascii
        $func_DrawCasseteInfo = "DrawCasseteInfo" wide ascii
        $func_waitForMasterKey = "waitForMasterKey" wide ascii
        $func_getMasterKeyMask = "getMasterKeyMask" wide ascii
        $func_OnClosed = "OnClosed" wide ascii
        $func_WndProc = "WndProc" wide ascii
        $func_GetEPPState = "GetEPPState" wide ascii
        $func_TimeInterval = "TimeInterval" wide ascii
        $func_isTimeIntervalCorrect = "isTimeIntervalCorrect" wide ascii
        $func_checkAppForFirstLaunch = "checkAppForFirstLaunch" wide ascii
        
    condition:
        uint16(0) == 0x5A4D and
        (3 of ($func_*))
}

rule Backdoor_Win32_Tyupkin_h_exe_ViR_registry_persistence : Behavior Registry Persistence
{
    meta:
        author = "AMIP Pipeline Auto-Generated"
        description = "Detects Registry-based persistence"
        
    strings:
        $RegSetValueEx = "RegSetValueEx" wide ascii
        $RegOpenKeyEx = "RegOpenKeyEx" wide ascii
        
    condition:
        uint16(0) == 0x5A4D and
        1 of ($RegSetValueEx, $RegOpenKeyEx)
}

rule Backdoor_Win32_Tyupkin_h_exe_ViR_privilege_escalation : Behavior Privilege Escalation
{
    meta:
        author = "AMIP Pipeline Auto-Generated"
        description = "Detects Privilege escalation via token manipulation"
        
    strings:
        $AdjustTokenPrivileges = "AdjustTokenPrivileges" wide ascii
        $OpenProcessToken = "OpenProcessToken" wide ascii
        $LookupPrivilegeValue = "LookupPrivilegeValue" wide ascii
        
    condition:
        uint16(0) == 0x5A4D and
        2 of ($AdjustTokenPrivileges, $OpenProcessToken, $LookupPrivilegeValue)
}

rule Backdoor_Win32_Tyupkin_h_exe_ViR_atm_control : Behavior Atm Control
{
    meta:
        author = "AMIP Pipeline Auto-Generated"
        description = "Detects ATM XFS middleware control"
        
    strings:
        $WFSStartUp = "WFSStartUp" wide ascii
        $WFSOpen = "WFSOpen" wide ascii
        $WFSExecute = "WFSExecute" wide ascii
        $WFSGetInfo = "WFSGetInfo" wide ascii
        $WFSClose = "WFSClose" wide ascii
        
    condition:
        uint16(0) == 0x5A4D and
        2 of ($WFSStartUp, $WFSOpen, $WFSExecute, $WFSGetInfo, $WFSClose)
}

rule Backdoor_Win32_Tyupkin_h_exe_ViR_anti_forensic : Behavior Anti Forensic
{
    meta:
        author = "AMIP Pipeline Auto-Generated"
        description = "Detects Anti-forensic file operations"
        
    strings:
        $SetFileAttributes = "SetFileAttributes" wide ascii
        $DeleteFile = "DeleteFile" wide ascii
        
    condition:
        uint16(0) == 0x5A4D and
        1 of ($SetFileAttributes, $DeleteFile)
}

rule Backdoor_Win32_Tyupkin_h_exe_ViR_dynamic_resolution : Behavior Dynamic Resolution
{
    meta:
        author = "AMIP Pipeline Auto-Generated"
        description = "Detects Dynamic API resolution (evasion)"
        
    strings:
        $LoadLibrary = "LoadLibrary" wide ascii
        $GetProcAddress = "GetProcAddress" wide ascii
        
    condition:
        uint16(0) == 0x5A4D and
        2 of ($LoadLibrary, $GetProcAddress)
}

rule Backdoor_Win32_Tyupkin_h_exe_ViR_API_Signature : Malware Signature
{
    meta:
        author = "AMIP Pipeline Auto-Generated"
        description = "Detects Backdoor.Win32.Tyupkin.h.exe.ViR via API import signature (29 APIs)"
        
    strings:
        $AdjustTokenPrivileges = "AdjustTokenPrivileges" wide ascii
        $CoCreateInstance = "CoCreateInstance" wide ascii
        $CoInitialize = "CoInitialize" wide ascii
        $DeleteFile = "DeleteFile" wide ascii
        $ExitWindowsEx = "ExitWindowsEx" wide ascii
        $GetProcAddress = "GetProcAddress" wide ascii
        $LoadLibrary = "LoadLibrary" wide ascii
        $LookupPrivilegeValue = "LookupPrivilegeValue" wide ascii
        $OpenProcess = "OpenProcess" wide ascii
        $OpenProcessToken = "OpenProcessToken" wide ascii
        $RegCloseKey = "RegCloseKey" wide ascii
        $RegDeleteValue = "RegDeleteValue" wide ascii
        $RegOpenKeyEx = "RegOpenKeyEx" wide ascii
        $RegSetValueEx = "RegSetValueEx" wide ascii
        $Remove = "Remove" wide ascii
        $SHGetFolderPath = "SHGetFolderPath" wide ascii
        $SetFileAttributes = "SetFileAttributes" wide ascii
        $ShellExecute = "ShellExecute" wide ascii
        $Sleep = "Sleep" wide ascii
        $WFSCleanUp = "WFSCleanUp" wide ascii
        $WFSClose = "WFSClose" wide ascii
        $WFSExecute = "WFSExecute" wide ascii
        $WFSFreeResult = "WFSFreeResult" wide ascii
        $WFSGetInfo = "WFSGetInfo" wide ascii
        $WFSIsBlocking = "WFSIsBlocking" wide ascii
        $WFSOpen = "WFSOpen" wide ascii
        $WFSStartUp = "WFSStartUp" wide ascii
        $_beginthreadex = "_beginthreadex" wide ascii
        $remove = "remove" wide ascii
        
    condition:
        uint16(0) == 0x5A4D and
        9 of ($AdjustTokenPrivileges, $CoCreateInstance, $CoInitialize, $DeleteFile, $ExitWindowsEx, $GetProcAddress, $LoadLibrary, $LookupPrivilegeValue, $OpenProcess, $OpenProcessToken, $RegCloseKey, $RegDeleteValue, $RegOpenKeyEx, $RegSetValueEx, $Remove, $SHGetFolderPath, $SetFileAttributes, $ShellExecute, $Sleep, $WFSCleanUp, $WFSClose, $WFSExecute, $WFSFreeResult, $WFSGetInfo, $WFSIsBlocking, $WFSOpen, $WFSStartUp, $_beginthreadex, $remove)
}

// No packing detected for Backdoor_Win32_Tyupkin_h_exe_ViR