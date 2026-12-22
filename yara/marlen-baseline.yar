/*
    MARLEN baseline YARA rules.

    Purpose: small, reviewable rules that run against unpacked content inside
    REMnux together with the pinned community rule sets. They are similarity
    indicators only: a match is not attribution, a malware family name, or proof
    of execution. Every rule is deliberately narrow to keep false positives low
    and records author, date, reference and its limitations.

    License: same as the MARLEN project.
*/

import "pe"

rule MARLEN_PowerShell_Download_Cradle
{
    meta:
        author = "MARLEN project"
        date = "2026-12-22"
        description = "PowerShell text that downloads and executes remote content"
        reference = "https://attack.mitre.org/techniques/T1059/001/"
        limitation = "Text-only heuristic; does not prove execution or a specific family"
    strings:
        $a1 = "DownloadString" ascii wide nocase
        $a2 = "DownloadFile" ascii wide nocase
        $a3 = "Invoke-WebRequest" ascii wide nocase
        $a4 = "Invoke-RestMethod" ascii wide nocase
        $a5 = "FromBase64String" ascii wide nocase
        $a6 = "-WindowStyle Hidden" ascii wide nocase
        $a7 = "-ExecutionPolicy Bypass" ascii wide nocase
        $a8 = "Start-BitsTransfer" ascii wide nocase
    condition:
        uint16(0) != 0x5A4D and filesize < 8MB and 2 of them
}

rule MARLEN_PowerShell_EncodedCommand
{
    meta:
        author = "MARLEN project"
        date = "2026-12-22"
        description = "Base64-encoded PowerShell command line (EncodedCommand/-enc)"
        reference = "https://attack.mitre.org/techniques/T1059/001/"
        limitation = "Encoding is common in administration scripts; decode the payload before judging intent"
    strings:
        $enc = /-[eE](nc|ncodedcommand)?[ \t]+[A-Za-z0-9+\/]{60,}={0,2}/ ascii wide
    condition:
        uint16(0) != 0x5A4D and filesize < 4MB and #enc > 0
}

rule MARLEN_Office_Macro_AutoExec
{
    meta:
        author = "MARLEN project"
        date = "2026-12-22"
        description = "OLE document with an auto-executing macro entry point and shell primitives"
        reference = "https://attack.mitre.org/techniques/T1204/002/"
        limitation = "Legitimate documents also use VBA; the rule flags the auto-execution pattern only"
    strings:
        $ole = { D0 CF 11 E0 A1 B1 1A E1 }
        $a1 = "AutoOpen" ascii wide
        $a2 = "Document_Open" ascii wide
        $a3 = "Workbook_Open" ascii wide
        $a4 = "Auto_Open" ascii wide
        $a5 = "CreateObject" ascii wide nocase
        $a6 = "WScript.Shell" ascii wide nocase
    condition:
        $ole at 0 and 2 of ($a*) and filesize < 64MB
}

rule MARLEN_Script_LOLBin_Remote_Execution
{
    meta:
        author = "MARLEN project"
        date = "2026-12-22"
        description = "Script or shortcut text that launches a signed binary to fetch remote content"
        reference = "https://attack.mitre.org/techniques/T1218/"
        limitation = "Requires corroboration: the same strings appear in software installers"
    strings:
        $a1 = "mshta http" ascii wide nocase
        $a2 = "mshta.exe http" ascii wide nocase
        $a3 = "regsvr32 /s /u /i:" ascii wide nocase
        $a4 = "rundll32 javascript:" ascii wide nocase
        $a5 = "certutil -urlcache" ascii wide nocase
        $a6 = "certutil.exe -urlcache" ascii wide nocase
        $a7 = "bitsadmin /transfer" ascii wide nocase
    condition:
        uint16(0) != 0x5A4D and filesize < 4MB and any of them
}

rule MARLEN_Defense_Evasion_Defender_Tamper
{
    meta:
        author = "MARLEN project"
        date = "2026-12-22"
        description = "PowerShell text that tampers with Microsoft Defender or AMSI"
        reference = "https://attack.mitre.org/techniques/T1562/001/"
        limitation = "Administrative hardening scripts can contain the same cmdlets"
    strings:
        $a1 = "Set-MpPreference" ascii wide nocase
        $a2 = "Add-MpPreference" ascii wide nocase
        $a3 = "DisableRealtimeMonitoring" ascii wide nocase
        $a4 = "DisableScriptScanning" ascii wide nocase
        $a5 = "amsiInitFailed" ascii wide nocase
        $a6 = "AmsiScanBuffer" ascii wide nocase
    condition:
        uint16(0) != 0x5A4D and filesize < 4MB and 2 of them
}

rule MARLEN_Ransomware_Note_Text
{
    meta:
        author = "MARLEN project"
        date = "2026-12-22"
        description = "Text note with a combination of extortion and payment language"
        reference = "https://attack.mitre.org/techniques/T1486/"
        limitation = "Only a note-like text file; encryption behavior must be proven from code or dynamic evidence"
    strings:
        $a1 = "your files have been encrypted" ascii wide nocase
        $a2 = "your files are encrypted" ascii wide nocase
        $a3 = "recover your files" ascii wide nocase
        $a4 = "decrypt your files" ascii wide nocase
        $a5 = "bitcoin" ascii wide nocase
        $a6 = ".onion" ascii wide nocase
    condition:
        uint16(0) != 0x5A4D and filesize < 2MB and 3 of them
}

rule MARLEN_UPX_Packed_PE
{
    meta:
        author = "MARLEN project"
        date = "2026-12-22"
        description = "PE image with the UPX section layout"
        reference = "https://attack.mitre.org/techniques/T1027/002/"
        limitation = "UPX is also used by legitimate software; unpacking is required before analysis"
    condition:
        pe.is_pe and pe.number_of_sections >= 2 and
        (pe.sections[0].name == ".UPX0" or pe.sections[0].name == "UPX0")
}

rule MARLEN_Script_Embedded_PE_Header
{
    meta:
        author = "MARLEN project"
        date = "2026-12-22"
        description = "Script or text that embeds a full PE header after the first bytes"
        reference = "https://attack.mitre.org/techniques/T1027/009/"
        limitation = "Embedded executables are common in droppers but also in self-extracting installers"
    strings:
        $mz = { 4D 5A }
        $pe = { 50 45 00 00 }
    condition:
        uint16(0) != 0x5A4D and filesize < 16MB and
        for any i in (1..#mz) : ( @mz[i] > 0x40 and $pe in ( @mz[i] .. @mz[i] + 0x400 ) )
}
