/*
  Sample YARA rules bundled with Unified Evidence Analyzer.
  Add your own .yar files to a folder and pick it in Evidence > YARA scan.
*/

rule Rclone_Binary
{
    meta:
        description = "rclone cloud sync tool (often used for exfiltration)"
        attack = "T1567.002"
    strings:
        $a = "rclone" ascii wide nocase
        $b = "github.com/rclone/rclone" ascii
    condition:
        $b or #a > 5
}

rule Mimikatz_Strings
{
    meta:
        description = "Mimikatz credential dumping tool"
        attack = "T1003.001"
    strings:
        $a = "sekurlsa::logonpasswords" ascii wide nocase
        $b = "gentilkiwi" ascii wide nocase
        $c = "mimikatz" ascii wide nocase
    condition:
        2 of them
}

rule SDelete_Secure_Delete
{
    meta:
        description = "Sysinternals SDelete secure deletion tool"
        attack = "T1070.004"
    strings:
        $a = "SDelete" ascii wide
        $b = "Sysinternals" ascii wide
    condition:
        all of them
}

rule Archive_With_Finance_Data
{
    meta:
        description = "ZIP/7z archive whose file list mentions finance or payroll files"
        attack = "T1560.001"
    strings:
        $zip = { 50 4B 03 04 }
        $7z = { 37 7A BC AF 27 1C }
        $n1 = "finance" ascii nocase
        $n2 = "payroll" ascii nocase
    condition:
        ($zip at 0 or $7z at 0) and any of ($n*)
}