rule Course_Teaching_Sample
{
    meta:
        description = "Contains the COMP H2702 synthetic teaching-sample marker"
        severity = "INFO"
    strings:
        $text_marker = "COMP H2702 sample file" nocase
        $binary_marker = "COMP-H2702-BENIGN-BINARY"
    condition:
        $text_marker or $binary_marker
}

rule Baseline_Text_Template
{
    meta:
        description = "Same text template as the known baseline file - possibly a modified copy"
        severity = "LOW"
    strings:
        $title = "COMP H2702 sample file A"
        $status = "Status: baseline"
    condition:
        $title and $status
}

rule Script_Download_Keywords
{
    meta:
        description = "PowerShell together with download or execute keywords"
        severity = "HIGH"
    strings:
        $powershell = "powershell" nocase
        $download_string = "DownloadString" nocase
        $web_request = "Invoke-WebRequest" nocase
        $expression = "Invoke-Expression" nocase
    condition:
        $powershell and ($download_string or $web_request or $expression)
}

rule Executable_Header
{
    meta:
        description = "Data starts with an MZ header (Windows executable format)"
        severity = "MEDIUM"
    condition:
        uint16(0) == 0x5A4D
}
