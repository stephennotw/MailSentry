rule Phishing_HTML_Form
{
    meta:
        description = "Detects HTML files with login form indicators"
        author = "MailSentry"
        severity = "medium"

    strings:
        $form = "<form" ascii nocase
        $password = "type=\"password\"" ascii nocase
        $password2 = "type='password'" ascii nocase
        $submit = "submit" ascii nocase
        $login = "login" ascii nocase
        $signin = "sign in" ascii nocase

    condition:
        $form and ($password or $password2) and $submit and ($login or $signin)
}

rule Suspicious_VBA_Macro
{
    meta:
        description = "Detects files with suspicious VBA macro indicators"
        author = "MailSentry"
        severity = "high"

    strings:
        $vba1 = "AutoOpen" ascii nocase
        $vba2 = "Auto_Open" ascii nocase
        $vba3 = "Document_Open" ascii nocase
        $vba4 = "Workbook_Open" ascii nocase
        $shell = "Shell" ascii
        $wscript = "WScript.Shell" ascii nocase
        $powershell = "powershell" ascii nocase
        $download = "URLDownloadToFile" ascii nocase
        $exec = "CreateObject" ascii nocase

    condition:
        any of ($vba*) and (any of ($shell, $wscript, $powershell, $download, $exec))
}

rule Executable_In_Archive
{
    meta:
        description = "Detects PE executables that may be disguised"
        author = "MailSentry"
        severity = "high"

    strings:
        $mz = "MZ"
        $pe = "PE\x00\x00"

    condition:
        $mz at 0 and $pe
}

rule Suspicious_JavaScript
{
    meta:
        description = "Detects JavaScript with potentially malicious patterns"
        author = "MailSentry"
        severity = "medium"

    strings:
        $eval = "eval(" ascii nocase
        $unescape = "unescape(" ascii nocase
        $fromcharcode = "fromCharCode" ascii nocase
        $activex = "ActiveXObject" ascii nocase
        $wsh = "WScript" ascii nocase
        $base64 = "atob(" ascii nocase

    condition:
        2 of them
}

rule Phishing_PDF
{
    meta:
        description = "Detects PDFs with embedded JavaScript or suspicious URIs"
        author = "MailSentry"
        severity = "medium"

    strings:
        $pdf = "%PDF" ascii
        $js = "/JavaScript" ascii nocase
        $action = "/OpenAction" ascii nocase
        $uri = "/URI" ascii nocase
        $launch = "/Launch" ascii nocase

    condition:
        $pdf at 0 and ($js or $launch or ($action and $uri))
}
