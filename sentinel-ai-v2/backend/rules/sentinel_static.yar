rule EICAR_Test_File
{
    meta:
        description = "Standard antivirus test string"
        severity = "malware"
    strings:
        $eicar = "EICAR-STANDARD-ANTIVIRUS-TEST-FILE"
    condition:
        $eicar
}

rule Suspicious_PowerShell_Downloader
{
    meta:
        description = "PowerShell downloader or encoded execution pattern"
        severity = "suspicious"
    strings:
        $ps1 = "powershell" nocase
        $enc = "-enc" nocase
        $iex = "Invoke-Expression" nocase
        $iwr = "Invoke-WebRequest" nocase
        $download = "DownloadString" nocase
    condition:
        $ps1 and (($enc and $iex) or $iwr or $download)
}

rule Suspicious_Windows_Persistence
{
    meta:
        description = "Windows autorun or scheduled task persistence"
        severity = "suspicious"
    strings:
        $runkey = "\\Software\\Microsoft\\Windows\\CurrentVersion\\Run" nocase
        $schtasks = "schtasks" nocase
        $service = "New-Service" nocase
        $sc = "sc create" nocase
    condition:
        any of them
}

rule Android_SMS_or_Accessibility_Abuse
{
    meta:
        description = "APK requests SMS/accessibility/device-admin behaviors"
        severity = "suspicious"
    strings:
        $sms1 = "android.permission.READ_SMS"
        $sms2 = "android.permission.SEND_SMS"
        $access = "android.permission.BIND_ACCESSIBILITY_SERVICE"
        $admin = "DeviceAdminReceiver"
        $sm = "SmsManager"
    condition:
        2 of them
}
