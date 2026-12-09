# ==============================================================================
# windows.ps1 - CyberPatriot Modular Windows Hardening & Audit Toolkit
# Supported: Windows 10, Windows 11, Windows Server 2019 / 2022 / 2025
# ==============================================================================
# SAFETY FIRST:
#   1. Read the Competition README completely before running any module.
#   2. Answer ALL Forensics Questions BEFORE deleting files, users, or logs.
#   3. Run Module 1 (Backup & Audit) first and review C:\windows_audit_report.txt.
# ==============================================================================

$ErrorActionPreference = "Continue"

# --- Require Administrator ---
$currentPrincipal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $currentPrincipal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Host "ERROR: Run this script in an Administrator PowerShell window." -ForegroundColor Red
    exit 1
}

# --- Global Variables ---
$Timestamp   = Get-Date -Format "yyyyMMdd_HHmmss"
$BackupDir   = "C:\windows_backup_$Timestamp"
$AuditLog    = "C:\windows_audit_report.txt"
$ActionLog   = "C:\windows_actions_$Timestamp.log"
$CurrentUser = $env:USERNAME

function Write-Log {
    param(
        [string]$Message,
        [ValidateSet("INFO","OK","WARN","ERR")]
        [string]$Level = "INFO"
    )
    $color = switch ($Level) {
        "INFO" { "Cyan" }
        "OK"   { "Green" }
        "WARN" { "Yellow" }
        "ERR"  { "Red" }
    }
    $line = "[{0}] [{1}] {2}" -f (Get-Date -Format "HH:mm:ss"), $Level, $Message
    Write-Host $line -ForegroundColor $color
    Add-Content -Path $ActionLog -Value $line
}

function Confirm-Action {
    param([string]$Prompt = "Proceed?")
    $reply = Read-Host "$Prompt [y/N]"
    return ($reply -match '^[Yy]$')
}

function Ensure-BackupDir {
    if (-not (Test-Path $BackupDir)) {
        New-Item -Path $BackupDir -ItemType Directory -Force | Out-Null
    }
}

function Set-RegValue {
    param(
        [string]$Path,
        [string]$Name,
        $Value,
        [string]$Type = "DWord"
    )
    try {
        if (-not (Test-Path $Path)) {
            New-Item -Path $Path -Force | Out-Null
        }
        New-ItemProperty -Path $Path -Name $Name -Value $Value -PropertyType $Type -Force | Out-Null
    } catch {
        Write-Log "Failed to set $Path\$Name : $($_.Exception.Message)" "ERR"
    }
}

# ==============================================================================
# MODULE 1: Backups & Deep Non-Destructive System Audit
# ==============================================================================
function Mod-BackupAndAudit {
    Write-Log "Creating policy and configuration backups in $BackupDir..." "INFO"
    Ensure-BackupDir

    secedit /export /cfg "$BackupDir\secpol_backup.inf" /quiet
    auditpol /backup /file:"$BackupDir\auditpol_backup.csv" | Out-Null
    netsh advfirewall export "$BackupDir\firewall_backup.wfw" | Out-Null
    Copy-Item "C:\Windows\System32\drivers\etc\hosts" "$BackupDir\hosts.bak" -ErrorAction SilentlyContinue
    Write-Log "Backups saved to $BackupDir" "OK"

    Write-Log "Generating full system audit report at $AuditLog..." "INFO"
    $report = New-Object System.Text.StringBuilder
    function Add-Section($title, $content) {
        [void]$report.AppendLine("`r`n--- $title ---")
        if ($content) {
            [void]$report.AppendLine(($content | Out-String).TrimEnd())
        } else {
            [void]$report.AppendLine("(None)")
        }
    }

    [void]$report.AppendLine("========================================================")
    [void]$report.AppendLine(" WINDOWS SYSTEM AUDIT REPORT - $(Get-Date)")
    [void]$report.AppendLine("========================================================")

    Add-Section "[1] OS & SYSTEM INFO" (Get-CimInstance Win32_OperatingSystem | Select-Object Caption, Version, BuildNumber, LastBootUpTime)

    Add-Section "[2] LOCAL USERS" (Get-LocalUser | Select-Object Name, Enabled, PasswordRequired, PasswordExpires, UserMayChangePassword, LastLogon | Format-Table -AutoSize)

    $privGroups = @("Administrators", "Remote Desktop Users", "Backup Operators", "Power Users", "Guests")
    $groupLines = foreach ($g in $privGroups) {
        try {
            $members = (Get-LocalGroupMember -Group $g -ErrorAction Stop | Select-Object -ExpandProperty Name) -join ", "
            "$g : $members"
        } catch {
            "$g : (group not found or error reading)"
        }
    }
    Add-Section "[3] PRIVILEGED GROUP MEMBERS" $groupLines

    Add-Section "[4] SMB FILE SHARES" (Get-SmbShare | Select-Object Name, Path, Description | Format-Table -AutoSize)

    $listening = Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | ForEach-Object {
        $proc = Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue
        [PSCustomObject]@{
            LocalAddress = $_.LocalAddress
            LocalPort    = $_.LocalPort
            PID          = $_.OwningProcess
            Process      = if ($proc) { $proc.ProcessName } else { "Unknown" }
        }
    } | Sort-Object LocalPort | Format-Table -AutoSize
    Add-Section "[5] LISTENING TCP PORTS & PROCESSES" $listening

    $nonMsTasks = Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object { $_.TaskPath -notlike "\Microsoft\*" -and $_.State -ne "Disabled" } |
        Select-Object TaskName, TaskPath, State, @{N="Execute";E={($_.Actions | ForEach-Object { "$($_.Execute) $($_.Arguments)" }) -join "; "}} |
        Format-Table -AutoSize
    Add-Section "[6] NON-MICROSOFT ACTIVE SCHEDULED TASKS" $nonMsTasks

    $runKeys = @(
        "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
        "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
        "HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
        "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
        "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce"
    )
    $startupItems = foreach ($rk in $runKeys) {
        if (Test-Path $rk) {
            $props = Get-ItemProperty -Path $rk
            $props.PSObject.Properties | Where-Object { $_.Name -notmatch '^PS' } | ForEach-Object {
                [PSCustomObject]@{ Key = $rk; Name = $_.Name; Command = $_.Value }
            }
        }
    }
    Add-Section "[7] STARTUP REGISTRY RUN KEYS" ($startupItems | Format-Table -AutoSize)

    $regApps = @(
        "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*",
        "HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*",
        "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*"
    )
    $installedApps = Get-ItemProperty $regApps -ErrorAction SilentlyContinue |
        Where-Object { $_.DisplayName } |
        Select-Object DisplayName, DisplayVersion, Publisher |
        Sort-Object DisplayName -Unique | Format-Table -AutoSize
    Add-Section "[8] INSTALLED APPLICATIONS" $installedApps

    $features = Get-WindowsOptionalFeature -Online -ErrorAction SilentlyContinue |
        Where-Object { $_.State -eq "Enabled" -and $_.FeatureName -match "SMB1|Telnet|TFTP|IIS|SimpleTCP|SNMP|FTP" } |
        Select-Object FeatureName, State | Format-Table -AutoSize
    Add-Section "[9] SENSITIVE ENABLED WINDOWS FEATURES" $features

    $mediaExts = @("*.mp3","*.mp4","*.wav","*.flac","*.avi","*.mkv","*.mov","*.ogg","*.m4a","*.wmv","*.torrent","*.pcap","*.pcapng")
    $mediaFound = Get-ChildItem -Path "C:\Users" -Include $mediaExts -Recurse -File -ErrorAction SilentlyContinue | Select-Object -ExpandProperty FullName
    Add-Section "[10] MEDIA / TORRENT / PCAP FILES IN C:\Users" $mediaFound

    $hostsEntries = Get-Content "C:\Windows\System32\drivers\etc\hosts" -ErrorAction SilentlyContinue | Where-Object { $_ -notmatch '^\s*#' -and $_.Trim() -ne "" }
    Add-Section "[11] NON-COMMENT /etc/hosts ENTRIES" $hostsEntries

    try {
        $mp = Get-MpPreference -ErrorAction Stop
        $defInfo = @(
            "DisableRealtimeMonitoring : $($mp.DisableRealtimeMonitoring)",
            "ExclusionPath             : $($mp.ExclusionPath -join ', ')",
            "ExclusionProcess          : $($mp.ExclusionProcess -join ', ')",
            "ExclusionExtension        : $($mp.ExclusionExtension -join ', ')"
        )
        Add-Section "[12] WINDOWS DEFENDER STATUS & EXCLUSIONS (CHECK CAREFULLY!)" $defInfo
    } catch {
        Add-Section "[12] WINDOWS DEFENDER STATUS" "Could not query Get-MpPreference."
    }

    Set-Content -Path $AuditLog -Value $report.ToString() -Encoding UTF8
    Write-Log "Audit report written to $AuditLog" "OK"
    Write-Log "Review $AuditLog (e.g., 'notepad $AuditLog') BEFORE deleting users, files, or apps!" "WARN"
}

# ==============================================================================
# MODULE 2: Windows Update & Automatic Security Updates
# ==============================================================================
function Mod-WindowsUpdate {
    Write-Log "Enabling Windows Update services and Automatic Update policies..." "INFO"

    foreach ($svc in @("wuauserv", "bits", "UsoSvc", "TrustedInstaller")) {
        $s = Get-Service -Name $svc -ErrorAction SilentlyContinue
        if ($s) {
            Set-Service -Name $svc -StartupType Automatic -ErrorAction SilentlyContinue
            Start-Service -Name $svc -ErrorAction SilentlyContinue
            Write-Log "Ensured service '$svc' is running." "OK"
        }
    }

    $auPath = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU"
    Set-RegValue -Path $auPath -Name "NoAutoUpdate" -Value 0
    Set-RegValue -Path $auPath -Name "AUOptions" -Value 4
    Set-RegValue -Path $auPath -Name "ScheduledInstallDay" -Value 0
    Set-RegValue -Path $auPath -Name "ScheduledInstallTime" -Value 3
    Set-RegValue -Path $auPath -Name "AutoInstallMinorUpdates" -Value 1

    # Remove policies that might block Windows Update
    $wuPath = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate"
    Remove-ItemProperty -Path $wuPath -Name "DisableWindowsUpdateAccess" -ErrorAction SilentlyContinue
    Remove-ItemProperty -Path $wuPath -Name "DoNotConnectToWindowsUpdateInternetLocations" -ErrorAction SilentlyContinue

    Write-Log "Automatic Windows Updates configured." "OK"
    if (Confirm-Action "Trigger Windows Update scan and open Windows Update settings?") {
        try { Start-Process "UsoClient.exe" -ArgumentList "StartInteractiveScan" -ErrorAction SilentlyContinue } catch {}
        Start-Process "ms-settings:windowsupdate" -ErrorAction SilentlyContinue
    }
}

# ==============================================================================
# MODULE 3: Windows Defender Firewall
# ==============================================================================
function Mod-Firewall {
    Write-Log "Enabling and hardening Windows Defender Firewall (Domain, Private, Public)..." "INFO"

    Set-Service -Name "mpssvc" -StartupType Automatic -ErrorAction SilentlyContinue
    Start-Service -Name "mpssvc" -ErrorAction SilentlyContinue

    Set-NetFirewallProfile -Profile Domain,Private,Public `
        -Enabled True `
        -DefaultInboundAction Block `
        -DefaultOutboundAction Allow `
        -AllowInboundRules True `
        -NotifyOnListen True `
        -LogBlocked True `
        -LogAllowed False `
        -LogMaxSizeKilobytes 16384

    Write-Log "All firewall profiles enabled (Default Inbound: Block, Outbound: Allow, Logging: On)." "OK"

    if (Confirm-Action "List currently enabled Inbound ALLOW firewall rules to inspect for backdoors?") {
        Get-NetFirewallRule -Direction Inbound -Enabled True -Action Allow |
            Select-Object DisplayName, Profile, Description |
            Sort-Object DisplayName | Format-Table -AutoSize
    }
}

# ==============================================================================
# MODULE 4: Interactive User & Group Manager + Password & Lockout Policies
# ==============================================================================
function Mod-UsersAndPasswords {
    while ($true) {
        Write-Host "`n--- User, Group & Password Policy Manager ---" -ForegroundColor Cyan
        Get-LocalUser | Select-Object Name, Enabled, PasswordExpires, LastLogon | Format-Table -AutoSize
        $admins = (Get-LocalGroupMember -Group "Administrators" -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Name) -join ", "
        Write-Host "Administrators: $admins" -ForegroundColor Yellow
        Write-Host ""
        Write-Host "  1) Apply Password & Account Lockout Policy (min 12, max 90, min 7, hist 5, complex, lockout 5/15m)"
        Write-Host "  2) Disable built-in Guest & Administrator accounts (safe check)"
        Write-Host "  3) Set strong uniform password & PasswordExpires=True for all enabled users EXCEPT current ($CurrentUser)"
        Write-Host "  4) Add a new authorized local user"
        Write-Host "  5) Delete an unauthorized local user (with profile backup option)"
        Write-Host "  6) Manage group membership (add/remove from Administrators or custom group)"
        Write-Host "  B) Back to Main Menu"
        $uchoice = (Read-Host "Select user action").ToUpper()

        switch ($uchoice) {
            "1" {
                Write-Log "Applying Password & Lockout policies via secedit and net accounts..." "INFO"
                $infPath = "$env:TEMP\cp_passpolicy.inf"
                @"
[Unicode]
Unicode=yes
[System Access]
MinimumPasswordAge = 7
MaximumPasswordAge = 90
MinimumPasswordLength = 12
PasswordComplexity = 1
PasswordHistorySize = 5
ClearTextPassword = 0
LockoutBadCount = 5
ResetLockoutCount = 15
LockoutDuration = 15
RequireLogonToChangePassword = 0
ForceLogoffWhenHourExpire = 1
LSAAnonymousNameLookup = 0
[Version]
signature="`$CHICAGO`$"
Revision=1
"@ | Out-File -FilePath $infPath -Encoding ASCII

                secedit /configure /db "$env:TEMP\cp_sec.sdb" /cfg $infPath /areas SECURITYPOLICY /quiet
                Remove-Item $infPath, "$env:TEMP\cp_sec.sdb" -Force -ErrorAction SilentlyContinue
                net accounts /minpwlen:12 /maxpwage:90 /minpwage:7 /uniquepw:5 /lockoutthreshold:5 /lockoutduration:15 /lockoutwindow:15 | Out-Null
                Write-Log "Password complexity, aging, history, and lockout policies applied." "OK"
            }
            "2" {
                try {
                    Disable-LocalUser -Name "Guest" -ErrorAction SilentlyContinue
                    Write-Log "Disabled built-in Guest account." "OK"
                } catch {}

                if ($CurrentUser -ne "Administrator") {
                    if (Confirm-Action "Disable built-in Administrator account? (Ensure another admin account is active!)") {
                        Disable-LocalUser -Name "Administrator" -ErrorAction SilentlyContinue
                        Write-Log "Disabled built-in Administrator account." "OK"
                    }
                } else {
                    Write-Log "Skipped disabling Administrator because you are currently logged in as Administrator." "WARN"
                }
            }
            "3" {
                $secPass = Read-Host "Enter strong password (min 12 chars, e.g. Cyb3rP@triot!2026)" -AsSecureString
                $bstr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($secPass)
                $plainLen = [System.Runtime.InteropServices.Marshal]::PtrToStringAuto($bstr).Length
                [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)

                if ($plainLen -lt 12) {
                    Write-Log "Password must be at least 12 characters. Skipped." "ERR"
                } else {
                    $skipUsers = @($CurrentUser, "Guest", "DefaultAccount", "WDAGUtilityAccount")
                    Get-LocalUser | Where-Object { $_.Enabled -and ($_.Name -notin $skipUsers) } | ForEach-Object {
                        try {
                            Set-LocalUser -Name $_.Name -Password $secPass -PasswordNeverExpires $false -UserMayChangePassword $true
                            Write-Log "Updated password and expiration for '$($_.Name)'." "OK"
                        } catch {
                            Write-Log "Failed updating '$($_.Name)': $($_.Exception.Message)" "ERR"
                        }
                    }
                }
            }
            "4" {
                $newUser = Read-Host "Username to create"
                if ($newUser) {
                    if (Get-LocalUser -Name $newUser -ErrorAction SilentlyContinue) {
                        Write-Log "User '$newUser' already exists." "WARN"
                    } else {
                        $pw = Read-Host "Password for $newUser" -AsSecureString
                        New-LocalUser -Name $newUser -Password $pw -PasswordNeverExpires:$false -AccountNeverExpires | Out-Null
                        Add-LocalGroupMember -Group "Users" -Member $newUser -ErrorAction SilentlyContinue
                        if (Confirm-Action "Add '$newUser' to Administrators group?") {
                            Add-LocalGroupMember -Group "Administrators" -Member $newUser
                        }
                        Write-Log "Created user '$newUser'." "OK"
                    }
                }
            }
            "5" {
                $delUser = Read-Host "Username to DELETE"
                $protected = @($CurrentUser, "Administrator", "Guest", "DefaultAccount", "WDAGUtilityAccount")
                if (-not $delUser -or ($delUser -in $protected)) {
                    Write-Log "Refusing to delete empty, built-in, or current user." "ERR"
                } elseif (Get-LocalUser -Name $delUser -ErrorAction SilentlyContinue) {
                    if (Confirm-Action "Backup C:\Users\$delUser to $BackupDir first? (Safe for forensics)") {
                        Ensure-BackupDir
                        if (Test-Path "C:\Users\$delUser") {
                            Copy-Item "C:\Users\$delUser" "$BackupDir\User_$delUser" -Recurse -Force -ErrorAction SilentlyContinue
                        }
                    }
                    if (Confirm-Action "Confirm permanent deletion of local user '$delUser'?") {
                        Remove-LocalUser -Name $delUser
                        Write-Log "Deleted local user '$delUser'." "OK"
                    }
                } else {
                    Write-Log "User '$delUser' not found." "ERR"
                }
            }
            "6" {
                $gUser = Read-Host "Username"
                $gName = Read-Host "Group name (e.g., Administrators, Remote Desktop Users)"
                $gAct  = (Read-Host "Action [add/remove]").ToLower()
                try {
                    if ($gAct -eq "add") {
                        if (-not (Get-LocalGroup -Name $gName -ErrorAction SilentlyContinue)) {
                            New-LocalGroup -Name $gName | Out-Null
                        }
                        Add-LocalGroupMember -Group $gName -Member $gUser -ErrorAction Stop
                        Write-Log "Added '$gUser' to '$gName'." "OK"
                    } elseif ($gAct -eq "remove") {
                        Remove-LocalGroupMember -Group $gName -Member $gUser -ErrorAction Stop
                        Write-Log "Removed '$gUser' from '$gName'." "OK"
                    } else {
                        Write-Log "Invalid action (use add or remove)." "WARN"
                    }
                } catch {
                    Write-Log "Group update failed: $($_.Exception.Message)" "ERR"
                }
            }
            "B" { return }
            default { Write-Log "Invalid selection." "WARN" }
        }
    }
}

# ==============================================================================
# MODULE 5: Advanced Audit Policy & Event Log Sizing
# ==============================================================================
function Mod-AuditPolicy {
    Write-Log "Configuring CIS-aligned Windows Advanced Audit Policies..." "INFO"

    # Force subcategory audit policy override
    Set-RegValue -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa" -Name "SCENoApplyLegacyAuditPolicy" -Value 1

    $subcategories = @(
        "Credential Validation",
        "Security Group Management",
        "User Account Management",
        "Computer Account Management",
        "Process Creation",
        "Account Lockout",
        "Logon",
        "Logoff",
        "Special Logon",
        "Other Logon/Logoff Events",
        "Audit Policy Change",
        "Authentication Policy Change",
        "MPSSVC Rule-Level Policy Change",
        "Sensitive Privilege Use",
        "Security State Change",
        "Security System Extension",
        "System Integrity",
        "Removable Storage"
    )

    foreach ($sub in $subcategories) {
        auditpol /set /subcategory:"$sub" /success:enable /failure:enable | Out-Null
    }

    # Include command-line arguments in Process Creation logs (Event ID 4688)
    Set-RegValue -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit" -Name "ProcessCreationIncludeCmdLine_Enabled" -Value 1

    # Increase Event Log sizes (Security: 192MB, System/App: 64MB)
    wevtutil sl Security /ms:201326592
    wevtutil sl System /ms:67108864
    wevtutil sl Application /ms:67108864

    Write-Log "Advanced Audit Policy, Process Command-Line auditing, and Event Log sizing applied." "OK"
}

# ==============================================================================
# MODULE 6: Local Security Options, UAC, LSA, SMB & PowerShell Hardening
# ==============================================================================
function Mod-SecurityOptions {
    Write-Log "Applying Local Security Options, UAC, LSA, and Network Hardening..." "INFO"

    # --- UAC Hardening ---
    $uac = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"
    Set-RegValue -Path $uac -Name "EnableLUA" -Value 1
    Set-RegValue -Path $uac -Name "ConsentPromptBehaviorAdmin" -Value 2
    Set-RegValue -Path $uac -Name "ConsentPromptBehaviorUser" -Value 0
    Set-RegValue -Path $uac -Name "PromptOnSecureDesktop" -Value 1
    Set-RegValue -Path $uac -Name "EnableInstallerDetection" -Value 1
    Set-RegValue -Path $uac -Name "EnableSecureUIAPaths" -Value 1
    Set-RegValue -Path $uac -Name "FilterAdministratorToken" -Value 1
    Set-RegValue -Path $uac -Name "DisableCAD" -Value 0
    Set-RegValue -Path $uac -Name "DontDisplayLastUserName" -Value 1
    Set-RegValue -Path $uac -Name "InactivityTimeoutSecs" -Value 900

    # --- LSA, NTLMv2, Anonymous Access & Credential Hardening ---
    $lsa = "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa"
    Set-RegValue -Path $lsa -Name "RestrictAnonymous" -Value 1
    Set-RegValue -Path $lsa -Name "RestrictAnonymousSAM" -Value 1
    Set-RegValue -Path $lsa -Name "EveryoneIncludesAnonymous" -Value 0
    Set-RegValue -Path $lsa -Name "NoLMHash" -Value 1
    Set-RegValue -Path $lsa -Name "LmCompatibilityLevel" -Value 5
    Set-RegValue -Path $lsa -Name "LimitBlankPasswordUse" -Value 1
    Set-RegValue -Path $lsa -Name "RunAsPPL" -Value 1
    Set-RegValue -Path "HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest" -Name "UseLogonCredential" -Value 0

    # --- Disable Automatic Logon ---
    $winlogon = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"
    Set-RegValue -Path $winlogon -Name "AutoAdminLogon" -Value "0" -Type "String"
    Remove-ItemProperty -Path $winlogon -Name "DefaultPassword" -ErrorAction SilentlyContinue
    Set-RegValue -Path $winlogon -Name "AllocateCDRoms" -Value "1" -Type "String"
    Set-RegValue -Path $winlogon -Name "AllocateFloppies" -Value "1" -Type "String"

    # --- Disable AutoRun & AutoPlay ---
    $expPol = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer"
    Set-RegValue -Path $expPol -Name "NoDriveTypeAutoRun" -Value 255
    Set-RegValue -Path $expPol -Name "NoAutorun" -Value 1
    Set-RegValue -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\Explorer" -Name "NoAutoplayfornonVolume" -Value 1

    # --- SMB Signing & Hardening ---
    $lanmanSrv = "HKLM:\SYSTEM\CurrentControlSet\Services\LanManServer\Parameters"
    $lanmanWks = "HKLM:\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters"
    Set-RegValue -Path $lanmanSrv -Name "RequireSecuritySignature" -Value 1
    Set-RegValue -Path $lanmanSrv -Name "EnableSecuritySignature" -Value 1
    Set-RegValue -Path $lanmanSrv -Name "RestrictNullSessAccess" -Value 1
    Set-RegValue -Path $lanmanSrv -Name "SMB1" -Value 0
    Set-RegValue -Path $lanmanWks -Name "RequireSecuritySignature" -Value 1
    Set-RegValue -Path $lanmanWks -Name "EnableSecuritySignature" -Value 1
    Set-RegValue -Path $lanmanWks -Name "AllowInsecureGuestAuth" -Value 0

    # --- Disable LLMNR (Mitigates Responder / NTLM Relay) ---
    Set-RegValue -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient" -Name "EnableMulticast" -Value 0

    # --- Network Stack Hardening ---
    $tcpip = "HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters"
    Set-RegValue -Path $tcpip -Name "DisableIPSourceRouting" -Value 2
    Set-RegValue -Path $tcpip -Name "EnableICMPRedirect" -Value 0
    Set-RegValue -Path $tcpip -Name "PerformRouterDiscovery" -Value 0
    Set-RegValue -Path $tcpip -Name "KeepAliveTime" -Value 300000
    Set-RegValue -Path $tcpip -Name "NoNameReleaseOnDemand" -Value 1

    # --- PowerShell Script Block & Module Logging ---
    Set-RegValue -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging" -Name "EnableScriptBlockLogging" -Value 1
    Set-RegValue -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging" -Name "EnableModuleLogging" -Value 1

    # --- Show File Extensions & Hidden Files (Helps spot fake malware files like invoice.pdf.exe) ---
    $advExp = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced"
    Set-RegValue -Path $advExp -Name "HideFileExt" -Value 0
    Set-RegValue -Path $advExp -Name "Hidden" -Value 1

    Write-Log "Local Security Options, UAC, LSA, SMB, TCP/IP, and PowerShell logging hardened." "OK"
}

# ==============================================================================
# MODULE 7: Windows Defender, SmartScreen & Malware Scan
# ==============================================================================
function Mod-Defender {
    Write-Log "Hardening Windows Defender and SmartScreen..." "INFO"

    # Remove malicious registry policies disabling Defender
    $defPol = "HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender"
    Remove-ItemProperty -Path $defPol -Name "DisableAntiSpyware" -ErrorAction SilentlyContinue
    Remove-ItemProperty -Path $defPol -Name "DisableAntiVirus" -ErrorAction SilentlyContinue
    Remove-ItemProperty -Path "$defPol\Real-Time Protection" -Name "DisableRealtimeMonitoring" -ErrorAction SilentlyContinue

    Set-Service -Name "WinDefend" -StartupType Automatic -ErrorAction SilentlyContinue
    Start-Service -Name "WinDefend" -ErrorAction SilentlyContinue

    try {
        Set-MpPreference -DisableRealtimeMonitoring $false -ErrorAction SilentlyContinue
        Set-MpPreference -DisableBehaviorMonitoring $false -ErrorAction SilentlyContinue
        Set-MpPreference -DisableIOAVProtection $false -ErrorAction SilentlyContinue
        Set-MpPreference -DisableScriptScanning $false -ErrorAction SilentlyContinue
        Set-MpPreference -DisableArchiveScanning $false -ErrorAction SilentlyContinue
        Set-MpPreference -DisableEmailScanning $false -ErrorAction SilentlyContinue
        Set-MpPreference -PUAProtection Enabled -ErrorAction SilentlyContinue
        Set-MpPreference -EnableNetworkProtection Enabled -ErrorAction SilentlyContinue
        Set-MpPreference -MAPSReporting Advanced -ErrorAction SilentlyContinue
        Set-MpPreference -SubmitSamplesConsent SendSafeSamples -ErrorAction SilentlyContinue
        Write-Log "Windows Defender protections enabled (Real-Time, Behavior, Script, PUA, Network)." "OK"
    } catch {
        Write-Log "Some Defender settings could not be changed (Tamper Protection may be active)." "WARN"
    }

    # Check & offer to clear malicious Defender exclusions
    try {
        $mp = Get-MpPreference -ErrorAction Stop
        if ($mp.ExclusionPath -or $mp.ExclusionProcess -or $mp.ExclusionExtension) {
            Write-Log "DEFENDER EXCLUSIONS DETECTED!" "WARN"
            Write-Host "  Paths      : $($mp.ExclusionPath -join ', ')" -ForegroundColor Yellow
            Write-Host "  Processes  : $($mp.ExclusionProcess -join ', ')" -ForegroundColor Yellow
            Write-Host "  Extensions : $($mp.ExclusionExtension -join ', ')" -ForegroundColor Yellow
            if (Confirm-Action "Clear ALL Windows Defender exclusions?") {
                foreach ($p in $mp.ExclusionPath) { Remove-MpPreference -ExclusionPath $p -ErrorAction SilentlyContinue }
                foreach ($p in $mp.ExclusionProcess) { Remove-MpPreference -ExclusionProcess $p -ErrorAction SilentlyContinue }
                foreach ($p in $mp.ExclusionExtension) { Remove-MpPreference -ExclusionExtension $p -ErrorAction SilentlyContinue }
                Write-Log "Defender exclusions cleared." "OK"
            }
        } else {
            Write-Log "No Defender exclusions detected." "OK"
        }
    } catch {}

    # SmartScreen
    Set-RegValue -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\System" -Name "EnableSmartScreen" -Value 1
    Set-RegValue -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\System" -Name "ShellSmartScreenLevel" -Value "Block" -Type "String"
    Write-Log "Windows SmartScreen enabled." "OK"

    if (Confirm-Action "Update Defender signatures and run a Quick Scan now?") {
        Update-MpSignature -ErrorAction SilentlyContinue
        Start-MpScan -ScanType QuickScan
        Write-Log "Defender signature update & Quick Scan completed." "OK"
    }
}

# ==============================================================================
# MODULE 8: Remote Desktop (RDP), Remote Assistance & WinRM
# ==============================================================================
function Mod-RemoteAccess {
    $tsPath = "HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server"
    $rdpTcp = "$tsPath\WinStations\RDP-Tcp"

    if (Confirm-Action "Is Remote Desktop (RDP) REQUIRED per the README? (N = disable RDP)") {
        Write-Log "Hardening RDP (enforcing NLA and High Encryption)..." "INFO"
        Set-RegValue -Path $tsPath -Name "fDenyTSConnections" -Value 0
        Set-RegValue -Path $rdpTcp -Name "UserAuthentication" -Value 1
        Set-RegValue -Path $rdpTcp -Name "SecurityLayer" -Value 2
        Set-RegValue -Path $rdpTcp -Name "MinEncryptionLevel" -Value 3
        Set-RegValue -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services" -Name "fPromptForPassword" -Value 1
        Enable-NetFirewallRule -DisplayGroup "Remote Desktop" -ErrorAction SilentlyContinue
        Write-Log "RDP enabled and hardened with NLA + SSL/TLS." "OK"
    } else {
        Write-Log "Disabling Remote Desktop (RDP)..." "INFO"
        Set-RegValue -Path $tsPath -Name "fDenyTSConnections" -Value 1
        Disable-NetFirewallRule -DisplayGroup "Remote Desktop" -ErrorAction SilentlyContinue
        Stop-Service -Name "TermService" -Force -ErrorAction SilentlyContinue
        Set-Service -Name "TermService" -StartupType Disabled -ErrorAction SilentlyContinue
        Write-Log "RDP disabled." "OK"
    }

    # Always disable Remote Assistance unless README specifically requires it
    Set-RegValue -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Remote Assistance" -Name "fAllowToGetHelp" -Value 0
    Set-RegValue -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Remote Assistance" -Name "fAllowFullControl" -Value 0
    Write-Log "Remote Assistance disabled." "OK"

    if (Confirm-Action "Disable WinRM (Windows Remote Management)? (Usually YES unless README specifies WinRM)") {
        Stop-Service -Name "WinRM" -Force -ErrorAction SilentlyContinue
        Set-Service -Name "WinRM" -StartupType Disabled -ErrorAction SilentlyContinue
        Write-Log "WinRM disabled." "OK"
    }
}

# ==============================================================================
# MODULE 9: Services, Optional Features (SMBv1/Telnet/IIS) & SMB Shares Cleanup
# ==============================================================================
function Mod-ServicesFeaturesShares {
    Write-Log "Checking dangerous Windows Optional Features..." "INFO"
    $riskyFeatures = @("SMB1Protocol", "SMB1Protocol-Client", "SMB1Protocol-Server", "TelnetClient", "TelnetServer", "TFTP", "SimpleTCP", "IIS-FTPServer", "IIS-WebServerRole")
    foreach ($f in $riskyFeatures) {
        $feat = Get-WindowsOptionalFeature -Online -FeatureName $f -ErrorAction SilentlyContinue
        if ($feat -and $feat.State -eq "Enabled") {
            if (Confirm-Action "Disable Windows Feature '$f'? (Verify README first!)") {
                Disable-WindowsOptionalFeature -Online -FeatureName $f -NoRestart | Out-Null
                Write-Log "Disabled feature '$f'." "OK"
            }
        }
    }

    Write-Log "Checking commonly unnecessary / insecure services..." "INFO"
    $riskyServices = @(
        @{Name="RemoteRegistry"; Desc="Remote Registry"},
        @{Name="SSDPSRV";        Desc="SSDP Discovery"},
        @{Name="upnphost";       Desc="UPnP Device Host"},
        @{Name="TlntSvr";        Desc="Telnet Server"},
        @{Name="FTPSVC";         Desc="Microsoft FTP Service"},
        @{Name="W3SVC";          Desc="IIS Web Publishing Service"},
        @{Name="SNMP";           Desc="SNMP Service"},
        @{Name="SNMPTRAP";       Desc="SNMP Trap"},
        @{Name="SharedAccess";   Desc="Internet Connection Sharing"},
        @{Name="WMPNetworkSvc";  Desc="Windows Media Player Network Sharing"},
        @{Name="XblAuthManager"; Desc="Xbox Live Auth Manager"},
        @{Name="XblGameSave";    Desc="Xbox Live Game Save"},
        @{Name="XboxNetApiSvc";  Desc="Xbox Live Networking"},
        @{Name="bthserv";        Desc="Bluetooth Support Service"},
        @{Name="Spooler";        Desc="Print Spooler (Disable if printing not required)"}
    )

    foreach ($item in $riskyServices) {
        $svc = Get-Service -Name $item.Name -ErrorAction SilentlyContinue
        if ($svc -and ($svc.Status -eq "Running" -or $svc.StartType -ne "Disabled")) {
            if (Confirm-Action "Stop & Disable service '$($item.Name)' ($($item.Desc))?") {
                Stop-Service -Name $item.Name -Force -ErrorAction SilentlyContinue
                Set-Service -Name $item.Name -StartupType Disabled -ErrorAction SilentlyContinue
                Write-Log "Disabled service '$($item.Name)'." "OK"
            }
        }
    }

    Write-Log "Checking non-default SMB file shares..." "INFO"
    $defaultShares = @("ADMIN$", "C$", "D$", "IPC$", "print$")
    $customShares = Get-SmbShare -ErrorAction SilentlyContinue | Where-Object { $_.Name -notin $defaultShares }
    if (-not $customShares) {
        Write-Log "No non-default SMB shares found." "OK"
    } else {
        $customShares | Format-Table Name, Path, Description -AutoSize
        foreach ($sh in $customShares) {
            if (Confirm-Action "Remove SMB share '$($sh.Name)' (Path: $($sh.Path))? (Verify README!)") {
                Remove-SmbShare -Name $sh.Name -Force
                Write-Log "Removed share '$($sh.Name)'." "OK"
            }
        }
    }
}

# ==============================================================================
# MODULE 10: Prohibited Software Scanner & Browser Security Policies
# ==============================================================================
function Mod-SoftwareAndBrowsers {
    Write-Log "Scanning installed applications for commonly prohibited tools..." "INFO"
    $badPattern = "nmap|zenmap|wireshark|npcap|winpcap|ophcrack|cain|hydra|john|hashcat|netcat|metasploit|burp|utorrent|bittorrent|qbittorrent|deluge|vuze|tightvnc|realvnc|ultravnc|teamviewer|anydesk|filezilla|putty|ccleaner|minetest|freeciv|steam|discord|tor browser|advanced ip scanner|angry ip"

    $regApps = @(
        "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*",
        "HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*",
        "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*"
    )
    $hits = Get-ItemProperty $regApps -ErrorAction SilentlyContinue |
        Where-Object { $_.DisplayName -match $badPattern } |
        Select-Object DisplayName, DisplayVersion, UninstallString

    if (-not $hits) {
        Write-Log "No common prohibited applications matched in Registry Uninstall keys." "OK"
    } else {
        Write-Host "Potentially prohibited software found:" -ForegroundColor Yellow
        $hits | Format-Table DisplayName, DisplayVersion -AutoSize
        foreach ($app in $hits) {
            if (Confirm-Action "Launch uninstaller for '$($app.DisplayName)'? (Verify README first!)") {
                if ($app.UninstallString) {
                    try {
                        Start-Process "cmd.exe" -ArgumentList "/c $($app.UninstallString)" -Wait
                        Write-Log "Ran uninstaller for '$($app.DisplayName)'." "OK"
                    } catch {
                        Write-Log "Could not launch uninstaller automatically. Remove via 'appwiz.cpl'." "WARN"
                    }
                }
            }
        }
    }

    if (Confirm-Action "Apply hardened security policies for Edge, Chrome, and Firefox?") {
        # Edge Policy
        $edge = "HKLM:\SOFTWARE\Policies\Microsoft\Edge"
        Set-RegValue -Path $edge -Name "SmartScreenEnabled" -Value 1
        Set-RegValue -Path $edge -Name "SmartScreenPuaEnabled" -Value 1
        Set-RegValue -Path $edge -Name "DefaultPopupsSetting" -Value 2
        Set-RegValue -Path $edge -Name "PasswordManagerEnabled" -Value 0
        Set-RegValue -Path $edge -Name "TrackingPrevention" -Value 2

        # Chrome Policy
        $chrome = "HKLM:\SOFTWARE\Policies\Google\Chrome"
        Set-RegValue -Path $chrome -Name "SafeBrowsingProtectionLevel" -Value 1
        Set-RegValue -Path $chrome -Name "DefaultPopupsSetting" -Value 2
        Set-RegValue -Path $chrome -Name "PasswordManagerEnabled" -Value 0

        # Firefox Policy (if installed)
        foreach ($ffDir in @("C:\Program Files\Mozilla Firefox", "C:\Program Files (x86)\Mozilla Firefox")) {
            if (Test-Path $ffDir) {
                $dist = Join-Path $ffDir "distribution"
                New-Item -Path $dist -ItemType Directory -Force | Out-Null
                @'
{
  "policies": {
    "DisableTelemetry": true,
    "PopupBlocking": { "Default": true },
    "EnableTrackingProtection": { "Value": true, "Cryptomining": true, "Fingerprinting": true },
    "HttpsOnlyMode": "enabled",
    "PasswordManagerEnabled": false
  }
}
'@ | Out-File -FilePath (Join-Path $dist "policies.json") -Encoding UTF8
                Write-Log "Applied Firefox policy in $dist." "OK"
            }
        }
        Write-Log "Browser security policies applied." "OK"
    }
}

# ==============================================================================
# MODULE 11: Interactive Prohibited Media & Suspicious File Cleaner
# ==============================================================================
function Mod-MediaCleaner {
    Write-Log "STOP: Ensure ALL Forensics Questions are answered before deleting any files!" "WARN"
    if (-not (Confirm-Action "Finished Forensics Questions and ready to scan C:\Users?")) { return }

    $exts = @("*.mp3","*.mp4","*.wav","*.flac","*.avi","*.mkv","*.mov","*.ogg","*.m4a","*.aac","*.wmv","*.torrent","*.pcap","*.pcapng")
    $files = Get-ChildItem -Path "C:\Users" -Include $exts -Recurse -File -ErrorAction SilentlyContinue

    if (-not $files) {
        Write-Log "No prohibited media/torrent/pcap files found in C:\Users." "OK"
        return
    }

    Write-Host "Found $($files.Count) files in C:\Users:" -ForegroundColor Yellow
    $files | ForEach-Object { Write-Host "  $($_.FullName)" }
    Write-Host ""
    Write-Host "  1) Review and delete files ONE BY ONE"
    Write-Host "  2) Delete ALL listed files at once"
    Write-Host "  3) Cancel (keep all)"
    $mchoice = Read-Host "Choose option [1/2/3]"

    switch ($mchoice) {
        "1" {
            foreach ($f in $files) {
                if (Confirm-Action "Delete '$($f.FullName)'?") {
                    Remove-Item -Path $f.FullName -Force -ErrorAction SilentlyContinue
                    Write-Log "Deleted $($f.FullName)" "OK"
                }
            }
        }
        "2" {
            if (Confirm-Action "Confirm deleting ALL $($files.Count) files?") {
                foreach ($f in $files) {
                    Remove-Item -Path $f.FullName -Force -ErrorAction SilentlyContinue
                    Write-Log "Deleted $($f.FullName)" "OK"
                }
            }
        }
        default { Write-Log "No files deleted." "INFO" }
    }
}

# ==============================================================================
# MODULE 12: Backdoor, Persistence & Tampering Hunter
# ==============================================================================
function Mod-BackdoorHunter {
    $huntLog = "C:\windows_backdoor_hunt.txt"
    Write-Log "Running deep backdoor & persistence hunt (output -> $huntLog)..." "INFO"

    $out = New-Object System.Text.StringBuilder
    function Add-Hunt($title, $data) {
        [void]$out.AppendLine("`r`n--- $title ---")
        if ($data) { [void]$out.AppendLine(($data | Out-String).TrimEnd()) }
        else       { [void]$out.AppendLine("(Clean / None detected)") }
    }

    [void]$out.AppendLine("========================================================")
    [void]$out.AppendLine(" WINDOWS BACKDOOR & PERSISTENCE HUNT - $(Get-Date)")
    [void]$out.AppendLine("========================================================")

    # 1. Image File Execution Options (Sticky Keys / Utilman Backdoors)
    $ifeoPath = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options"
    $ifeoHits = Get-ChildItem $ifeoPath -ErrorAction SilentlyContinue | ForEach-Object {
        $p = Get-ItemProperty $_.PSPath -ErrorAction SilentlyContinue
        if ($p.Debugger) {
            [PSCustomObject]@{ Target = $_.PSChildName; Debugger = $p.Debugger }
        }
    }
    Add-Hunt "[1] IFEO DEBUGGER HIJACKS (sethc.exe / utilman.exe etc.)" ($ifeoHits | Format-Table -AutoSize)

    # 2. Winlogon Shell & Userinit Integrity
    $wl = Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" -ErrorAction SilentlyContinue
    Add-Hunt "[2] WINLOGON SHELL & USERINIT (Should be explorer.exe and userinit.exe)" @(
        "Shell    : $($wl.Shell)",
        "Userinit : $($wl.Userinit)"
    )

    # 3. WMI Permanent Event Subscriptions
    $wmiFilters   = Get-CimInstance -Namespace root\subscription -ClassName __EventFilter -ErrorAction SilentlyContinue | Select-Object Name, Query
    $wmiConsumers = Get-CimInstance -Namespace root\subscription -ClassName CommandLineEventConsumer -ErrorAction SilentlyContinue | Select-Object Name, CommandLineTemplate
    Add-Hunt "[3] WMI PERSISTENCE FILTERS" $wmiFilters
    Add-Hunt "[4] WMI COMMANDLINE CONSUMERS" $wmiConsumers

    # 4. Suspicious Executables / Scripts in User Profiles & Temp
    $susScripts = Get-ChildItem -Path "C:\Users","C:\Temp" -Include "*.bat","*.ps1","*.vbs","*.exe","*.nc" -Recurse -File -ErrorAction SilentlyContinue |
        Where-Object { $_.FullName -notmatch "\\AppData\\Local\\Packages\\|\\AppData\\Local\\Microsoft\\" } |
        Select-Object -First 60 -ExpandProperty FullName
    Add-Hunt "[5] EXECUTABLES & SCRIPTS IN C:\Users AND C:\Temp (Top 60)" $susScripts

    # 5. OpenSSH Authorized Keys (if OpenSSH is present)
    $sshKeys = Get-ChildItem -Path "C:\Users","C:\ProgramData\ssh" -Include "authorized_keys*","administrators_authorized_keys" -Recurse -File -ErrorAction SilentlyContinue |
        ForEach-Object { "=== $($_.FullName) ===`r`n" + (Get-Content $_.FullName -Raw) }
    Add-Hunt "[6] SSH AUTHORIZED_KEYS FILES" $sshKeys

    # 6. Suspicious Running Processes
    $susProcs = Get-CimInstance Win32_Process |
        Where-Object { $_.CommandLine -match "nc\.exe|ncat|netcat|powershell.*-enc|iex|downloadstring|meterpreter|mimikatz|python.*socket|cmd\.exe.*/c" } |
        Select-Object ProcessId, Name, CommandLine | Format-Table -Wrap
    Add-Hunt "[7] SUSPICIOUS RUNNING PROCESS COMMAND LINES" $susProcs

    # 7. Active Non-Standard Network Connections (Established)
    $est = Get-NetTCPConnection -State Established -ErrorAction SilentlyContinue | ForEach-Object {
        $proc = Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue
        [PSCustomObject]@{
            LocalPort     = $_.LocalPort
            RemoteAddress = $_.RemoteAddress
            RemotePort    = $_.RemotePort
            Process       = if ($proc) { $proc.ProcessName } else { "Unknown" }
        }
    } | Format-Table -AutoSize
    Add-Hunt "[8] ESTABLISHED OUTBOUND/INBOUND CONNECTIONS" $est

    Set-Content -Path $huntLog -Value $out.ToString() -Encoding UTF8
    Write-Host $out.ToString()
    Write-Log "Backdoor hunt complete. Full results saved to $huntLog" "OK"
}

# ==============================================================================
# MODULE 13: System Integrity (SFC) & Hosts File Reset
# ==============================================================================
function Mod-Integrity {
    if (Confirm-Action "Reset C:\Windows\System32\drivers\etc\hosts to default clean template? (Backup kept in $BackupDir)") {
        Ensure-BackupDir
        Copy-Item "C:\Windows\System32\drivers\etc\hosts" "$BackupDir\hosts_pre_reset.bak" -Force -ErrorAction SilentlyContinue
        @"
# Copyright (c) 1993-2009 Microsoft Corp.
# Clean hosts file restored by windows.ps1
127.0.0.1       localhost
::1             localhost
"@ | Out-File -FilePath "C:\Windows\System32\drivers\etc\hosts" -Encoding ASCII
        Write-Log "Hosts file reset to default." "OK"
    }

    if (Confirm-Action "Run System File Checker (sfc /scannow)? (Repairs tampered Windows binaries; takes several minutes)") {
        sfc /scannow
        Write-Log "sfc /scannow finished." "OK"
    }
}

# ==============================================================================
# MODULE 14: Emergency Rollback Helper
# ==============================================================================
function Mod-Rollback {
    $backups = Get-ChildItem -Path "C:\" -Directory -Filter "windows_backup_*" | Sort-Object LastWriteTime -Descending
    if (-not $backups) {
        Write-Log "No backup folders found in C:\." "ERR"
        return
    }
    Write-Host "Available backups:" -ForegroundColor Cyan
    $backups | ForEach-Object { Write-Host "  $($_.FullName)" }
    $bdir = Read-Host "Enter full path of backup folder to restore from"
    if (-not (Test-Path $bdir)) { Write-Log "Folder not found." "ERR"; return }

    Write-Host "  1) Restore Security Policy (secedit)"
    Write-Host "  2) Restore Audit Policy (auditpol)"
    Write-Host "  3) Restore Windows Firewall rules"
    Write-Host "  4) Restore hosts file"
    Write-Host "  B) Cancel"
    $rc = (Read-Host "Select rollback item").ToUpper()

    switch ($rc) {
        "1" {
            if (Test-Path "$bdir\secpol_backup.inf") {
                secedit /configure /db "$env:TEMP\cp_restore.sdb" /cfg "$bdir\secpol_backup.inf" /quiet
                Remove-Item "$env:TEMP\cp_restore.sdb" -Force -ErrorAction SilentlyContinue
                Write-Log "Restored Security Policy." "OK"
            }
        }
        "2" {
            if (Test-Path "$bdir\auditpol_backup.csv") {
                auditpol /restore /file:"$bdir\auditpol_backup.csv" | Out-Null
                Write-Log "Restored Audit Policy." "OK"
            }
        }
        "3" {
            if (Test-Path "$bdir\firewall_backup.wfw") {
                netsh advfirewall import "$bdir\firewall_backup.wfw" | Out-Null
                Write-Log "Restored Windows Firewall." "OK"
            }
        }
        "4" {
            if (Test-Path "$bdir\hosts.bak") {
                Copy-Item "$bdir\hosts.bak" "C:\Windows\System32\drivers\etc\hosts" -Force
                Write-Log "Restored hosts file." "OK"
            }
        }
        default { Write-Log "Rollback cancelled." "INFO" }
    }
}

# ==============================================================================
# MAIN INTERACTIVE MENU
# ==============================================================================
while ($true) {
    Write-Host "`n===========================================================" -ForegroundColor Cyan
    Write-Host "             Windows Hardening Toolkit (v1)                " -ForegroundColor Cyan
    Write-Host "===========================================================" -ForegroundColor Cyan
    Write-Host "   1) Backup Policies & Deep System Audit (DO FIRST)"
    Write-Host "   2) Windows Update & Automatic Security Updates"
    Write-Host "   3) Windows Defender Firewall Setup & Rule Review"
    Write-Host "   4) Interactive User, Group & Password/Lockout Manager"
    Write-Host "   5) Advanced Audit Policy (auditpol) & Event Log Sizing"
    Write-Host "   6) Local Security Options, UAC, LSA, SMB & PS Logging"
    Write-Host "   7) Windows Defender, Exclusions Check & SmartScreen"
    Write-Host "   8) Remote Desktop (RDP), Remote Assistance & WinRM"
    Write-Host "   9) Services, Optional Features (SMBv1/Telnet/IIS) & Shares"
    Write-Host "  10) Prohibited Software Scanner & Browser Policies"
    Write-Host "  11) Interactive Prohibited Media & Suspicious File Cleaner"
    Write-Host "  12) Backdoor & Persistence Hunter (IFEO, WMI, SSH, Tasks)"
    Write-Host "  13) Hosts File Reset & System File Checker (sfc)"
    Write-Host "  14) Emergency Rollback Helper"
    Write-Host "   A) Run Core Safe Hardening (Modules 1, 2, 3, 5, 6, 7, 12)"
    Write-Host "   Q) Quit"
    Write-Host "===========================================================" -ForegroundColor Cyan
    $choice = (Read-Host "Select an option").ToUpper()

    switch ($choice) {
        "1"  { Mod-BackupAndAudit }
        "2"  { Mod-WindowsUpdate }
        "3"  { Mod-Firewall }
        "4"  { Mod-UsersAndPasswords }
        "5"  { Mod-AuditPolicy }
        "6"  { Mod-SecurityOptions }
        "7"  { Mod-Defender }
        "8"  { Mod-RemoteAccess }
        "9"  { Mod-ServicesFeaturesShares }
        "10" { Mod-SoftwareAndBrowsers }
        "11" { Mod-MediaCleaner }
        "12" { Mod-BackdoorHunter }
        "13" { Mod-Integrity }
        "14" { Mod-Rollback }
        "A"  {
            Mod-BackupAndAudit
            Mod-WindowsUpdate
            Mod-Firewall
            Mod-AuditPolicy
            Mod-SecurityOptions
            Mod-Defender
            Mod-BackdoorHunter
            Write-Log "Core hardening + backdoor hunt complete. Next: run Modules 4, 8, 9, 10, and 11 against your README." "OK"
        }
        "Q"  {
            Write-Log "Exiting. Action log saved at $ActionLog" "INFO"
            exit 0
        }
        default { Write-Log "Invalid selection." "WARN" }
    }
}
