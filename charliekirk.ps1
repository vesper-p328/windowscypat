$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    Write-Host "Run charliekirk.ps1 in PowerShell as Administrator." -ForegroundColor Red
    exit
}

$OutDir = "$env:USERPROFILE\Desktop\CP_Audit"
New-Item -ItemType Directory -Path $OutDir -Force | Out-Null

function Show-Banner {
    Clear-Host
    Write-Host " +============================================================+" -ForegroundColor DarkGray
    Write-Host " |%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%|" -ForegroundColor Red
    Write-Host " |@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@|" -ForegroundColor DarkYellow
    Write-Host " |==============  charliekirk.ps1  GOLD EDITION  =============|" -ForegroundColor White
    Write-Host " |@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@|" -ForegroundColor Magenta
    Write-Host " |%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%|" -ForegroundColor DarkMagenta
    Write-Host " +============================================================+" -ForegroundColor DarkGray
    Write-Host "   Audit Output Folder: $OutDir" -ForegroundColor Gray
    Write-Host ""
}

function Wait-Key {
    Write-Host ""
    Read-Host "Press Enter to continue" | Out-Null
}

function Set-RegValue {
    param(
        [string]$Path,
        [string]$Name,
        $Value,
        [string]$Type = "DWord"
    )
    if (-not (Test-Path $Path)) {
        New-Item -Path $Path -Force | Out-Null
    }
    Set-ItemProperty -Path $Path -Name $Name -Value $Value -Type $Type -Force
}

function Apply-AccountAndUserRights {
    param([bool]$DisableRDP = $true)
    Write-Host "Applying Account, Lockout & User Rights Policies..." -ForegroundColor Cyan
    net accounts /minpwlen:12 /maxpwage:60 /minpwage:1 /uniquepw:24 | Out-Null
    net accounts /lockoutthreshold:5 /lockoutduration:30 /lockoutwindow:30 | Out-Null

    $rdpRight = "*S-1-5-32-544"
    if (-not $DisableRDP) {
        $rdpRight = "*S-1-5-32-544,*S-1-5-32-555"
    }

    $InfPath = "$OutDir\secpol_gold.inf"
    $DbPath  = "$OutDir\secpol_gold.sdb"
@"
[Unicode]
Unicode=yes
[System Access]
MinimumPasswordAge = 1
MaximumPasswordAge = 60
MinimumPasswordLength = 12
PasswordComplexity = 1
PasswordHistorySize = 24
LockoutBadCount = 5
ResetLockoutCount = 30
LockoutDuration = 30
ClearTextPassword = 0
EnableGuestAccount = 0
LSAAnonymousNameLookup = 0
RequireLogonToChangePassword = 0
ForceLogoffWhenHourExpire = 1
[Privilege Rights]
SeDebugPrivilege = *S-1-5-32-544
SeTakeOwnershipPrivilege = *S-1-5-32-544
SeLoadDriverPrivilege = *S-1-5-32-544
SeBackupPrivilege = *S-1-5-32-544
SeRestorePrivilege = *S-1-5-32-544
SeSecurityPrivilege = *S-1-5-32-544
SeManageVolumePrivilege = *S-1-5-32-544
SeRemoteShutdownPrivilege = *S-1-5-32-544
SeSystemtimePrivilege = *S-1-5-32-544,*S-1-5-19
SeInteractiveLogonRight = *S-1-5-32-544,*S-1-5-32-545
SeNetworkLogonRight = *S-1-5-32-544,*S-1-5-32-545,*S-1-5-11
SeRemoteInteractiveLogonRight = $rdpRight
SeDenyNetworkLogonRight = *S-1-5-32-546
SeDenyInteractiveLogonRight = *S-1-5-32-546
SeDenyRemoteInteractiveLogonRight = *S-1-5-32-546
SeDenyBatchLogonRight = *S-1-5-32-546
SeDenyServiceLogonRight = *S-1-5-32-546
[Version]
signature="`$CHICAGO`$"
Revision=1
"@ | Out-File -FilePath $InfPath -Encoding Unicode

    secedit /configure /db $DbPath /cfg $InfPath /areas SECURITYPOLICY USER_RIGHTS | Out-Null

    Disable-LocalUser -Name "Guest" -ErrorAction SilentlyContinue
    if ($env:USERNAME -ne "Administrator") {
        Disable-LocalUser -Name "Administrator" -ErrorAction SilentlyContinue
    }
    Get-LocalUser | Where-Object { $_.Enabled -eq $true } | ForEach-Object {
        Set-LocalUser -Name $_.Name -PasswordNeverExpires $false -ErrorAction SilentlyContinue
    }
    Write-Host "Account policies and User Rights Assignments applied." -ForegroundColor Green
}

function Apply-AuditAndLogs {
    Write-Host "Enabling Full Audit Policies, Command-Line Logging & Event Log Sizes..." -ForegroundColor Cyan
    $AuditCategories = @(
        "Account Logon",
        "Account Management",
        "DS Access",
        "Logon/Logoff",
        "Object Access",
        "Policy Change",
        "Privilege Use",
        "Detailed Tracking",
        "System"
    )
    foreach ($cat in $AuditCategories) {
        auditpol /set /category:"$cat" /success:enable /failure:enable | Out-Null
    }

    Set-RegValue "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa" "SCENoApplyLegacyAuditPolicy" 1
    Set-RegValue "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit" "ProcessCreationIncludeCmdLine_Enabled" 1
    Set-RegValue "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging" "EnableScriptBlockLogging" 1
    Set-RegValue "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging" "EnableModuleLogging" 1

    wevtutil sl Security /ms:201326592 2>$null
    wevtutil sl System /ms:67108864 2>$null
    wevtutil sl Application /ms:67108864 2>$null
    Write-Host "Auditing and event logs configured." -ForegroundColor Green
}

function Apply-Firewall {
    Write-Host "Hardening Windows Firewall Profiles..." -ForegroundColor Cyan
    Set-NetFirewallProfile -Profile Domain,Public,Private -Enabled True `
        -DefaultInboundAction Block `
        -DefaultOutboundAction Allow `
        -NotifyOnListen True `
        -AllowInboundRules True `
        -LogAllowed True `
        -LogBlocked True `
        -LogMaxSizeKilobytes 16384
    Write-Host "Firewall enabled and hardened on all profiles." -ForegroundColor Green
}

function Apply-DeepRegistryHardening {
    param(
        [bool]$DisableRDP = $true,
        [bool]$DisableFileSharing = $true
    )
    Write-Host "Applying Gold-Level CIS Registry, UAC, LSA, SMB & Network Hardening..." -ForegroundColor Cyan

    $PolSys = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"
    Set-RegValue $PolSys "EnableLUA" 1
    Set-RegValue $PolSys "ConsentPromptBehaviorAdmin" 2
    Set-RegValue $PolSys "ConsentPromptBehaviorUser" 0
    Set-RegValue $PolSys "PromptOnSecureDesktop" 1
    Set-RegValue $PolSys "EnableInstallerDetection" 1
    Set-RegValue $PolSys "EnableSecureUIAPaths" 1
    Set-RegValue $PolSys "EnableUIADesktopToggle" 0
    Set-RegValue $PolSys "FilterAdministratorToken" 1
    Set-RegValue $PolSys "ValidateAdminCodeSignatures" 0
    Set-RegValue $PolSys "DontDisplayLastUserName" 1
    Set-RegValue $PolSys "DisableCAD" 0
    Set-RegValue $PolSys "InactivityTimeoutSecs" 900
    Set-RegValue $PolSys "ShutdownWithoutLogon" 0
    Set-RegValue $PolSys "UndockWithoutLogon" 0
    Set-RegValue $PolSys "LocalAccountTokenFilterPolicy" 0

    $Lsa = "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa"
    Set-RegValue $Lsa "LimitBlankPasswordUse" 1
    Set-RegValue $Lsa "RestrictAnonymous" 1
    Set-RegValue $Lsa "RestrictAnonymousSAM" 1
    Set-RegValue $Lsa "EveryoneIncludesAnonymous" 0
    Set-RegValue $Lsa "DisableDomainCreds" 1
    Set-RegValue $Lsa "LmCompatibilityLevel" 5
    Set-RegValue $Lsa "NoLMHash" 1
    Set-RegValue $Lsa "RunAsPPL" 1
    Set-RegValue $Lsa "ForceGuest" 0
    Set-RegValue $Lsa "AuditBaseObjects" 1
    Set-RegValue $Lsa "FullPrivilegeAuditing" 1
    Set-RegValue $Lsa "CrashOnAuditFail" 0
    Set-RegValue "$Lsa\MSV1_0" "NTLMMinClientSec" 537395200
    Set-RegValue "$Lsa\MSV1_0" "NTLMMinServerSec" 537395200
    Set-RegValue "$Lsa\FIPSAlgorithmPolicy" "Enabled" 1
    Set-RegValue "HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest" "UseLogonCredential" 0

    $Winlogon = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"
    Set-RegValue $Winlogon "AutoAdminLogon" "0" "String"
    Set-RegValue $Winlogon "CachedLogonsCount" "2" "String"
    Set-RegValue $Winlogon "AllocateCDRoms" "1" "String"
    Set-RegValue $Winlogon "AllocateFloppies" "1" "String"
    Set-RegValue $Winlogon "PasswordExpiryWarning" 14
    Remove-ItemProperty -Path $Winlogon -Name "DefaultPassword" -ErrorAction SilentlyContinue

    Set-RegValue "HKLM:\SOFTWARE\Policies\Microsoft\Windows\Installer" "AlwaysInstallElevated" 0
    Set-RegValue "HKCU:\SOFTWARE\Policies\Microsoft\Windows\Installer" "AlwaysInstallElevated" 0
    Set-RegValue "HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management" "ClearPageFileAtShutdown" 1
    Set-RegValue "HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\kernel" "DisableExceptionChainValidation" 0
    Set-RegValue "HKLM:\SYSTEM\CurrentControlSet\Control\Print\Providers\LanMan Print Services\Servers" "AddPrinterDrivers" 1
    Set-RegValue "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint" "RestrictDriverInstallationToAdministrators" 1

    $LanmanSrv = "HKLM:\SYSTEM\CurrentControlSet\Services\LanManServer\Parameters"
    $LanmanWks = "HKLM:\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters"
    Set-RegValue $LanmanSrv "RequireSecuritySignature" 1
    Set-RegValue $LanmanSrv "EnableSecuritySignature" 1
    Set-RegValue $LanmanSrv "RestrictNullSessAccess" 1
    Set-RegValue $LanmanSrv "AutoDisconnect" 15
    Set-RegValue $LanmanSrv "EnableForcedLogOff" 1
    Set-RegValue $LanmanSrv "NullSessionPipes" @() "MultiString"
    Set-RegValue $LanmanSrv "NullSessionShares" @() "MultiString"
    Set-RegValue $LanmanWks "RequireSecuritySignature" 1
    Set-RegValue $LanmanWks "EnableSecuritySignature" 1
    Set-RegValue $LanmanWks "EnablePlainTextPassword" 0
    Set-RegValue $LanmanWks "AllowInsecureGuestAuth" 0

    $Netlogon = "HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters"
    Set-RegValue $Netlogon "RequireSignOrSeal" 1
    Set-RegValue $Netlogon "SealSecureChannel" 1
    Set-RegValue $Netlogon "SignSecureChannel" 1
    Set-RegValue $Netlogon "RequireStrongKey" 1
    Set-RegValue $Netlogon "DisablePasswordChange" 0
    Set-RegValue $Netlogon "MaximumPasswordAge" 30

    Set-RegValue "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient" "EnableMulticast" 0
    Set-RegValue "HKLM:\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters" "EnableMDNS" 0
    Set-RegValue "HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters" "DisableIPSourceRouting" 2
    Set-RegValue "HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters" "EnableICMPRedirect" 0
    Set-RegValue "HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters" "SynAttackProtect" 1
    Set-RegValue "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\Wpad" "WpadOverride" 1
    Set-RegValue "HKLM:\SOFTWARE\Microsoft\WcmSvc\wifinetworkmanager\config" "AutoConnectAllowedOEM" 0

    Set-RegValue "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer" "NoDriveTypeAutoRun" 255
    Set-RegValue "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer" "NoAutorun" 1
    Set-RegValue "HKLM:\SOFTWARE\Policies\Microsoft\Windows\Explorer" "NoAutoplayfornonVolume" 1
    Set-RegValue "HKLM:\SYSTEM\CurrentControlSet\Control\Remote Assistance" "fAllowToGetHelp" 0
    Set-RegValue "HKLM:\SYSTEM\CurrentControlSet\Control\Remote Assistance" "fAllowFullControl" 0

    $Adv = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced"
    Set-RegValue $Adv "Hidden" 1
    Set-RegValue $Adv "ShowSuperHidden" 1
    Set-RegValue $Adv "HideFileExt" 0

    if ($DisableRDP) {
        Set-RegValue "HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server" "fDenyTSConnections" 1
        Disable-NetFirewallRule -DisplayGroup "Remote Desktop" -ErrorAction SilentlyContinue
    } else {
        Set-RegValue "HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server" "fDenyTSConnections" 0
        Set-RegValue "HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp" "UserAuthentication" 1
        Set-RegValue "HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp" "MinEncryptionLevel" 3
        Set-RegValue "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services" "fPromptForPassword" 1
        Set-RegValue "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services" "fEncryptRPCTraffic" 1
    }

    if ($DisableFileSharing) {
        Disable-NetFirewallRule -DisplayGroup "File and Printer Sharing" -ErrorAction SilentlyContinue
    }

    Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force -ErrorAction SilentlyContinue
    Write-Host "Deep registry hardening complete." -ForegroundColor Green
}

function Apply-DefenderAndClearExclusions {
    Write-Host "Hardening Windows Defender & Wiping Malicious Exclusions..." -ForegroundColor Cyan

    $DefPol = "HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender"
    Set-RegValue $DefPol "DisableAntiSpyware" 0
    Set-RegValue $DefPol "DisableAntiVirus" 0
    Set-RegValue "$DefPol\Real-Time Protection" "DisableRealtimeMonitoring" 0
    Set-RegValue "$DefPol\Real-Time Protection" "DisableBehaviorMonitoring" 0
    Set-RegValue "$DefPol\Real-Time Protection" "DisableOnAccessProtection" 0
    Set-RegValue "$DefPol\Real-Time Protection" "DisableScanOnRealtimeEnable" 0
    Set-RegValue "$DefPol\Real-Time Protection" "DisableIOAVProtection" 0
    Set-RegValue "$DefPol\Spynet" "SpynetReporting" 2
    Set-RegValue "$DefPol\Spynet" "SubmitSamplesConsent" 1
    Set-RegValue "HKLM:\SOFTWARE\Policies\Microsoft\Windows\System" "EnableSmartScreen" 1
    Set-RegValue "HKLM:\SOFTWARE\Policies\Microsoft\Windows\System" "ShellSmartScreenLevel" "Block" "String"

    $mp = Get-MpPreference -ErrorAction SilentlyContinue
    if ($mp) {
        if ($mp.ExclusionPath) {
            Write-Host "Removing Defender Path Exclusions: $($mp.ExclusionPath -join ', ')" -ForegroundColor Yellow
            foreach ($x in $mp.ExclusionPath) { Remove-MpPreference -ExclusionPath $x -ErrorAction SilentlyContinue }
        }
        if ($mp.ExclusionProcess) {
            Write-Host "Removing Defender Process Exclusions: $($mp.ExclusionProcess -join ', ')" -ForegroundColor Yellow
            foreach ($x in $mp.ExclusionProcess) { Remove-MpPreference -ExclusionProcess $x -ErrorAction SilentlyContinue }
        }
        if ($mp.ExclusionExtension) {
            Write-Host "Removing Defender Extension Exclusions: $($mp.ExclusionExtension -join ', ')" -ForegroundColor Yellow
            foreach ($x in $mp.ExclusionExtension) { Remove-MpPreference -ExclusionExtension $x -ErrorAction SilentlyContinue }
        }
    }

    try {
        Set-MpPreference -DisableRealtimeMonitoring $false `
                         -DisableBehaviorMonitoring $false `
                         -DisableScriptScanning $false `
                         -DisableIOAVProtection $false `
                         -DisableBlockAtFirstSeen $false `
                         -DisableArchiveScanning $false `
                         -DisableEmailScanning $false `
                         -DisableRemovableDriveScanning $false `
                         -PUAProtection Enabled `
                         -EnableNetworkProtection Enabled `
                         -MAPSReporting Advanced `
                         -ErrorAction SilentlyContinue
    } catch {}

    foreach ($svc in @("WinDefend", "SecurityHealthService", "WdNisSvc", "Sense", "MpsSvc", "EventLog")) {
        Set-Service -Name $svc -StartupType Automatic -ErrorAction SilentlyContinue
        Start-Service -Name $svc -ErrorAction SilentlyContinue
    }
    Write-Host "Defender hardened and exclusions cleared." -ForegroundColor Green
}

function Repair-WindowsUpdateSabotage {
    Write-Host "Clearing Windows Update Sabotage & Enabling Auto-Updates..." -ForegroundColor Cyan
    $WU = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate"
    $AU = "$WU\AU"

    foreach ($prop in @("WUServer","WUStatusServer","DoNotConnectToWindowsUpdateInternetLocations","DisableWindowsUpdateAccess","SetDisableUXWUAccess","ExcludeWUDriversInQualityUpdate")) {
        Remove-ItemProperty -Path $WU -Name $prop -ErrorAction SilentlyContinue
    }
    Remove-ItemProperty -Path $AU -Name "UseWUServer" -ErrorAction SilentlyContinue
    Set-RegValue $AU "NoAutoUpdate" 0
    Set-RegValue $AU "AUOptions" 4
    Set-RegValue $AU "AutoInstallMinorUpdates" 1

    $UX = "HKLM:\SOFTWARE\Microsoft\WindowsUpdate\UX\Settings"
    foreach ($prop in @("PauseUpdatesExpiryTime","PauseFeatureUpdatesEndTime","PauseQualityUpdatesEndTime")) {
        Remove-ItemProperty -Path $UX -Name $prop -ErrorAction SilentlyContinue
    }

    foreach ($svc in @("wuauserv", "bits", "cryptsvc", "UsoSvc", "TrustedInstaller")) {
        Set-Service -Name $svc -StartupType Automatic -ErrorAction SilentlyContinue
        Start-Service -Name $svc -ErrorAction SilentlyContinue
    }
    Write-Host "Windows Update repaired. Run Settings -> Windows Update to install patches." -ForegroundColor Green
}

function Apply-BrowserHardening {
    Write-Host "Hardening Edge, Chrome & Firefox Security Policies..." -ForegroundColor Cyan

    $Edge = "HKLM:\SOFTWARE\Policies\Microsoft\Edge"
    Set-RegValue $Edge "SmartScreenEnabled" 1
    Set-RegValue $Edge "SmartScreenPuaEnabled" 1
    Set-RegValue $Edge "PreventSmartScreenPromptOverride" 1
    Set-RegValue $Edge "PreventSmartScreenPromptOverrideForFiles" 1
    Set-RegValue $Edge "PasswordManagerEnabled" 0
    Set-RegValue $Edge "AutofillAddressEnabled" 0
    Set-RegValue $Edge "AutofillCreditCardEnabled" 0
    Set-RegValue $Edge "DefaultPopupsSetting" 2
    Set-RegValue $Edge "TrackingPrevention" 3
    Set-RegValue $Edge "ConfigureDoNotTrack" 1
    Set-RegValue $Edge "BlockThirdPartyCookies" 1
    Set-RegValue $Edge "SSLVersionMin" "tls1.2" "String"

    $Chrome = "HKLM:\SOFTWARE\Policies\Google\Chrome"
    Set-RegValue $Chrome "SafeBrowsingProtectionLevel" 2
    Set-RegValue $Chrome "SafeBrowsingExtendedReportingEnabled" 1
    Set-RegValue $Chrome "PasswordManagerEnabled" 0
    Set-RegValue $Chrome "AutofillAddressEnabled" 0
    Set-RegValue $Chrome "AutofillCreditCardEnabled" 0
    Set-RegValue $Chrome "DefaultPopupsSetting" 2
    Set-RegValue $Chrome "BlockThirdPartyCookies" 1
    Set-RegValue $Chrome "EnableDoNotTrack" 1

    $FF = "HKLM:\SOFTWARE\Policies\Mozilla\Firefox"
    Set-RegValue $FF "DisableAppUpdate" 0
    Set-RegValue $FF "OfferToSaveLogins" 0
    Set-RegValue $FF "PasswordManagerEnabled" 0
    Set-RegValue $FF "DisableTelemetry" 1
    Set-RegValue $FF "BlockAboutConfig" 0
    Set-RegValue "$FF\PopupBlocking" "Default" 1
    Set-RegValue "$FF\EnableTrackingProtection" "Value" 1
    Set-RegValue "$FF\EnableTrackingProtection" "Cryptomining" 1
    Set-RegValue "$FF\EnableTrackingProtection" "Fingerprinting" 1
    Write-Host "Edge, Chrome & Firefox hardened." -ForegroundColor Green
}

function Apply-RiskyServicesAndFeatures {
    param(
        [bool]$KeepIIS = $false,
        [bool]$KeepFTP = $false,
        [bool]$KeepSSH = $false
    )
    Write-Host "Disabling Risky Services & Legacy Windows Features..." -ForegroundColor Cyan

    $RiskyServices = New-Object System.Collections.Generic.List[string]
    @(
        "Telnet", "TlntSvr", "RemoteRegistry", "RemoteAccess",
        "SSDPSRV", "upnphost", "Fax", "SharedAccess",
        "SNMP", "SNMPTRAP", "WinRM", "lfsvc", "MapsBroker",
        "XblAuthManager", "XblGameSave", "XboxNetApiSvc", "XboxGipSvc",
        "TapiSrv", "bthserv", "RpcLocator", "NetTcpPortSharing",
        "PeerDistSvc", "PNRPsvc", "p2psvc", "p2pimsvc", "RasAuto", "RasMan",
        "SessionEnv", "TermService", "UmRdpService"
    ) | ForEach-Object { $RiskyServices.Add($_) }

    if (-not $KeepIIS) { $RiskyServices.Add("W3SVC"); $RiskyServices.Add("IISADMIN") }
    if (-not $KeepFTP) { $RiskyServices.Add("FTPSVC") }
    if (-not $KeepSSH) { $RiskyServices.Add("sshd"); $RiskyServices.Add("ssh-agent") }

    $rdpVal = (Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server" -Name fDenyTSConnections -ErrorAction SilentlyContinue).fDenyTSConnections
    if ($rdpVal -eq 0) {
        $RiskyServices.Remove("TermService") | Out-Null
        $RiskyServices.Remove("SessionEnv") | Out-Null
        $RiskyServices.Remove("UmRdpService") | Out-Null
    }

    foreach ($svc in $RiskyServices) {
        $s = Get-Service -Name $svc -ErrorAction SilentlyContinue
        if ($s) {
            Stop-Service -Name $svc -Force -ErrorAction SilentlyContinue
            Set-Service -Name $svc -StartupType Disabled -ErrorAction SilentlyContinue
        }
    }

    $RiskyFeatures = @("TelnetClient", "TFTP", "SMB1Protocol", "SimpleTCP", "MicrosoftWindowsPowerShellV2Root", "MicrosoftWindowsPowerShellV2")
    foreach ($feat in $RiskyFeatures) {
        $f = Get-WindowsOptionalFeature -Online -FeatureName $feat -ErrorAction SilentlyContinue
        if ($f -and $f.State -eq "Enabled") {
            Disable-WindowsOptionalFeature -Online -FeatureName $feat -NoRestart -ErrorAction SilentlyContinue | Out-Null
        }
    }
    ipconfig /flushdns | Out-Null
    Write-Host "Risky services and legacy features disabled." -ForegroundColor Green
}

function Show-HardenMenu {
    while ($true) {
        Show-Banner
        Write-Host "=== GOLD SYSTEM HARDENING MENU ===" -ForegroundColor Yellow
        Write-Host " [1] ONE-CLICK FULL GOLD HARDENING (Asks README Service Questions First)"
        Write-Host " [2] Account, Password, Lockout & User Rights Assignments"
        Write-Host " [3] Audit Policies, PowerShell Logging & Event Log Sizes"
        Write-Host " [4] Harden Windows Firewall (All Profiles)"
        Write-Host " [5] Deep CIS Registry, UAC, LSA, SMB & Network Hardening"
        Write-Host " [6] Harden Defender & Wipe Malicious Exclusions"
        Write-Host " [7] Repair Windows Update Sabotage & Start Update Services"
        Write-Host " [8] Harden Browsers (Edge, Chrome & Firefox)"
        Write-Host " [9] Disable Risky Services & Legacy Features (SMBv1, Telnet, PSv2)"
        Write-Host " [0] Back to Main Menu"
        Write-Host ""
        $choice = Read-Host "Choose an option"

        switch ($choice) {
            "1" {
                $rdpAns = Read-Host "Does README require Remote Desktop (RDP)? (y/n)"
                $iisAns = Read-Host "Does README require IIS Web Server? (y/n)"
                $ftpAns = Read-Host "Does README require FTP Server? (y/n)"
                $sshAns = Read-Host "Does README require OpenSSH Server? (y/n)"
                $smbAns = Read-Host "Does README require File Sharing (SMB)? (y/n)"

                $disableRdp = ($rdpAns -ne "y" -and $rdpAns -ne "Y")
                $keepIIS    = ($iisAns -eq "y" -or $iisAns -eq "Y")
                $keepFTP    = ($ftpAns -eq "y" -or $ftpAns -eq "Y")
                $keepSSH    = ($sshAns -eq "y" -or $sshAns -eq "Y")
                $disableSMB = ($smbAns -ne "y" -and $smbAns -ne "Y")

                Start-Transcript -Path "$OutDir\hardening_gold_log.txt" -Append | Out-Null
                Apply-AccountAndUserRights -DisableRDP $disableRdp
                Apply-AuditAndLogs
                Apply-Firewall
                Apply-DeepRegistryHardening -DisableRDP $disableRdp -DisableFileSharing $disableSMB
                Apply-DefenderAndClearExclusions
                Repair-WindowsUpdateSabotage
                Apply-BrowserHardening
                Apply-RiskyServicesAndFeatures -KeepIIS $keepIIS -KeepFTP $keepFTP -KeepSSH $keepSSH
                Stop-Transcript | Out-Null
                Write-Host "`nALL GOLD BASELINE HARDENING COMPLETE!" -ForegroundColor Green
                Wait-Key
            }
            "2" {
                $rdpAns = Read-Host "Does README require RDP? (y/n)"
                Apply-AccountAndUserRights -DisableRDP ($rdpAns -ne "y" -and $rdpAns -ne "Y")
                Wait-Key
            }
            "3" { Apply-AuditAndLogs; Wait-Key }
            "4" { Apply-Firewall; Wait-Key }
            "5" {
                $rdpAns = Read-Host "Does README require RDP? (y/n)"
                $smbAns = Read-Host "Does README require File Sharing (SMB)? (y/n)"
                Apply-DeepRegistryHardening -DisableRDP ($rdpAns -ne "y" -and $rdpAns -ne "Y") -DisableFileSharing ($smbAns -ne "y" -and $smbAns -ne "Y")
                Wait-Key
            }
            "6" {
                Apply-DefenderAndClearExclusions
                $scan = Read-Host "Run Defender signature update + Quick Scan now? (y/n)"
                if ($scan -eq "y" -or $scan -eq "Y") {
                    Update-MpSignature -ErrorAction SilentlyContinue
                    Start-MpScan -ScanType QuickScan -ErrorAction SilentlyContinue
                    Write-Host "Defender Quick Scan finished." -ForegroundColor Green
                }
                Wait-Key
            }
            "7" { Repair-WindowsUpdateSabotage; Wait-Key }
            "8" { Apply-BrowserHardening; Wait-Key }
            "9" {
                $iisAns = Read-Host "Keep IIS? (y/n)"
                $ftpAns = Read-Host "Keep FTP? (y/n)"
                $sshAns = Read-Host "Keep OpenSSH? (y/n)"
                Apply-RiskyServicesAndFeatures -KeepIIS ($iisAns -eq "y" -or $iisAns -eq "Y") -KeepFTP ($ftpAns -eq "y" -or $ftpAns -eq "Y") -KeepSSH ($sshAns -eq "y" -or $sshAns -eq "Y")
                Wait-Key
            }
            "0" { return }
            default { Write-Host "Invalid choice." -ForegroundColor Red; Start-Sleep -Seconds 1 }
        }
    }
}

function Invoke-ReadmeUserAuditor {
    Write-Host "Paste usernames separated by commas (example: alice, bob, charlie)" -ForegroundColor Cyan
    $adminInput = Read-Host "Authorized ADMINISTRATORS from README"
    $userInput  = Read-Host "Authorized STANDARD USERS from README"

    $authAdmins = @($adminInput -split "," | ForEach-Object { $_.Trim() } | Where-Object { $_ -ne "" })
    $authUsers  = @($userInput  -split "," | ForEach-Object { $_.Trim() } | Where-Object { $_ -ne "" })
    $allAuth    = @($authAdmins + $authUsers | Select-Object -Unique)

    $systemBuiltIns = @("Administrator", "Guest", "DefaultAccount", "WDAGUtilityAccount")
    $existingUsers  = Get-LocalUser | Where-Object { $systemBuiltIns -notcontains $_.Name }
    $currentAdmins  = @(Get-LocalGroupMember -Group "Administrators" -ErrorAction SilentlyContinue | ForEach-Object { ($_.Name -split "\\")[-1] })

    $unauthUsers   = @($existingUsers | Where-Object { $allAuth -notcontains $_.Name } | Select-Object -ExpandProperty Name)
    $missingUsers  = @($allAuth | Where-Object { ($existingUsers.Name) -notcontains $_ })
    $shouldDemote  = @($currentAdmins | Where-Object { $systemBuiltIns -notcontains $_ -and $authAdmins -notcontains $_ -and $allAuth -contains $_ })
    $shouldPromote = @($authAdmins | Where-Object { $currentAdmins -notcontains $_ -and ($existingUsers.Name) -contains $_ })

    Write-Host "`n--- README AUDIT RESULTS ---" -ForegroundColor Yellow
    Write-Host "Unauthorized Users (DELETE):  $($unauthUsers -join ', ')" -ForegroundColor Red
    Write-Host "Missing Users (CREATE):       $($missingUsers -join ', ')" -ForegroundColor Yellow
    Write-Host "Wrong Admins (DEMOTE):        $($shouldDemote -join ', ')" -ForegroundColor Magenta
    Write-Host "Missing Admins (PROMOTE):     $($shouldPromote -join ', ')" -ForegroundColor Cyan

    $fix = Read-Host "`nAuto-fix ALL of the above discrepancies now? (y/n)"
    if ($fix -eq "y" -or $fix -eq "Y") {
        $defaultPass = $null
        if ($missingUsers.Count -gt 0) {
            $defaultPass = Read-Host "Enter a strong password for newly created users" -AsSecureString
        }
        foreach ($u in $unauthUsers) {
            if ($u -ne $env:USERNAME) {
                Remove-LocalUser -Name $u -ErrorAction SilentlyContinue
                Write-Host "Deleted unauthorized user: $u" -ForegroundColor Red
            }
        }
        foreach ($u in $missingUsers) {
            New-LocalUser -Name $u -Password $defaultPass -FullName $u -ErrorAction SilentlyContinue | Out-Null
            Add-LocalGroupMember -Group "Users" -Member $u -ErrorAction SilentlyContinue
            if ($authAdmins -contains $u) {
                Add-LocalGroupMember -Group "Administrators" -Member $u -ErrorAction SilentlyContinue
            }
            Write-Host "Created missing user: $u" -ForegroundColor Green
        }
        foreach ($u in $shouldDemote) {
            if ($u -ne $env:USERNAME) {
                Remove-LocalGroupMember -Group "Administrators" -Member $u -ErrorAction SilentlyContinue
                Add-LocalGroupMember -Group "Users" -Member $u -ErrorAction SilentlyContinue
                Write-Host "Demoted to Standard User: $u" -ForegroundColor Magenta
            }
        }
        foreach ($u in $shouldPromote) {
            Add-LocalGroupMember -Group "Administrators" -Member $u -ErrorAction SilentlyContinue
            Write-Host "Promoted to Administrator: $u" -ForegroundColor Cyan
        }
        Write-Host "Auto-fix complete." -ForegroundColor Green
    }
}

function Show-UsersMenu {
    while ($true) {
        Show-Banner
        Write-Host "=== INTERACTIVE USERS & GROUPS WIZARD ===" -ForegroundColor Yellow
        Write-Host " [1] SMART README USER AUDITOR (Paste README Users -> Auto-Diff & Fix)"
        Write-Host " [2] List All Local Users (With SID, Enabled & Password Flags)"
        Write-Host " [3] List All Local Groups & Members"
        Write-Host " [4] Create a New Local User"
        Write-Host " [5] Delete an Unauthorized User"
        Write-Host " [6] Enable or Disable a User"
        Write-Host " [7] Promote / Demote Administrator"
        Write-Host " [8] Change Password (Single User or Bulk All Other Users)"
        Write-Host " [9] Manage Custom Groups (Create / Add / Remove / Delete Group)"
        Write-Host " [0] Back to Main Menu"
        Write-Host ""
        $choice = Read-Host "Choose an option"

        switch ($choice) {
            "1" { Invoke-ReadmeUserAuditor; Wait-Key }
            "2" {
                Get-LocalUser | Select-Object Name, Enabled, PasswordRequired, PasswordExpires, LastLogon, SID | Format-Table -AutoSize
                Wait-Key
            }
            "3" {
                Get-LocalGroup | ForEach-Object {
                    $g = $_.Name
                    $members = (Get-LocalGroupMember -Group $g -ErrorAction SilentlyContinue | ForEach-Object { $_.Name }) -join ", "
                    if ($members) {
                        Write-Host "[$g]: " -ForegroundColor Cyan -NoNewline
                        Write-Host $members
                    }
                }
                Wait-Key
            }
            "4" {
                $u = Read-Host "Enter new username"
                $p = Read-Host "Enter strong password" -AsSecureString
                try {
                    New-LocalUser -Name $u -Password $p -FullName $u -ErrorAction Stop | Out-Null
                    Add-LocalGroupMember -Group "Users" -Member $u -ErrorAction SilentlyContinue
                    Write-Host "User '$u' created." -ForegroundColor Green
                } catch { Write-Host "Failed: $_" -ForegroundColor Red }
                Wait-Key
            }
            "5" {
                Get-LocalUser | Select-Object Name, Enabled | Format-Table -AutoSize
                $u = Read-Host "Enter username to DELETE"
                if ($u -eq $env:USERNAME) {
                    Write-Host "Cannot delete current logged-in user." -ForegroundColor Red
                } else {
                    $c = Read-Host "Confirm delete '$u'? (y/n)"
                    if ($c -eq "y" -or $c -eq "Y") {
                        Remove-LocalUser -Name $u -ErrorAction SilentlyContinue
                        Write-Host "User '$u' deleted." -ForegroundColor Green
                    }
                }
                Wait-Key
            }
            "6" {
                Get-LocalUser | Select-Object Name, Enabled | Format-Table -AutoSize
                $u = Read-Host "Enter username"
                $act = Read-Host "Type [E] Enable or [D] Disable"
                if ($act -eq "E" -or $act -eq "e") { Enable-LocalUser -Name $u -ErrorAction SilentlyContinue; Write-Host "Enabled." -ForegroundColor Green }
                elseif ($act -eq "D" -or $act -eq "d") { Disable-LocalUser -Name $u -ErrorAction SilentlyContinue; Write-Host "Disabled." -ForegroundColor Green }
                Wait-Key
            }
            "7" {
                Write-Host "Current Administrators:" -ForegroundColor Cyan
                Get-LocalGroupMember -Group "Administrators" | Format-Table Name, ObjectClass -AutoSize
                $u = Read-Host "Enter username"
                $act = Read-Host "Type [A] Make Admin or [R] Remove from Admins"
                if ($act -eq "A" -or $act -eq "a") { Add-LocalGroupMember -Group "Administrators" -Member $u -ErrorAction SilentlyContinue; Write-Host "Promoted." -ForegroundColor Green }
                elseif ($act -eq "R" -or $act -eq "r") { Remove-LocalGroupMember -Group "Administrators" -Member $u -ErrorAction SilentlyContinue; Write-Host "Demoted." -ForegroundColor Green }
                Wait-Key
            }
            "8" {
                Write-Host " [1] Change ONE user's password"
                Write-Host " [2] Bulk-set a strong password for ALL other enabled users"
                Write-Host " [3] Force ALL other enabled users to change password at next logon"
                $sub = Read-Host "Choose"
                if ($sub -eq "1") {
                    $u = Read-Host "Username"
                    $p = Read-Host "New strong password" -AsSecureString
                    Set-LocalUser -Name $u -Password $p -PasswordNeverExpires $false -ErrorAction SilentlyContinue
                    Write-Host "Password updated." -ForegroundColor Green
                } elseif ($sub -eq "2") {
                    $p = Read-Host "Strong password for all other enabled users" -AsSecureString
                    Get-LocalUser | Where-Object { $_.Enabled -eq $true -and $_.Name -ne $env:USERNAME -and $_.Name -notin @("Administrator","Guest","DefaultAccount","WDAGUtilityAccount") } | ForEach-Object {
                        Set-LocalUser -Name $_.Name -Password $p -PasswordNeverExpires $false -ErrorAction SilentlyContinue
                        Write-Host "Updated: $($_.Name)" -ForegroundColor Green
                    }
                } elseif ($sub -eq "3") {
                    Get-LocalUser | Where-Object { $_.Enabled -eq $true -and $_.Name -ne $env:USERNAME -and $_.Name -notin @("Administrator","Guest","DefaultAccount","WDAGUtilityAccount") } | ForEach-Object {
                        net user $_.Name /logonpasswordchg:yes | Out-Null
                        Write-Host "Forced next-logon password change: $($_.Name)" -ForegroundColor Green
                    }
                }
                Wait-Key
            }
            "9" {
                Write-Host " [1] Create group  [2] Add member  [3] Remove member  [4] Delete group"
                $sub = Read-Host "Choose"
                if ($sub -eq "1") { $g = Read-Host "Group name"; New-LocalGroup -Name $g -ErrorAction SilentlyContinue | Out-Null; Write-Host "Created." -ForegroundColor Green }
                elseif ($sub -eq "2") { $g = Read-Host "Group"; $u = Read-Host "User"; Add-LocalGroupMember -Group $g -Member $u -ErrorAction SilentlyContinue; Write-Host "Added." -ForegroundColor Green }
                elseif ($sub -eq "3") { $g = Read-Host "Group"; $u = Read-Host "User"; Remove-LocalGroupMember -Group $g -Member $u -ErrorAction SilentlyContinue; Write-Host "Removed." -ForegroundColor Green }
                elseif ($sub -eq "4") { $g = Read-Host "Group"; Remove-LocalGroup -Name $g -ErrorAction SilentlyContinue; Write-Host "Deleted." -ForegroundColor Green }
                Wait-Key
            }
            "0" { return }
            default { Write-Host "Invalid choice." -ForegroundColor Red; Start-Sleep -Seconds 1 }
        }
    }
}

function Show-ThreatHunterMenu {
    while ($true) {
        Show-Banner
        Write-Host "=== MALWARE, PERSISTENCE & BACKDOOR HUNTER ===" -ForegroundColor Yellow
        Write-Host " [1] Hunt Registry Run Keys, Winlogon Hijacks & IFEO (Sticky Keys Backdoors)"
        Write-Host " [2] Hunt Non-Microsoft Scheduled Tasks (With Option to Delete)"
        Write-Host " [3] Hunt Listening Ports & Active Connections + Process Paths (With Kill)"
        Write-Host " [4] Hunt WMI Permanent Event Subscriptions & Unquoted Service Paths"
        Write-Host " [5] Audit Suspicious Inbound Firewall ALLOW Rules (With Option to Disable)"
        Write-Host " [6] Inspect & Reset Hosts File to Clean Default"
        Write-Host " [7] Hunt Suspicious Non-System Services (Running from Users/Temp/ProgramData)"
        Write-Host " [0] Back to Main Menu"
        Write-Host ""
        $choice = Read-Host "Choose an option"

        switch ($choice) {
            "1" {
                Write-Host "--- Registry Run & RunOnce Keys ---" -ForegroundColor Yellow
                $runPaths = @(
                    "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
                    "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
                    "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
                    "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
                    "HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run"
                )
                foreach ($rp in $runPaths) {
                    if (Test-Path $rp) {
                        $props = Get-ItemProperty $rp
                        $props.PSObject.Properties | Where-Object { $_.Name -notmatch "^PS" } | ForEach-Object {
                            Write-Host "[$rp] $($_.Name) = $($_.Value)" -ForegroundColor Cyan
                        }
                    }
                }

                Write-Host "`n--- Winlogon Shell & Userinit ---" -ForegroundColor Yellow
                Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" | Select-Object Shell, Userinit, AutoAdminLogon, DefaultUserName | Format-List

                Write-Host "--- IFEO Debugger Backdoors (e.g., sethc.exe / utilman.exe) ---" -ForegroundColor Yellow
                Get-ChildItem "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options" -ErrorAction SilentlyContinue | ForEach-Object {
                    $dbg = (Get-ItemProperty $_.PSPath -Name "Debugger" -ErrorAction SilentlyContinue).Debugger
                    if ($dbg) {
                        Write-Host "BACKDOOR ALERT: $($_.PSChildName) -> $dbg" -ForegroundColor Red
                    }
                }
                Wait-Key
            }
            "2" {
                Write-Host "--- Non-Microsoft Scheduled Tasks ---" -ForegroundColor Yellow
                $tasks = Get-ScheduledTask | Where-Object { $_.TaskPath -notlike "\Microsoft\*" } | ForEach-Object {
                    [PSCustomObject]@{
                        TaskName = $_.TaskName
                        TaskPath = $_.TaskPath
                        State    = $_.State
                        Command  = ($_.Actions | ForEach-Object { "$($_.Execute) $($_.Arguments)" }) -join "; "
                    }
                }
                $tasks | Format-Table -Wrap -AutoSize
                $tasks | Export-Csv "$OutDir\hunt_scheduled_tasks.csv" -NoTypeInformation
                $del = Read-Host "Enter exact TaskName to unregister/delete (or press Enter to skip)"
                if ($del) {
                    Unregister-ScheduledTask -TaskName $del -Confirm:$false -ErrorAction SilentlyContinue
                    Write-Host "Task '$del' removed." -ForegroundColor Green
                }
                Wait-Key
            }
            "3" {
                Write-Host "--- Listening TCP Ports & Executable Paths ---" -ForegroundColor Yellow
                $conns = Get-NetTCPConnection -State Listen | ForEach-Object {
                    $proc = Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue
                    [PSCustomObject]@{
                        Port    = $_.LocalPort
                        Address = $_.LocalAddress
                        PID     = $_.OwningProcess
                        Process = $proc.ProcessName
                        Path    = $proc.Path
                    }
                } | Sort-Object Port
                $conns | Format-Table -AutoSize
                $conns | Export-Csv "$OutDir\hunt_listening_ports.csv" -NoTypeInformation
                $killPid = Read-Host "Enter PID to terminate (or press Enter to skip)"
                if ($killPid) {
                    Stop-Process -Id $killPid -Force -ErrorAction SilentlyContinue
                    Write-Host "Process $killPid terminated." -ForegroundColor Green
                }
                Wait-Key
            }
            "4" {
                Write-Host "--- WMI Permanent Event Consumers ---" -ForegroundColor Yellow
                Get-CimInstance -Namespace root\subscription -ClassName __EventConsumer -ErrorAction SilentlyContinue | Format-List Name, CommandLineTemplate, ExecutablePath

                Write-Host "--- Unquoted Service Paths ---" -ForegroundColor Yellow
                Get-CimInstance Win32_Service | Where-Object {
                    $_.PathName -and $_.PathName -notlike '"*' -and $_.PathName -like "* *" -and $_.PathName -notlike "C:\Windows\system32\*"
                } | Select-Object Name, StartMode, State, PathName | Format-Table -Wrap
                Wait-Key
            }
            "5" {
                Write-Host "--- Enabled Inbound ALLOW Firewall Rules (Non-Core) ---" -ForegroundColor Yellow
                $rules = Get-NetFirewallRule -Direction Inbound -Action Allow -Enabled True -ErrorAction SilentlyContinue |
                    Where-Object { $_.DisplayGroup -notmatch "Core Networking|Windows Defender" } |
                    ForEach-Object {
                        $pf = $_ | Get-NetFirewallPortFilter -ErrorAction SilentlyContinue
                        [PSCustomObject]@{
                            Name        = $_.Name
                            DisplayName = $_.DisplayName
                            Port        = ($pf.LocalPort -join ",")
                            Protocol    = $pf.Protocol
                        }
                    }
                $rules | Format-Table -AutoSize
                $rules | Export-Csv "$OutDir\hunt_firewall_allow.csv" -NoTypeInformation
                $dis = Read-Host "Enter DisplayName wildcard to disable (example: *Netcat*, or Enter to skip)"
                if ($dis) {
                    Disable-NetFirewallRule -DisplayName $dis -ErrorAction SilentlyContinue
                    Write-Host "Matching rules disabled." -ForegroundColor Green
                }
                Wait-Key
            }
            "6" {
                $hostsPath = "$env:SystemRoot\System32\drivers\etc\hosts"
                Write-Host "--- Current Hosts File ---" -ForegroundColor Yellow
                Get-Content $hostsPath
                $rst = Read-Host "`nReset hosts file to clean Windows default? (y/n)"
                if ($rst -eq "y" -or $rst -eq "Y") {
                    Copy-Item $hostsPath "$OutDir\hosts_before_reset.txt" -Force
                    "127.0.0.1 localhost" | Out-File -FilePath $hostsPath -Encoding ASCII -Force
                    ipconfig /flushdns | Out-Null
                    Write-Host "Hosts file reset (backup saved in $OutDir)." -ForegroundColor Green
                }
                Wait-Key
            }
            "7" {
                Write-Host "--- Services Running From Suspicious Paths ---" -ForegroundColor Yellow
                Get-CimInstance Win32_Service | Where-Object {
                    $_.PathName -match "C:\\Users|C:\\Temp|C:\\ProgramData|AppData|Public|nc\.exe|ncat|powershell|cmd\.exe"
                } | Select-Object Name, DisplayName, State, StartMode, PathName | Format-Table -Wrap
                Wait-Key
            }
            "0" { return }
            default { Write-Host "Invalid choice." -ForegroundColor Red; Start-Sleep -Seconds 1 }
        }
    }
}

function Get-InstalledSoftware {
    $paths = @(
        "HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*",
        "HKLM:\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*",
        "HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*"
    )
    Get-ItemProperty $paths -ErrorAction SilentlyContinue |
        Where-Object { $_.DisplayName } |
        Select-Object DisplayName, DisplayVersion, Publisher, UninstallString |
        Sort-Object DisplayName -Unique
}

function Show-MediaGamesMenu {
    while ($true) {
        Show-Banner
        Write-Host "=== PROHIBITED FILES, IMAGES, GAMES & TOOLS SCANNER ===" -ForegroundColor Yellow
        Write-Host " [1] Scan Images in C:\Users (jpg, png, gif, bmp, webp, svg, heic)"
        Write-Host " [2] Scan Audio & Video in C:\Users (mp3, mp4, avi, mkv, wav, mov)"
        Write-Host " [3] Scan Games (Win32 Apps, Microsoft Store Games, Folders & Shortcuts)"
        Write-Host " [4] Scan Hacking Tools, P2P Torrents, Remote Access & Scripts"
        Write-Host " [5] Remove a Microsoft Store Game/App Package (Appx)"
        Write-Host " [6] Delete a Single File by Full Path"
        Write-Host " [7] Bulk-Delete ALL Files Listed in a Scan CSV (Careful!)"
        Write-Host " [0] Back to Main Menu"
        Write-Host ""
        $choice = Read-Host "Choose an option"

        switch ($choice) {
            "1" {
                Write-Host "Scanning C:\Users for images..." -ForegroundColor Cyan
                $ext = @("*.jpg","*.jpeg","*.png","*.gif","*.bmp","*.webp","*.tiff","*.ico","*.svg","*.heic")
                $res = Get-ChildItem -Path "C:\Users" -Include $ext -Recurse -Force -ErrorAction SilentlyContinue |
                    Where-Object { $_.FullName -notlike "*AppData*" } |
                    Select-Object FullName, Length, LastWriteTime
                $res | Export-Csv "$OutDir\scan_images.csv" -NoTypeInformation
                $res | Format-Table -AutoSize
                Write-Host "Found $($res.Count) image(s). Saved to $OutDir\scan_images.csv" -ForegroundColor Green
                Wait-Key
            }
            "2" {
                Write-Host "Scanning C:\Users for audio & video..." -ForegroundColor Cyan
                $ext = @("*.mp3","*.mp4","*.avi","*.mkv","*.wav","*.flac","*.mov","*.wmv","*.ogg","*.m4a","*.webm")
                $res = Get-ChildItem -Path "C:\Users" -Include $ext -Recurse -Force -ErrorAction SilentlyContinue |
                    Where-Object { $_.FullName -notlike "*AppData*" } |
                    Select-Object FullName, Length, LastWriteTime
                $res | Export-Csv "$OutDir\scan_media.csv" -NoTypeInformation
                $res | Format-Table -AutoSize
                Write-Host "Found $($res.Count) media file(s). Saved to $OutDir\scan_media.csv" -ForegroundColor Green
                Wait-Key
            }
            "3" {
                Write-Host "Scanning for installed games, launchers & Store apps..." -ForegroundColor Cyan
                $gameRegex = "Steam|Epic Games|Roblox|Minecraft|Riot|Valorant|League of Legends|Origin|EA App|Ubisoft|Battle\.net|GOG|Freeciv|Solitaire|Mahjong|Minesweeper|Chess|SuperTux|Doom|Quake|Poker|Tetris|Candy|Xbox|Game|Sudoku|Pinball|AisleRiot|NetHack|0 A\.D\."

                Write-Host "`n--- Installed Win32 Games ---" -ForegroundColor Yellow
                $win32Games = Get-InstalledSoftware | Where-Object { $_.DisplayName -match $gameRegex }
                $win32Games | Format-Table DisplayName, Publisher -AutoSize
                $win32Games | Export-Csv "$OutDir\scan_games_win32.csv" -NoTypeInformation

                Write-Host "--- Installed Store (Appx) Games ---" -ForegroundColor Yellow
                $appxGames = Get-AppxPackage -AllUsers | Where-Object { $_.Name -match $gameRegex } | Select-Object Name, PackageFullName
                $appxGames | Format-Table Name -AutoSize
                $appxGames | Export-Csv "$OutDir\scan_games_appx.csv" -NoTypeInformation

                Write-Host "--- Game Folders & Shortcuts ---" -ForegroundColor Yellow
                $gameFiles = foreach ($root in @("C:\Users", "C:\Program Files", "C:\Program Files (x86)", "C:\Games")) {
                    if (Test-Path $root) {
                        Get-ChildItem -Path $root -Depth 3 -ErrorAction SilentlyContinue |
                            Where-Object { $_.Name -match $gameRegex -and $_.FullName -notlike "*AppData*" } |
                            Select-Object FullName
                    }
                }
                $gameFiles | Format-Table -AutoSize
                $gameFiles | Export-Csv "$OutDir\scan_games_paths.csv" -NoTypeInformation
                Write-Host "Game scan saved to $OutDir." -ForegroundColor Green
                Wait-Key
            }
            "4" {
                Write-Host "Scanning for hacking tools, P2P clients & suspicious files..." -ForegroundColor Cyan
                $toolRegex = "Wireshark|Nmap|Zenmap|Ophcrack|Cain|John|Hashcat|Metasploit|Netcat|Ncat|Hydra|Aircrack|BitTorrent|uTorrent|qBittorrent|Deluge|Transmission|Tor Browser|TeamViewer|AnyDesk|VNC|TightVNC|UltraVNC|PuTTY|FileZilla|Angry IP|Burp|Fiddler|Mimikatz|PsExec|Process Hacker|CCleaner|iTunes|Spotify|Discord|WinRAR|Cheat Engine|KMSpico"
                Write-Host "`n--- Suspicious Installed Software ---" -ForegroundColor Yellow
                $badSoft = Get-InstalledSoftware | Where-Object { $_.DisplayName -match $toolRegex }
                $badSoft | Format-Table DisplayName, Publisher -AutoSize
                $badSoft | Export-Csv "$OutDir\scan_tools_software.csv" -NoTypeInformation

                Write-Host "--- Executables, Scripts, Captures & Archives in C:\Users ---" -ForegroundColor Yellow
                $ext = @("*.pcap","*.pcapng","*.exe","*.bat","*.ps1","*.vbs","*.py","*.msi","*.zip","*.rar","*.7z","*.torrent","*.iso")
                $badFiles = Get-ChildItem -Path "C:\Users" -Include $ext -Recurse -Force -ErrorAction SilentlyContinue |
                    Where-Object { $_.FullName -notlike "*AppData*" -and $_.Name -ne "charliekirk.ps1" } |
                    Select-Object FullName, Length, LastWriteTime
                $badFiles | Format-Table -AutoSize
                $badFiles | Export-Csv "$OutDir\scan_tools_files.csv" -NoTypeInformation
                Write-Host "Tool scan saved to $OutDir." -ForegroundColor Green
                Wait-Key
            }
            "5" {
                $pkg = Read-Host "Enter Appx wildcard to remove (example: *Solitaire* or *Xbox*)"
                if ($pkg) {
                    Get-AppxPackage -AllUsers $pkg | Remove-AppxPackage -AllUsers -ErrorAction SilentlyContinue
                    Get-AppxProvisionedPackage -Online | Where-Object { $_.DisplayName -like $pkg } | Remove-AppxProvisionedPackage -Online -ErrorAction SilentlyContinue | Out-Null
                    Write-Host "Removal attempted for '$pkg'." -ForegroundColor Green
                }
                Wait-Key
            }
            "6" {
                $fp = Read-Host "Paste full path of file to delete"
                if (Test-Path $fp) {
                    $c = Read-Host "Permanently delete '$fp'? (y/n)"
                    if ($c -eq "y" -or $c -eq "Y") {
                        Remove-Item -Path $fp -Force -ErrorAction SilentlyContinue
                        Write-Host "Deleted." -ForegroundColor Green
                    }
                } else { Write-Host "File not found." -ForegroundColor Red }
                Wait-Key
            }
            "7" {
                Get-ChildItem "$OutDir\scan_*.csv" -ErrorAction SilentlyContinue | Select-Object Name | Format-Table -AutoSize
                $csvName = Read-Host "Enter CSV filename from above (example: scan_media.csv)"
                $csvPath = Join-Path $OutDir $csvName
                if (Test-Path $csvPath) {
                    $rows = Import-Csv $csvPath
                    Write-Host "Files queued for deletion:" -ForegroundColor Yellow
                    $rows | Select-Object FullName | Format-Table -AutoSize
                    $c = Read-Host "Type DELETE to permanently remove all $($rows.Count) files"
                    if ($c -eq "DELETE") {
                        foreach ($r in $rows) {
                            if ($r.FullName -and (Test-Path $r.FullName)) {
                                Remove-Item -Path $r.FullName -Force -ErrorAction SilentlyContinue
                                Write-Host "Deleted: $($r.FullName)" -ForegroundColor Red
                            }
                        }
                    }
                } else { Write-Host "CSV not found." -ForegroundColor Red }
                Wait-Key
            }
            "0" { return }
            default { Write-Host "Invalid choice." -ForegroundColor Red; Start-Sleep -Seconds 1 }
        }
    }
}

function Convert-Rot13 {
    param([string]$InputText)
    $chars = $InputText.ToCharArray() | ForEach-Object {
        $code = [int]$_
        if ($code -ge 65 -and $code -le 90) { [char]((($code - 65 + 13) % 26) + 65) }
        elseif ($code -ge 97 -and $code -le 122) { [char]((($code - 97 + 13) % 26) + 97) }
        else { $_ }
    }
    -join $chars
}

function Show-ForensicsMenu {
    while ($true) {
        Show-Banner
        Write-Host "=== FORENSICS SUPER-HELPER ===" -ForegroundColor Yellow
        Write-Host " [1] Search for a Keyword / Flag Inside Files (Custom Path or C:\Users)"
        Write-Host " [2] Find Hidden Files, Alternate Data Streams (ADS) & Recent Files"
        Write-Host " [3] Security Event Log Investigator (Logons, Created Users, Log Clears)"
        Write-Host " [4] Crypto & Hash Toolkit (MD5, SHA1, SHA256, Base64, Hex, ROT13)"
        Write-Host " [5] User SID Lookup Table & Recycle Bin Inspector"
        Write-Host " [6] View PowerShell History, Browser Bookmarks & User Folders"
        Write-Host " [0] Back to Main Menu"
        Write-Host ""
        $choice = Read-Host "Choose an option"

        switch ($choice) {
            "1" {
                $path = Read-Host "Enter folder to search (press Enter for C:\Users)"
                if (-not $path) { $path = "C:\Users" }
                $kw = Read-Host "Enter text or keyword to find"
                if ($kw) {
                    Write-Host "Searching $path for '$kw'..." -ForegroundColor Cyan
                    $ext = @("*.txt","*.log","*.csv","*.xml","*.json","*.ini","*.cfg","*.html","*.ps1","*.bat","*.py","*.md","*.conf")
                    Get-ChildItem -Path $path -Include $ext -Recurse -Force -ErrorAction SilentlyContinue |
                        Where-Object { $_.FullName -notlike "*AppData*" } |
                        Select-String -Pattern $kw -SimpleMatch -ErrorAction SilentlyContinue |
                        Select-Object Path, LineNumber, Line |
                        Format-Table -Wrap
                }
                Wait-Key
            }
            "2" {
                Write-Host "--- Hidden Files in C:\Users ---" -ForegroundColor Yellow
                Get-ChildItem -Path "C:\Users" -Attributes Hidden -Recurse -Force -ErrorAction SilentlyContinue |
                    Where-Object { $_.FullName -notlike "*AppData*" } |
                    Select-Object FullName, LastWriteTime | Format-Table -AutoSize

                Write-Host "--- Alternate Data Streams (ADS) in C:\Users ---" -ForegroundColor Yellow
                Get-ChildItem -Path "C:\Users" -File -Recurse -Force -ErrorAction SilentlyContinue |
                    Where-Object { $_.FullName -notlike "*AppData*" } |
                    ForEach-Object { Get-Item -Path $_.FullName -Stream * -ErrorAction SilentlyContinue } |
                    Where-Object { $_.Stream -ne ':$DATA' -and $_.Stream -ne 'Zone.Identifier' } |
                    Select-Object FileName, Stream, Length | Format-Table -AutoSize

                Write-Host "--- Files Modified in Last 7 Days ---" -ForegroundColor Yellow
                $cutoff = (Get-Date).AddDays(-7)
                Get-ChildItem -Path "C:\Users" -File -Recurse -Force -ErrorAction SilentlyContinue |
                    Where-Object { $_.LastWriteTime -gt $cutoff -and $_.FullName -notlike "*AppData*" } |
                    Sort-Object LastWriteTime -Descending |
                    Select-Object -First 25 FullName, LastWriteTime | Format-Table -AutoSize
                Wait-Key
            }
            "3" {
                Write-Host "Security Events (4624=Logon, 4625=Fail, 4720=NewUser, 4726=DelUser, 4732=GroupAdd, 1102=LogClear):" -ForegroundColor Cyan
                Get-WinEvent -FilterHashtable @{LogName="Security"; Id=4624,4625,4720,4726,4732,1102} -MaxEvents 30 -ErrorAction SilentlyContinue |
                    Select-Object TimeCreated, Id, @{n="Summary";e={($_.Message -split "`r?`n")[0]}} |
                    Format-Table -AutoSize -Wrap
                Wait-Key
            }
            "4" {
                Write-Host " [1] File Hashes (MD5 + SHA1 + SHA256)"
                Write-Host " [2] Decode Base64"
                Write-Host " [3] Encode Base64"
                Write-Host " [4] Decode Hex to Text"
                Write-Host " [5] ROT13 Encode / Decode"
                $sub = Read-Host "Choose"
                if ($sub -eq "1") {
                    $fp = Read-Host "Full file path"
                    if (Test-Path $fp) {
                        Get-FileHash -Path $fp -Algorithm MD5 | Format-Table Algorithm, Hash -AutoSize
                        Get-FileHash -Path $fp -Algorithm SHA1 | Format-Table Algorithm, Hash -AutoSize
                        Get-FileHash -Path $fp -Algorithm SHA256 | Format-Table Algorithm, Hash -AutoSize
                    } else { Write-Host "File not found." -ForegroundColor Red }
                } elseif ($sub -eq "2") {
                    $b64 = Read-Host "Paste Base64 string"
                    try { Write-Host "Decoded: $([System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String($b64)))" -ForegroundColor Green }
                    catch { Write-Host "Invalid Base64." -ForegroundColor Red }
                } elseif ($sub -eq "3") {
                    $txt = Read-Host "Plain text"
                    Write-Host "Encoded: $([System.Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($txt)))" -ForegroundColor Green
                } elseif ($sub -eq "4") {
                    $hex = (Read-Host "Paste hex string") -replace "[^0-9A-Fa-f]", ""
                    try {
                        $bytes = for ($i = 0; $i -lt $hex.Length; $i += 2) { [Convert]::ToByte($hex.Substring($i, 2), 16) }
                        Write-Host "Decoded: $([System.Text.Encoding]::UTF8.GetString($bytes))" -ForegroundColor Green
                    } catch { Write-Host "Invalid Hex." -ForegroundColor Red }
                } elseif ($sub -eq "5") {
                    $txt = Read-Host "Paste text"
                    Write-Host "ROT13: $(Convert-Rot13 $txt)" -ForegroundColor Green
                }
                Wait-Key
            }
            "5" {
                Write-Host "--- Local User SID Table ---" -ForegroundColor Yellow
                Get-LocalUser | Select-Object Name, SID, Enabled | Format-Table -AutoSize

                Write-Host "--- Recycle Bin Contents ---" -ForegroundColor Yellow
                Get-ChildItem 'C:\$Recycle.Bin' -Recurse -Force -ErrorAction SilentlyContinue |
                    Select-Object FullName, Length, LastWriteTime | Format-Table -AutoSize
                Wait-Key
            }
            "6" {
                Write-Host "--- User Folders ---" -ForegroundColor Yellow
                Get-ChildItem "C:\Users" | Select-Object Name, LastWriteTime | Format-Table -AutoSize

                Write-Host "--- PowerShell Console History ---" -ForegroundColor Yellow
                Get-ChildItem -Path "C:\Users\*\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt" -ErrorAction SilentlyContinue | ForEach-Object {
                    Write-Host "File: $($_.FullName)" -ForegroundColor Cyan
                    Get-Content $_.FullName | Select-Object -Last 30
                }
                Wait-Key
            }
            "0" { return }
            default { Write-Host "Invalid choice." -ForegroundColor Red; Start-Sleep -Seconds 1 }
        }
    }
}

function Show-SystemMenu {
    while ($true) {
        Show-Banner
        Write-Host "=== SHARES, SERVICES, CRITICAL APPS & PATCHING ===" -ForegroundColor Yellow
        Write-Host " [1] Audit & Remove SMB File Shares (Flags Weak 'Everyone' Shares)"
        Write-Host " [2] View Running Services & Stop/Disable Any Service"
        Write-Host " [3] List All Installed Programs + Open Control Panel Uninstaller"
        Write-Host " [4] Auto-Upgrade Installed Third-Party Software (via Winget)"
        Write-Host " [5] Critical Service Quick-Hardener (OpenSSH / IIS)"
        Write-Host " [6] Open Key Windows Admin Tools (secpol, lusrmgr, wf, services)"
        Write-Host " [0] Back to Main Menu"
        Write-Host ""
        $choice = Read-Host "Choose an option"

        switch ($choice) {
            "1" {
                Write-Host "--- Active SMB Shares ---" -ForegroundColor Yellow
                Get-SmbShare | Format-Table Name, Path, Description -AutoSize
                Write-Host "--- Non-Default Share Permissions ---" -ForegroundColor Yellow
                Get-SmbShare | Where-Object { $_.Name -notmatch '^(ADMIN\$|C\$|IPC\$|PRINT\$)$' } | ForEach-Object {
                    Write-Host "Share: $($_.Name) ($($_.Path))" -ForegroundColor Cyan
                    Get-SmbShareAccess -Name $_.Name -ErrorAction SilentlyContinue | Format-Table AccountName, AccessControlType, AccessRight -AutoSize
                }
                $rem = Read-Host "Enter share name to remove (or Enter to skip)"
                if ($rem) {
                    Remove-SmbShare -Name $rem -Force -ErrorAction SilentlyContinue
                    Write-Host "Share '$rem' removed." -ForegroundColor Green
                }
                Wait-Key
            }
            "2" {
                Get-Service | Where-Object { $_.Status -eq "Running" } | Select-Object Name, DisplayName, StartType | Format-Table -AutoSize
                $svc = Read-Host "Enter Service Name to stop & disable (or Enter to skip)"
                if ($svc) {
                    Stop-Service -Name $svc -Force -ErrorAction SilentlyContinue
                    Set-Service -Name $svc -StartupType Disabled -ErrorAction SilentlyContinue
                    Write-Host "Service '$svc' stopped and disabled." -ForegroundColor Green
                }
                Wait-Key
            }
            "3" {
                $soft = Get-InstalledSoftware
                $soft | Export-Csv "$OutDir\installed_software.csv" -NoTypeInformation
                $soft | Format-Table DisplayName, DisplayVersion, Publisher -AutoSize
                Write-Host "Saved to $OutDir\installed_software.csv" -ForegroundColor Green
                $open = Read-Host "Open Add/Remove Programs window? (y/n)"
                if ($open -eq "y" -or $open -eq "Y") { Start-Process "appwiz.cpl" }
                Wait-Key
            }
            "4" {
                if (Get-Command winget -ErrorAction SilentlyContinue) {
                    Write-Host "Checking for outdated software via winget..." -ForegroundColor Cyan
                    winget upgrade
                    $upg = Read-Host "`nUpgrade ALL listed packages automatically? (y/n)"
                    if ($upg -eq "y" -or $upg -eq "Y") {
                        winget upgrade --all --accept-source-agreements --accept-package-agreements
                    }
                } else {
                    Write-Host "Winget is not installed on this image. Update Firefox/Chrome/7-Zip/Notepad++ manually." -ForegroundColor Yellow
                }
                Wait-Key
            }
            "5" {
                Write-Host " [1] Harden OpenSSH Server Config (C:\ProgramData\ssh\sshd_config)"
                Write-Host " [2] Harden IIS (Disable Directory Browsing on Default Web Site)"
                $sub = Read-Host "Choose"
                if ($sub -eq "1") {
                    $sshCfg = "C:\ProgramData\ssh\sshd_config"
                    if (Test-Path $sshCfg) {
                        Copy-Item $sshCfg "$OutDir\sshd_config_backup.txt" -Force
                        $cfg = Get-Content $sshCfg
                        $settings = @(
                            "PermitEmptyPasswords no",
                            "PermitRootLogin no",
                            "MaxAuthTries 4",
                            "LoginGraceTime 60",
                            "StrictModes yes",
                            "AllowTcpForwarding no",
                            "X11Forwarding no"
                        )
                        foreach ($line in $settings) {
                            $key = ($line -split " ")[0]
                            $cfg = $cfg | Where-Object { $_ -notmatch "^\s*$key\b" }
                            $cfg += $line
                        }
                        $cfg | Out-File -FilePath $sshCfg -Encoding ASCII -Force
                        Restart-Service sshd -ErrorAction SilentlyContinue
                        Write-Host "OpenSSH hardened and restarted." -ForegroundColor Green
                    } else { Write-Host "sshd_config not found." -ForegroundColor Red }
                } elseif ($sub -eq "2") {
                    try {
                        Import-Module WebAdministration -ErrorAction Stop
                        Set-WebConfigurationProperty -Filter /system.webServer/directoryBrowse -Name enabled -Value False -PSPath "IIS:\Sites\Default Web Site" -ErrorAction SilentlyContinue
                        Write-Host "IIS Directory Browsing disabled." -ForegroundColor Green
                    } catch { Write-Host "IIS WebAdministration module not installed." -ForegroundColor Red }
                }
                Wait-Key
            }
            "6" {
                Write-Host " [1] secpol.msc   [2] lusrmgr.msc   [3] wf.msc   [4] services.msc   [5] taskschd.msc"
                $t = Read-Host "Launch tool number"
                switch ($t) {
                    "1" { Start-Process "secpol.msc" }
                    "2" { Start-Process "lusrmgr.msc" }
                    "3" { Start-Process "wf.msc" }
                    "4" { Start-Process "services.msc" }
                    "5" { Start-Process "taskschd.msc" }
                }
                Wait-Key
            }
            "0" { return }
            default { Write-Host "Invalid choice." -ForegroundColor Red; Start-Sleep -Seconds 1 }
        }
    }
}

$running = $true
while ($running) {
    Show-Banner
    Write-Host "=== MAIN MENU ===" -ForegroundColor Yellow
    Write-Host " [1] GOLD System Hardening (Policies, User Rights, Registry, Defender, WU, Browsers)"
    Write-Host " [2] Interactive Users & Groups Wizard (Includes Smart README Auto-Auditor)"
    Write-Host " [3] Malware, Persistence & Backdoor Hunter (IFEO, Tasks, Ports, WMI, Firewall, Hosts)"
    Write-Host " [4] Prohibited Files, Images, Media, Games & Hacking Tools Scanner"
    Write-Host " [5] Forensics Super-Helper (Search, ADS, Events, Hashes, Base64/Hex/ROT13, SIDs)"
    Write-Host " [6] Shares, Services, Critical Service Hardener & Software Updater"
    Write-Host " [0] Exit"
    Write-Host ""
    $mainChoice = Read-Host "Select a menu number"

    switch ($mainChoice) {
        "1" { Show-HardenMenu }
        "2" { Show-UsersMenu }
        "3" { Show-ThreatHunterMenu }
        "4" { Show-MediaGamesMenu }
        "5" { Show-ForensicsMenu }
        "6" { Show-SystemMenu }
        "0" {
            Write-Host "Exiting charliekirk.ps1." -ForegroundColor Cyan
            $running = $false
        }
        default {
            Write-Host "Invalid selection." -ForegroundColor Red
            Start-Sleep -Seconds 1
        }
    }
}
