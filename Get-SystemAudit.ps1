<#
.SYNOPSIS
    Comprehensive Windows system security audit script.
.DESCRIPTION
    Collects security-relevant system information for incident response and auditing.
.PARAMETER OutputPath
    Path to save the audit report (default: current directory)
.PARAMETER Format
    Output format: Text, JSON, or HTML (default: Text)
.EXAMPLE
    .\Get-SystemAudit.ps1 -OutputPath C:\Audits -Format JSON
#>

[CmdletBinding()]
param(
    [string]$OutputPath = ".",
    [ValidateSet("Text", "JSON", "HTML")]
    [string]$Format = "Text"
)

$ErrorActionPreference = "SilentlyContinue"

function Get-AuditData {
    $audit = @{
        Timestamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
        Hostname = $env:COMPUTERNAME
        Domain = $env:USERDOMAIN
        CurrentUser = $env:USERNAME
    }

    # System Info
    Write-Host "[*] Collecting system information..." -ForegroundColor Cyan
    $os = Get-CimInstance Win32_OperatingSystem
    $audit.System = @{
        OSName = $os.Caption
        OSVersion = $os.Version
        OSBuild = $os.BuildNumber
        InstallDate = $os.InstallDate
        LastBoot = $os.LastBootUpTime
        Architecture = $os.OSArchitecture
    }

    # Network Configuration
    Write-Host "[*] Collecting network configuration..." -ForegroundColor Cyan
    $audit.Network = @{
        Adapters = Get-NetAdapter | Where-Object Status -eq "Up" | Select-Object Name, InterfaceDescription, MacAddress
        IPAddresses = Get-NetIPAddress | Where-Object { $_.AddressFamily -eq "IPv4" -and $_.IPAddress -ne "127.0.0.1" } | Select-Object IPAddress, InterfaceAlias
        DNSServers = Get-DnsClientServerAddress | Where-Object ServerAddresses | Select-Object InterfaceAlias, ServerAddresses
    }

    # Local Users and Groups
    Write-Host "[*] Collecting user information..." -ForegroundColor Cyan
    $audit.Users = @{
        LocalUsers = Get-LocalUser | Select-Object Name, Enabled, LastLogon, PasswordRequired, PasswordLastSet
        Administrators = (Get-LocalGroupMember -Group "Administrators" -ErrorAction SilentlyContinue).Name
        RDPUsers = (Get-LocalGroupMember -Group "Remote Desktop Users" -ErrorAction SilentlyContinue).Name
    }

    # Running Processes
    Write-Host "[*] Collecting process information..." -ForegroundColor Cyan
    $audit.Processes = Get-Process | Select-Object -First 50 Id, ProcessName, Path, StartTime | 
        Where-Object { $_.Path } |
        Select-Object Id, ProcessName, @{N='Path';E={$_.Path.Substring(0, [Math]::Min(100, $_.Path.Length))}}, StartTime

    # Network Connections
    Write-Host "[*] Collecting network connections..." -ForegroundColor Cyan
    $audit.Connections = Get-NetTCPConnection | 
        Where-Object { $_.State -eq "Established" -or $_.State -eq "Listen" } |
        Select-Object -First 50 LocalAddress, LocalPort, RemoteAddress, RemotePort, State, OwningProcess

    # Services
    Write-Host "[*] Collecting service information..." -ForegroundColor Cyan
    $audit.Services = Get-Service | Where-Object Status -eq "Running" | 
        Select-Object -First 50 Name, DisplayName, StartType

    # Scheduled Tasks
    Write-Host "[*] Collecting scheduled tasks..." -ForegroundColor Cyan
    $audit.ScheduledTasks = Get-ScheduledTask | 
        Where-Object { $_.State -eq "Ready" -and $_.TaskPath -notlike "\Microsoft\*" } |
        Select-Object -First 30 TaskName, TaskPath, State

    # Firewall Status
    Write-Host "[*] Collecting firewall status..." -ForegroundColor Cyan
    $audit.Firewall = Get-NetFirewallProfile | Select-Object Name, Enabled, DefaultInboundAction, DefaultOutboundAction

    # Installed Software
    Write-Host "[*] Collecting installed software..." -ForegroundColor Cyan
    $audit.Software = Get-ItemProperty HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\* |
        Where-Object DisplayName |
        Select-Object -First 50 DisplayName, DisplayVersion, Publisher, InstallDate |
        Sort-Object DisplayName

    # Security Settings
    Write-Host "[*] Collecting security settings..." -ForegroundColor Cyan
    $audit.Security = @{
        UAC = (Get-ItemProperty HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System -ErrorAction SilentlyContinue).EnableLUA
        SecureBoot = Confirm-SecureBootUEFI -ErrorAction SilentlyContinue
        BitLocker = (Get-BitLockerVolume -MountPoint C: -ErrorAction SilentlyContinue).ProtectionStatus
        WindowsDefender = (Get-MpComputerStatus -ErrorAction SilentlyContinue).AntivirusEnabled
    }

    # Autorun Entries
    Write-Host "[*] Collecting autorun entries..." -ForegroundColor Cyan
    $runKeys = @(
        "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
        "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run"
    )
    $audit.Autoruns = foreach ($key in $runKeys) {
        $items = Get-ItemProperty $key -ErrorAction SilentlyContinue
        if ($items) {
            $items.PSObject.Properties | Where-Object { $_.Name -notlike "PS*" } | 
                Select-Object @{N='Key';E={$key}}, Name, Value
        }
    }

    return $audit
}

function Export-AuditReport {
    param($Data, $Path, $Format)

    $filename = "SystemAudit_$($Data.Hostname)_$(Get-Date -Format 'yyyyMMdd_HHmmss')"

    switch ($Format) {
        "JSON" {
            $outFile = Join-Path $Path "$filename.json"
            $Data | ConvertTo-Json -Depth 10 | Out-File $outFile -Encoding UTF8
        }
        "HTML" {
            $outFile = Join-Path $Path "$filename.html"
            $html = @"
<!DOCTYPE html>
<html><head><title>System Audit - $($Data.Hostname)</title>
<style>body{font-family:Arial;margin:20px}h1{color:#333}h2{color:#666;border-bottom:1px solid #ccc}
table{border-collapse:collapse;width:100%;margin:10px 0}th,td{border:1px solid #ddd;padding:8px;text-align:left}
th{background:#f4f4f4}.section{margin:20px 0}</style></head>
<body><h1>System Audit Report</h1>
<p>Host: $($Data.Hostname) | Time: $($Data.Timestamp)</p>
<div class="section"><h2>System</h2><table>
$(($Data.System.GetEnumerator() | ForEach-Object { "<tr><td>$($_.Key)</td><td>$($_.Value)</td></tr>" }) -join "`n")
</table></div>
<div class="section"><h2>Security</h2><table>
$(($Data.Security.GetEnumerator() | ForEach-Object { "<tr><td>$($_.Key)</td><td>$($_.Value)</td></tr>" }) -join "`n")
</table></div>
</body></html>
"@
            $html | Out-File $outFile -Encoding UTF8
        }
        default {
            $outFile = Join-Path $Path "$filename.txt"
            "=" * 60 | Out-File $outFile
            "SYSTEM AUDIT REPORT" | Out-File $outFile -Append
            "Host: $($Data.Hostname) | Time: $($Data.Timestamp)" | Out-File $outFile -Append
            "=" * 60 | Out-File $outFile -Append
            "`n[SYSTEM INFO]" | Out-File $outFile -Append
            $Data.System | Format-Table -AutoSize | Out-File $outFile -Append
            "`n[SECURITY]" | Out-File $outFile -Append
            $Data.Security | Format-Table -AutoSize | Out-File $outFile -Append
            "`n[LOCAL USERS]" | Out-File $outFile -Append
            $Data.Users.LocalUsers | Format-Table -AutoSize | Out-File $outFile -Append
            "`n[NETWORK CONNECTIONS]" | Out-File $outFile -Append
            $Data.Connections | Format-Table -AutoSize | Out-File $outFile -Append
            "`n[RUNNING SERVICES]" | Out-File $outFile -Append
            $Data.Services | Format-Table -AutoSize | Out-File $outFile -Append
        }
    }

    return $outFile
}

# Main
Write-Host "`n[*] Starting System Audit..." -ForegroundColor Green
$auditData = Get-AuditData
$reportFile = Export-AuditReport -Data $auditData -Path $OutputPath -Format $Format
Write-Host "`n[+] Audit complete: $reportFile" -ForegroundColor Green
