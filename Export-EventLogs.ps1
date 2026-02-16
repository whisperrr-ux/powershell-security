<#
.SYNOPSIS
    Exports security-relevant Windows Event Logs for analysis.
.DESCRIPTION
    Collects and exports key security events from Windows Event Logs.
.PARAMETER Hours
    Number of hours back to collect (default: 24)
.PARAMETER OutputPath
    Path to save exported logs
.EXAMPLE
    .\Export-EventLogs.ps1 -Hours 48 -OutputPath C:\Logs
#>

[CmdletBinding()]
param(
    [int]$Hours = 24,
    [string]$OutputPath = ".",
    [switch]$IncludeAll
)

$ErrorActionPreference = "SilentlyContinue"

# Key Event IDs
$SecurityEvents = @{
    4624 = "Successful Logon"
    4625 = "Failed Logon"
    4634 = "Logoff"
    4648 = "Explicit Credential Logon"
    4672 = "Special Privileges Assigned"
    4688 = "Process Creation"
    4689 = "Process Exit"
    4697 = "Service Installed"
    4698 = "Scheduled Task Created"
    4720 = "User Account Created"
    4722 = "User Account Enabled"
    4724 = "Password Reset Attempt"
    4725 = "User Account Disabled"
    4726 = "User Account Deleted"
    4728 = "Member Added to Security Group"
    4732 = "Member Added to Local Group"
    4738 = "User Account Changed"
    4740 = "Account Locked Out"
    4756 = "Member Added to Universal Group"
    1102 = "Audit Log Cleared"
}

$SystemEvents = @{
    7034 = "Service Crashed"
    7035 = "Service Control"
    7036 = "Service State Change"
    7040 = "Service Start Type Changed"
    7045 = "New Service Installed"
}

$startTime = (Get-Date).AddHours(-$Hours)
$events = @()

Write-Host "`n[*] Exporting Event Logs (last $Hours hours)..." -ForegroundColor Green
Write-Host "[*] Start time: $startTime"
Write-Host "=" * 50

# Security Log
Write-Host "`n[*] Collecting Security events..." -ForegroundColor Cyan
$securityFilter = @{
    LogName = 'Security'
    StartTime = $startTime
}

if (-not $IncludeAll) {
    $securityFilter.Id = $SecurityEvents.Keys
}

try {
    $secEvents = Get-WinEvent -FilterHashtable $securityFilter -MaxEvents 5000
    Write-Host "  Found $($secEvents.Count) events"
    
    foreach ($event in $secEvents) {
        $events += [PSCustomObject]@{
            TimeCreated = $event.TimeCreated
            LogName = "Security"
            EventId = $event.Id
            Description = $SecurityEvents[$event.Id]
            Message = ($event.Message -split "`n")[0..2] -join " "
            Computer = $event.MachineName
        }
    }
} catch {
    Write-Host "  Error: Access denied or log unavailable" -ForegroundColor Red
}

# System Log
Write-Host "`n[*] Collecting System events..." -ForegroundColor Cyan
$systemFilter = @{
    LogName = 'System'
    StartTime = $startTime
}

if (-not $IncludeAll) {
    $systemFilter.Id = $SystemEvents.Keys
}

try {
    $sysEvents = Get-WinEvent -FilterHashtable $systemFilter -MaxEvents 2000
    Write-Host "  Found $($sysEvents.Count) events"
    
    foreach ($event in $sysEvents) {
        $events += [PSCustomObject]@{
            TimeCreated = $event.TimeCreated
            LogName = "System"
            EventId = $event.Id
            Description = $SystemEvents[$event.Id]
            Message = ($event.Message -split "`n")[0..2] -join " "
            Computer = $event.MachineName
        }
    }
} catch {
    Write-Host "  Error collecting System events" -ForegroundColor Red
}

# PowerShell Log
Write-Host "`n[*] Collecting PowerShell events..." -ForegroundColor Cyan
try {
    $psEvents = Get-WinEvent -FilterHashtable @{
        LogName = 'Microsoft-Windows-PowerShell/Operational'
        StartTime = $startTime
        Id = 4103, 4104  # Module logging, Script block logging
    } -MaxEvents 1000
    
    Write-Host "  Found $($psEvents.Count) events"
    
    foreach ($event in $psEvents) {
        $events += [PSCustomObject]@{
            TimeCreated = $event.TimeCreated
            LogName = "PowerShell"
            EventId = $event.Id
            Description = "Script Execution"
            Message = ($event.Message -split "`n")[0..2] -join " "
            Computer = $event.MachineName
        }
    }
} catch {
    Write-Host "  PowerShell logging may not be enabled" -ForegroundColor Yellow
}

# Sort by time
$events = $events | Sort-Object TimeCreated -Descending

# Export
$timestamp = Get-Date -Format "yyyyMMdd_HHmmss"
$csvFile = Join-Path $OutputPath "EventLogs_$env:COMPUTERNAME`_$timestamp.csv"
$jsonFile = Join-Path $OutputPath "EventLogs_$env:COMPUTERNAME`_$timestamp.json"

$events | Export-Csv -Path $csvFile -NoTypeInformation
$events | ConvertTo-Json -Depth 5 | Out-File $jsonFile -Encoding UTF8

Write-Host "`n" + "=" * 50 -ForegroundColor Cyan
Write-Host "EXPORT COMPLETE" -ForegroundColor Green
Write-Host "=" * 50 -ForegroundColor Cyan
Write-Host "Total events: $($events.Count)"
Write-Host "CSV: $csvFile"
Write-Host "JSON: $jsonFile"

# Quick stats
Write-Host "`n[*] Event Summary:" -ForegroundColor Cyan
$events | Group-Object EventId | Sort-Object Count -Descending | Select-Object -First 10 | ForEach-Object {
    $desc = $SecurityEvents[$_.Name] ?? $SystemEvents[$_.Name] ?? "Other"
    Write-Host "  $($_.Name) ($desc): $($_.Count)"
}

# Alert on specific events
$alerts = @()
$alerts += $events | Where-Object { $_.EventId -eq 1102 }  # Log cleared
$alerts += $events | Where-Object { $_.EventId -eq 4720 }  # User created
$alerts += $events | Where-Object { $_.EventId -eq 7045 }  # New service

if ($alerts.Count -gt 0) {
    Write-Host "`n[!] Notable Events:" -ForegroundColor Yellow
    $alerts | ForEach-Object {
        Write-Host "  $($_.TimeCreated) - Event $($_.EventId): $($_.Description)" -ForegroundColor Yellow
    }
}
