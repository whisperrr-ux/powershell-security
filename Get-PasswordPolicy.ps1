<#
.SYNOPSIS
    Audits local and domain password policies.
.DESCRIPTION
    Retrieves password policy settings and checks for weak configurations.
.EXAMPLE
    .\Get-PasswordPolicy.ps1
#>

[CmdletBinding()]
param()

$ErrorActionPreference = "SilentlyContinue"

Write-Host "`n[*] Password Policy Audit" -ForegroundColor Green
Write-Host "=" * 50

# Get local security policy using net accounts
Write-Host "`n[*] Local Password Policy:" -ForegroundColor Cyan
$netAccounts = net accounts 2>$null

$policy = @{}
$netAccounts | ForEach-Object {
    if ($_ -match "(.+):\s+(.+)") {
        $policy[$matches[1].Trim()] = $matches[2].Trim()
    }
}

$findings = @()

# Check minimum password length
$minLength = [int]($policy["Minimum password length"] -replace "\D")
Write-Host "  Minimum password length: $minLength"
if ($minLength -lt 8) {
    $findings += [PSCustomObject]@{
        Setting = "Minimum password length"
        Value = $minLength
        Recommendation = "Should be at least 8 characters"
        Risk = "High"
    }
}

# Check password history
$history = [int]($policy["Length of password history maintained"] -replace "\D")
Write-Host "  Password history: $history"
if ($history -lt 5) {
    $findings += [PSCustomObject]@{
        Setting = "Password history"
        Value = $history
        Recommendation = "Should remember at least 5 passwords"
        Risk = "Medium"
    }
}

# Check max password age
$maxAge = $policy["Maximum password age (days)"]
Write-Host "  Maximum password age: $maxAge days"
if ($maxAge -eq "Unlimited" -or [int]$maxAge -gt 90) {
    $findings += [PSCustomObject]@{
        Setting = "Maximum password age"
        Value = $maxAge
        Recommendation = "Should be 90 days or less"
        Risk = "Medium"
    }
}

# Check lockout threshold
$lockoutThreshold = $policy["Lockout threshold"]
Write-Host "  Lockout threshold: $lockoutThreshold"
if ($lockoutThreshold -eq "Never" -or [int]$lockoutThreshold -gt 5) {
    $findings += [PSCustomObject]@{
        Setting = "Lockout threshold"
        Value = $lockoutThreshold
        Recommendation = "Should be 5 or fewer attempts"
        Risk = "High"
    }
}

# Check lockout duration
$lockoutDuration = $policy["Lockout duration (minutes)"]
Write-Host "  Lockout duration: $lockoutDuration minutes"
if ($lockoutDuration -ne "Until admin unlocks" -and [int]$lockoutDuration -lt 30) {
    $findings += [PSCustomObject]@{
        Setting = "Lockout duration"
        Value = $lockoutDuration
        Recommendation = "Should be at least 30 minutes"
        Risk = "Medium"
    }
}

# Check complexity requirement via secedit
Write-Host "`n[*] Checking complexity requirements..." -ForegroundColor Cyan
$tempFile = [System.IO.Path]::GetTempFileName()
secedit /export /cfg $tempFile /quiet 2>$null

if (Test-Path $tempFile) {
    $secConfig = Get-Content $tempFile
    
    $complexity = ($secConfig | Where-Object { $_ -match "PasswordComplexity" }) -replace ".*=\s*"
    Write-Host "  Password complexity enabled: $(if($complexity -eq '1'){'Yes'}else{'No'})"
    
    if ($complexity -ne "1") {
        $findings += [PSCustomObject]@{
            Setting = "Password complexity"
            Value = "Disabled"
            Recommendation = "Should be enabled"
            Risk = "High"
        }
    }
    
    $reversible = ($secConfig | Where-Object { $_ -match "ClearTextPassword" }) -replace ".*=\s*"
    Write-Host "  Reversible encryption: $(if($reversible -eq '1'){'Yes (BAD)'}else{'No'})"
    
    if ($reversible -eq "1") {
        $findings += [PSCustomObject]@{
            Setting = "Reversible encryption"
            Value = "Enabled"
            Recommendation = "Should be disabled"
            Risk = "Critical"
        }
    }
    
    Remove-Item $tempFile -Force
}

# Domain policy (if domain joined)
Write-Host "`n[*] Checking domain membership..." -ForegroundColor Cyan
$domain = (Get-WmiObject Win32_ComputerSystem).PartOfDomain
if ($domain) {
    Write-Host "  Computer is domain-joined"
    Write-Host "  Domain: $((Get-WmiObject Win32_ComputerSystem).Domain)"
    
    try {
        Import-Module ActiveDirectory -ErrorAction Stop
        $domainPolicy = Get-ADDefaultDomainPasswordPolicy
        Write-Host "`n[*] Domain Password Policy:" -ForegroundColor Cyan
        Write-Host "  Min length: $($domainPolicy.MinPasswordLength)"
        Write-Host "  History count: $($domainPolicy.PasswordHistoryCount)"
        Write-Host "  Max age: $($domainPolicy.MaxPasswordAge)"
        Write-Host "  Complexity: $($domainPolicy.ComplexityEnabled)"
    } catch {
        Write-Host "  (ActiveDirectory module not available)" -ForegroundColor Yellow
    }
} else {
    Write-Host "  Computer is not domain-joined"
}

# Summary
Write-Host "`n" + "=" * 50 -ForegroundColor Cyan
Write-Host "FINDINGS" -ForegroundColor Green
Write-Host "=" * 50 -ForegroundColor Cyan

if ($findings.Count -gt 0) {
    $findings | Sort-Object Risk | Format-Table -AutoSize
    
    $critical = ($findings | Where-Object Risk -eq "Critical").Count
    $high = ($findings | Where-Object Risk -eq "High").Count
    $medium = ($findings | Where-Object Risk -eq "Medium").Count
    
    Write-Host "Summary: $critical Critical, $high High, $medium Medium risk issues"
} else {
    Write-Host "No policy weaknesses detected." -ForegroundColor Green
}
