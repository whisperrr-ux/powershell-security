<#
.SYNOPSIS
    Searches for suspicious files based on various criteria.
.DESCRIPTION
    Scans directories for potentially malicious files: double extensions,
    hidden executables, recently modified scripts, etc.
.PARAMETER Path
    Starting path to scan (default: C:\Users)
.PARAMETER MaxDepth
    Maximum directory depth to scan (default: 5)
.EXAMPLE
    .\Find-SuspiciousFiles.ps1 -Path C:\Users -MaxDepth 3
#>

[CmdletBinding()]
param(
    [string]$Path = "C:\Users",
    [int]$MaxDepth = 5,
    [int]$DaysBack = 7,
    [switch]$IncludeHidden
)

$ErrorActionPreference = "SilentlyContinue"

# Suspicious patterns
$DoubleExtensions = @("*.pdf.exe", "*.doc.exe", "*.jpg.exe", "*.txt.exe", "*.png.exe", "*.docx.exe", "*.xlsx.exe")
$ScriptExtensions = @("*.ps1", "*.vbs", "*.js", "*.bat", "*.cmd", "*.wsf", "*.hta")
$SuspiciousLocations = @("*\Temp\*", "*\AppData\Local\Temp\*", "*\Downloads\*", "*\Public\*")
$SuspiciousNames = @("*mimikatz*", "*payload*", "*exploit*", "*hack*", "*crack*", "*keygen*")

$findings = @()

function Get-FileDepth {
    param([string]$FilePath, [string]$BasePath)
    $relPath = $FilePath.Substring($BasePath.Length)
    return ($relPath.Split('\') | Where-Object { $_ }).Count
}

Write-Host "`n[*] Scanning for suspicious files in: $Path" -ForegroundColor Cyan
Write-Host "[*] Max depth: $MaxDepth | Days back: $DaysBack`n" -ForegroundColor Cyan

# Double extensions
Write-Host "[*] Checking for double extensions..." -ForegroundColor Yellow
foreach ($pattern in $DoubleExtensions) {
    Get-ChildItem -Path $Path -Filter $pattern -Recurse -File -Force:$IncludeHidden | ForEach-Object {
        if ((Get-FileDepth $_.FullName $Path) -le $MaxDepth) {
            $findings += [PSCustomObject]@{
                Type = "Double Extension"
                Risk = "High"
                Path = $_.FullName
                Size = $_.Length
                Created = $_.CreationTime
                Modified = $_.LastWriteTime
            }
            Write-Host "  [!] Found: $($_.FullName)" -ForegroundColor Red
        }
    }
}

# Recently modified scripts in suspicious locations
Write-Host "[*] Checking for recent scripts in suspicious locations..." -ForegroundColor Yellow
$cutoffDate = (Get-Date).AddDays(-$DaysBack)
foreach ($ext in $ScriptExtensions) {
    Get-ChildItem -Path $Path -Filter $ext -Recurse -File -Force:$IncludeHidden | ForEach-Object {
        if ((Get-FileDepth $_.FullName $Path) -le $MaxDepth) {
            $inSuspiciousLocation = $false
            foreach ($loc in $SuspiciousLocations) {
                if ($_.FullName -like $loc) { $inSuspiciousLocation = $true; break }
            }
            
            if ($inSuspiciousLocation -and $_.LastWriteTime -gt $cutoffDate) {
                $findings += [PSCustomObject]@{
                    Type = "Recent Script"
                    Risk = "Medium"
                    Path = $_.FullName
                    Size = $_.Length
                    Created = $_.CreationTime
                    Modified = $_.LastWriteTime
                }
                Write-Host "  [!] Found: $($_.FullName)" -ForegroundColor Yellow
            }
        }
    }
}

# Suspicious names
Write-Host "[*] Checking for suspicious filenames..." -ForegroundColor Yellow
foreach ($pattern in $SuspiciousNames) {
    Get-ChildItem -Path $Path -Filter $pattern -Recurse -File -Force:$IncludeHidden | ForEach-Object {
        if ((Get-FileDepth $_.FullName $Path) -le $MaxDepth) {
            $findings += [PSCustomObject]@{
                Type = "Suspicious Name"
                Risk = "Medium"
                Path = $_.FullName
                Size = $_.Length
                Created = $_.CreationTime
                Modified = $_.LastWriteTime
            }
            Write-Host "  [!] Found: $($_.FullName)" -ForegroundColor Yellow
        }
    }
}

# Hidden executables
Write-Host "[*] Checking for hidden executables..." -ForegroundColor Yellow
Get-ChildItem -Path $Path -Include "*.exe","*.dll","*.scr" -Recurse -File -Force -Attributes Hidden | ForEach-Object {
    if ((Get-FileDepth $_.FullName $Path) -le $MaxDepth) {
        $findings += [PSCustomObject]@{
            Type = "Hidden Executable"
            Risk = "High"
            Path = $_.FullName
            Size = $_.Length
            Created = $_.CreationTime
            Modified = $_.LastWriteTime
        }
        Write-Host "  [!] Found: $($_.FullName)" -ForegroundColor Red
    }
}

# Alternate Data Streams
Write-Host "[*] Checking for Alternate Data Streams..." -ForegroundColor Yellow
Get-ChildItem -Path $Path -Recurse -File -Force:$IncludeHidden | ForEach-Object {
    if ((Get-FileDepth $_.FullName $Path) -le $MaxDepth) {
        $streams = Get-Item $_.FullName -Stream * | Where-Object { $_.Stream -ne ':$DATA' }
        if ($streams) {
            foreach ($stream in $streams) {
                $findings += [PSCustomObject]@{
                    Type = "ADS"
                    Risk = "Medium"
                    Path = "$($_.FullName):$($stream.Stream)"
                    Size = $stream.Length
                    Created = $_.CreationTime
                    Modified = $_.LastWriteTime
                }
                Write-Host "  [!] ADS: $($_.FullName):$($stream.Stream)" -ForegroundColor Yellow
            }
        }
    }
} 2>$null

# Summary
Write-Host "`n" + "=" * 50 -ForegroundColor Cyan
Write-Host "SCAN COMPLETE" -ForegroundColor Green
Write-Host "=" * 50 -ForegroundColor Cyan

$highRisk = ($findings | Where-Object Risk -eq "High").Count
$mediumRisk = ($findings | Where-Object Risk -eq "Medium").Count

Write-Host "Total findings: $($findings.Count)"
Write-Host "  High risk: $highRisk" -ForegroundColor Red
Write-Host "  Medium risk: $mediumRisk" -ForegroundColor Yellow

if ($findings.Count -gt 0) {
    Write-Host "`n[*] Detailed findings:" -ForegroundColor Cyan
    $findings | Sort-Object Risk, Type | Format-Table -AutoSize
}
