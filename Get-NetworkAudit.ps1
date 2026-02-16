<#
.SYNOPSIS
    Network security audit and connection analysis.
.DESCRIPTION
    Analyzes network configuration, active connections, and identifies suspicious activity.
.EXAMPLE
    .\Get-NetworkAudit.ps1
#>

[CmdletBinding()]
param(
    [switch]$ResolveHosts,
    [switch]$CheckReputation
)

$ErrorActionPreference = "SilentlyContinue"

# Known suspicious ports
$SuspiciousPorts = @(4444, 5555, 6666, 31337, 1234, 12345, 8888, 9999)
$C2Ports = @(443, 8443, 4443, 8080, 80)

function Get-ProcessByPort {
    param([int]$Port)
    $conn = Get-NetTCPConnection -LocalPort $Port -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($conn) {
        return (Get-Process -Id $conn.OwningProcess -ErrorAction SilentlyContinue).ProcessName
    }
    return $null
}

Write-Host "`n[*] Starting Network Audit..." -ForegroundColor Green
Write-Host "=" * 50

# Network Adapters
Write-Host "`n[*] Network Adapters:" -ForegroundColor Cyan
Get-NetAdapter | Where-Object Status -eq "Up" | ForEach-Object {
    $ip = (Get-NetIPAddress -InterfaceIndex $_.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue).IPAddress
    Write-Host "  $($_.Name): $ip [$($_.MacAddress)]"
}

# DNS Configuration
Write-Host "`n[*] DNS Servers:" -ForegroundColor Cyan
Get-DnsClientServerAddress | Where-Object ServerAddresses | ForEach-Object {
    Write-Host "  $($_.InterfaceAlias): $($_.ServerAddresses -join ', ')"
}

# Listening Ports
Write-Host "`n[*] Listening Ports:" -ForegroundColor Cyan
$listening = Get-NetTCPConnection -State Listen | Sort-Object LocalPort
$listening | ForEach-Object {
    $proc = (Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue).ProcessName
    $port = $_.LocalPort
    $color = "White"
    
    if ($port -in $SuspiciousPorts) { $color = "Red" }
    elseif ($port -gt 49000) { $color = "Yellow" }
    
    Write-Host "  :$port - $proc" -ForegroundColor $color
}

# Established Connections
Write-Host "`n[*] Established Connections:" -ForegroundColor Cyan
$established = Get-NetTCPConnection -State Established | 
    Where-Object { $_.RemoteAddress -notmatch "^(127\.|::1|0\.0\.0\.0)" } |
    Sort-Object RemoteAddress

$connectionGroups = $established | Group-Object RemoteAddress

foreach ($group in $connectionGroups) {
    $ip = $group.Name
    $ports = ($group.Group | Select-Object -ExpandProperty RemotePort -Unique) -join ", "
    $procs = ($group.Group | ForEach-Object { 
        (Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue).ProcessName 
    } | Select-Object -Unique) -join ", "
    
    $color = "White"
    $warning = ""
    
    # Check suspicious ports
    $group.Group | ForEach-Object {
        if ($_.RemotePort -in $SuspiciousPorts) {
            $color = "Red"
            $warning = "[SUSPICIOUS PORT]"
        }
    }
    
    # Resolve hostname if requested
    $hostname = ""
    if ($ResolveHosts) {
        try {
            $hostname = " ($([System.Net.Dns]::GetHostEntry($ip).HostName))"
        } catch {}
    }
    
    Write-Host "  $ip$hostname -> :$ports [$procs] $warning" -ForegroundColor $color
}

# Firewall Status
Write-Host "`n[*] Firewall Status:" -ForegroundColor Cyan
Get-NetFirewallProfile | ForEach-Object {
    $status = if ($_.Enabled) { "Enabled" } else { "DISABLED" }
    $color = if ($_.Enabled) { "Green" } else { "Red" }
    Write-Host "  $($_.Name): $status (In: $($_.DefaultInboundAction), Out: $($_.DefaultOutboundAction))" -ForegroundColor $color
}

# ARP Table
Write-Host "`n[*] ARP Table:" -ForegroundColor Cyan
Get-NetNeighbor | Where-Object { $_.State -eq "Reachable" -and $_.IPAddress -match "^\d" } | ForEach-Object {
    Write-Host "  $($_.IPAddress) - $($_.LinkLayerAddress)"
}

# Route Table
Write-Host "`n[*] Default Gateway:" -ForegroundColor Cyan
Get-NetRoute | Where-Object { $_.DestinationPrefix -eq "0.0.0.0/0" } | ForEach-Object {
    Write-Host "  $($_.NextHop) via $($_.InterfaceAlias)"
}

# Network Shares
Write-Host "`n[*] Network Shares:" -ForegroundColor Cyan
Get-SmbShare | Where-Object { $_.Name -notmatch '^\w\$' } | ForEach-Object {
    Write-Host "  \\$env:COMPUTERNAME\$($_.Name) -> $($_.Path)"
}

# Summary Statistics
Write-Host "`n" + "=" * 50 -ForegroundColor Cyan
Write-Host "SUMMARY" -ForegroundColor Green
Write-Host "=" * 50 -ForegroundColor Cyan
Write-Host "Listening ports: $($listening.Count)"
Write-Host "Established connections: $($established.Count)"
Write-Host "Unique remote IPs: $($connectionGroups.Count)"

$suspiciousConns = $established | Where-Object { $_.RemotePort -in $SuspiciousPorts }
if ($suspiciousConns) {
    Write-Host "Suspicious connections: $($suspiciousConns.Count)" -ForegroundColor Red
}
