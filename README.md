# PowerShell Security Scripts

Windows security auditing and incident response scripts.

## Scripts

| Script | Description |
|--------|-------------|
| `Get-SystemAudit.ps1` | Comprehensive system security audit |
| `Find-SuspiciousFiles.ps1` | Scan for potentially malicious files |
| `Get-NetworkAudit.ps1` | Network configuration and connection analysis |
| `Get-PasswordPolicy.ps1` | Password policy audit and recommendations |
| `Export-EventLogs.ps1` | Export security-relevant event logs |

## Usage

### System Audit
```powershell
.\Get-SystemAudit.ps1
.\Get-SystemAudit.ps1 -OutputPath C:\Audits -Format JSON
.\Get-SystemAudit.ps1 -Format HTML
```

### Suspicious File Scanner
```powershell
.\Find-SuspiciousFiles.ps1
.\Find-SuspiciousFiles.ps1 -Path C:\Users -MaxDepth 3 -DaysBack 14
.\Find-SuspiciousFiles.ps1 -IncludeHidden
```

### Network Audit
```powershell
.\Get-NetworkAudit.ps1
.\Get-NetworkAudit.ps1 -ResolveHosts
```

### Password Policy
```powershell
.\Get-PasswordPolicy.ps1
```

### Event Log Export
```powershell
.\Export-EventLogs.ps1
.\Export-EventLogs.ps1 -Hours 48 -OutputPath C:\Logs
.\Export-EventLogs.ps1 -IncludeAll
```

## Requirements

- Windows PowerShell 5.1 or PowerShell 7+
- Administrator privileges for most scripts
- Some features require domain membership or specific Windows features

## Notes

- Scripts use `$ErrorActionPreference = "SilentlyContinue"` to handle permission issues gracefully
- Run as Administrator for full functionality
- Event log collection requires appropriate permissions
