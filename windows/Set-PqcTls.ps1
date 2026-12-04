# SPDX-License-Identifier: Apache-2.0
<#
.SYNOPSIS
Post-quantum TLS hardening for IIS (and everything else using SChannel) on
Windows Server 2019, 2022 and 2025.

.DESCRIPTION
Sets the server-side TLS protocols, the cipher suite order and the key-exchange
group (ECC curve) order in the registry: the same values the TLS PowerShell
cmdlets and the SChannel registry settings use. On Windows Server 2025 with the
July 2026 update (KB5099536) or later, the hybrid ML-KEM groups go first.

SChannel settings are machine-wide: they apply to IIS, RDP, WinRM, SQL Server,
AD FS, LDAPS and anything else on this server that accepts TLS. The script
checks for those first and, for the 'hardened' profile (TLS 1.2 off), stops if
it finds any, unless -Force is given.

Before any change the current values are saved to a JSON backup, which
-Restore puts back. SChannel reads its settings at startup, so changes take
effect after a restart.

.PARAMETER TlsProfile
hardened (default): the server accepts TLS 1.3 only. Needs Server 2022 or later.
compat: the server accepts TLS 1.2 and 1.3 (TLS 1.2 only on Server 2019).
Both turn off SSL 2/3 and TLS 1.0/1.1 and allow forward-secret AEAD suites only.

.PARAMETER NoPq
Don't add the ML-KEM groups, even where they're available.

.PARAMETER Force
Apply even if pre-flight found services that need TLS 1.2.

.PARAMETER BackupPath
Where to save the current values. Default:
$env:ProgramData\pqc\tls-backup-<timestamp>.json

.PARAMETER Restore
Put back the values from a backup file written by an earlier run.

.PARAMETER Restart
Restart the computer afterwards if anything changed.

.EXAMPLE
.\Set-PqcTls.ps1 -WhatIf
Show what would change.

.EXAMPLE
.\Set-PqcTls.ps1 -TlsProfile compat -Restart

.EXAMPLE
.\Set-PqcTls.ps1 -Restore C:\ProgramData\pqc\tls-backup-20261204-101500.json
#>
[CmdletBinding(SupportsShouldProcess, DefaultParameterSetName = 'Apply')]
param(
    [Parameter(ParameterSetName = 'Apply')]
    [ValidateSet('hardened', 'compat')] [string] $TlsProfile = 'hardened',
    [Parameter(ParameterSetName = 'Apply')] [switch] $NoPq,
    [Parameter(ParameterSetName = 'Apply')] [switch] $Force,
    [Parameter(ParameterSetName = 'Apply')] [string] $BackupPath,
    [Parameter(ParameterSetName = 'Restore', Mandatory)] [string] $Restore,
    [switch] $Restart
)
Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'PqcTls.psm1')

function Complete-Change {
    [CmdletBinding(SupportsShouldProcess)]
    param([int] $Changed, [switch] $Restart)
    if ($Changed -eq 0) { Write-Host 'Nothing to change.'; return }
    if ($WhatIfPreference) { return }
    if ($Restart -and $PSCmdlet.ShouldProcess($env:COMPUTERNAME, 'Restart-Computer')) {
        Write-Host "$Changed value(s) changed; restarting."
        Restart-PqcTlsComputer
    } else {
        Write-Warning "$Changed value(s) changed. SChannel reads them at startup: restart the server to apply."
    }
}

if (-not $WhatIfPreference -and -not (Test-PqcTlsAdmin)) {
    throw 'Run this from an elevated PowerShell (Run as administrator).'
}

if ($PSCmdlet.ParameterSetName -eq 'Restore') {
    Restore-PqcTlsRegistry -Path $Restore -WhatIf:$WhatIfPreference
    Write-Host "Restored the values saved in $Restore."
    Complete-Change 1 -Restart:$Restart
    return
}

$platform = Get-PqcTlsPlatform
$settings = Get-PqcTlsPolicy -Platform $platform -TlsProfile $TlsProfile -NoPq:$NoPq

Write-Host "$($platform.ProductName) (build $($platform.Build).$($platform.Ubr)), profile '$TlsProfile'"
Write-Host "  Server protocols on   $($settings.ServerEnabled -join ', ')"
Write-Host "  Server protocols off  $($settings.ServerDisabled -join ', ')"
Write-Host "  Cipher suites         $($settings.CipherSuites -join ', ')"
Write-Host "  Groups                $($settings.Curves -join ', ')"
if (-not $settings.PostQuantum) {
    $why = if ($NoPq) { '-NoPq was given' }
           elseif ($platform.Version -eq 2025) { 'install the July 2026 update (KB5099536) or later for hybrid ML-KEM' }
           else { "hybrid ML-KEM needs Windows Server 2025; Server $($platform.Version) gets classical hardening only" }
    Write-Warning "No post-quantum key exchange: $why."
}

$conflicts = @(Get-PqcTlsConflict -Settings $settings)
foreach ($c in $conflicts) { Write-Warning "$($c.Item): $($c.Detail)" }
$blocking = @($conflicts | Where-Object Severity -eq 'Block')
if ($blocking.Count -gt 0 -and -not $Force) {
    throw "Stopped: $($blocking.Count) service(s) above may need TLS 1.2. Use -TlsProfile compat, or -Force once you've checked their clients support TLS 1.3."
}

$plan = Get-PqcTlsRegistryPlan -Settings $settings -Target Local
if (-not $WhatIfPreference) {
    if (-not $BackupPath) {
        $BackupPath = Join-Path $env:ProgramData ("pqc\tls-backup-{0:yyyyMMdd-HHmmss}.json" -f (Get-Date))
    }
    Backup-PqcTlsRegistry -Plan $plan -Path $BackupPath
    Write-Host "Saved the current values to $BackupPath (undo with -Restore '$BackupPath')."
}
$changed = Invoke-PqcTlsRegistryPlan -Plan $plan -WhatIf:$WhatIfPreference
Complete-Change $changed -Restart:$Restart
if ($changed -gt 0 -and -not $WhatIfPreference) {
    Write-Host 'After the restart, check every site from another machine:  python3 tools/tls_audit.py <site>'
}
