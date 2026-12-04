# SPDX-License-Identifier: Apache-2.0
<#
.SYNOPSIS
Create (or update) a Group Policy Object with the same post-quantum TLS
settings Set-PqcTls.ps1 applies locally, for domain-joined Windows Servers.

.DESCRIPTION
The settings depend on the Windows Server version, so make one GPO per version
and scope each one with the WMI filter this script prints (or with an OU that
holds only that version).

The GPO is created unlinked. Review it in GPMC, add the WMI filter, test it on
one server, then link it (or pass -LinkTarget). Servers apply it at the next
policy refresh and use it after their next restart.

It sets:
- the "SSL Cipher Suite Order" and "ECC Curve Order" policies (Computer
  Configuration > Administrative Templates > Network > SSL Configuration Settings),
- the SChannel server protocol keys (SSL 2/3, TLS 1.0-1.3). These are
  preferences outside the Policies key, so they stay on a server ("tattoo")
  if the GPO is later removed: undo them with Set-PqcTls.ps1 -Restore or a GPO
  that sets the values you want.

Run on a machine with the Group Policy Management tools (RSAT), as a user who
may create GPOs.

.PARAMETER OSVersion
Windows Server version the GPO is for: 2019, 2022 or 2025.

.PARAMETER TlsProfile
hardened (TLS 1.3 only, 2022+) or compat (TLS 1.2 + 1.3). See Set-PqcTls.ps1.

.PARAMETER NoPq
Leave the ML-KEM groups out. For 2025 servers that don't have the July 2026
update (KB5099536) yet.

.PARAMETER Name
GPO name. Default: "PQC TLS - Windows Server <OSVersion> (<TlsProfile>)".

.PARAMETER LinkTarget
Distinguished name of an OU to link the GPO to. Default: don't link.

.PARAMETER Domain
Domain to create the GPO in. Default: the current one.

.EXAMPLE
.\New-PqcTlsGpo.ps1 -OSVersion 2025 -WhatIf

.EXAMPLE
.\New-PqcTlsGpo.ps1 -OSVersion 2022 -TlsProfile compat

.EXAMPLE
.\New-PqcTlsGpo.ps1 -OSVersion 2025 -LinkTarget 'OU=Web,OU=Servers,DC=corp,DC=example,DC=com'
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)] [ValidateSet(2019, 2022, 2025)] [int] $OSVersion,
    [ValidateSet('hardened', 'compat')] [string] $TlsProfile = 'hardened',
    [switch] $NoPq,
    [string] $Name,
    [string] $LinkTarget,
    [string] $Domain
)
Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'PqcTls.psm1')

# Build (and, for 2025, the first update with hybrid ML-KEM) for each version.
$targets = @{
    2019 = @{ Build = 17763; Ubr = 0 }
    2022 = @{ Build = 20348; Ubr = 0 }
    2025 = @{ Build = 26100; Ubr = 33158 }
}
$t = $targets[$OSVersion]
$platform = ConvertTo-PqcTlsPlatform -Build $t.Build -Ubr $t.Ubr -ProductName "Windows Server $OSVersion"
$settings = Get-PqcTlsPolicy -Platform $platform -TlsProfile $TlsProfile -NoPq:$NoPq
$plan = Get-PqcTlsRegistryPlan -Settings $settings -Target Policy

if (-not $Name) { $Name = "PQC TLS - Windows Server $OSVersion ($TlsProfile)" }
$gpArgs = @{}
if ($Domain) { $gpArgs.Domain = $Domain }

if (-not (Get-Command -Name Set-GPRegistryValue -ErrorAction SilentlyContinue)) {
    throw 'The GroupPolicy module is missing: install RSAT Group Policy Management Tools.'
}

$gpo = Get-GPO -Name $Name @gpArgs -ErrorAction SilentlyContinue
if ($null -eq $gpo) {
    if ($PSCmdlet.ShouldProcess($Name, 'New-GPO')) {
        $gpo = New-GPO -Name $Name @gpArgs -Comment (
            "Post-quantum TLS hardening (profile $TlsProfile) for Windows Server $OSVersion. " +
            'Made by New-PqcTlsGpo.ps1 from https://github.com/willwh/pqc')
        # User settings are unused; skipping them speeds up processing.
        $gpo.GpoStatus = 'UserSettingsDisabled'
    }
} else {
    Write-Host "Updating the existing GPO '$Name'."
}

foreach ($item in $plan) {
    $key = $item.Path -replace '^HKLM:\\', 'HKLM\'
    if ($PSCmdlet.ShouldProcess("$Name : $key\$($item.Name)", "set $($item.Type) = $($item.Data -join ',')")) {
        Set-GPRegistryValue -Guid $gpo.Id @gpArgs -Key $key -ValueName $item.Name -Type $item.Type -Value $item.Data | Out-Null
    }
}

if ($LinkTarget -and $PSCmdlet.ShouldProcess($LinkTarget, "link GPO '$Name'")) {
    New-GPLink -Guid $gpo.Id @gpArgs -Target $LinkTarget -LinkEnabled Yes | Out-Null
    Write-Host "Linked to $LinkTarget."
}

$wmi = "SELECT * FROM Win32_OperatingSystem WHERE BuildNumber = `"$($t.Build)`" AND ProductType <> `"1`""
Write-Host @"

GPO '$Name' for Windows Server ${OSVersion}, profile '$TlsProfile':
  Server protocols on   $($settings.ServerEnabled -join ', ')
  Server protocols off  $($settings.ServerDisabled -join ', ')
  Cipher suites         $($settings.CipherSuites -join ', ')
  Groups                $($settings.Curves -join ', ')

Scope it to Windows Server $OSVersion only, with a WMI filter (GPMC > WMI Filters, namespace root\CIMv2):
  $wmi

Next: test on one server (gpupdate /force, restart, then tls_audit.py from another machine) before linking widely.
"@
if ($settings.ServerDisabled -contains 'TLS 1.2') {
    Write-Warning ("'hardened' turns server-side TLS 1.2 off for every service on the targeted servers " +
        '(RDP, WinRM over HTTPS, SQL Server, AD FS, LDAPS, ...). Run Set-PqcTls.ps1 -WhatIf on a few of them first: it lists the services it finds.')
}
if ($OSVersion -eq 2025 -and $settings.PostQuantum) {
    Write-Warning 'The ML-KEM groups need the July 2026 update (KB5099536) or later on every targeted server; use -NoPq for servers without it.'
}
