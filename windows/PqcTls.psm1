# SPDX-License-Identifier: Apache-2.0
# Shared logic for Set-PqcTls.ps1 and New-PqcTlsGpo.ps1: the TLS policy for each
# Windows Server version and profile, platform detection, pre-flight checks, and
# registry backup/restore. All registry access goes through the *-PqcRegValue
# functions so the Pester tests can mock it.
#Requires -Version 5.1
Set-StrictMode -Version 3.0

# --- Registry locations ------------------------------------------------------

# Where Enable-TlsEccCurve / Enable-TlsCipherSuite keep the local settings.
$script:LocalSslKey  = 'HKLM:\SYSTEM\CurrentControlSet\Control\Cryptography\Configuration\Local\SSL\00010002'
# Where the "SSL Cipher Suite Order" / "ECC Curve Order" Group Policy settings
# go. If set, they override the local ones.
$script:PolicySslKey = 'HKLM:\SOFTWARE\Policies\Microsoft\Cryptography\Configuration\SSL\00010002'
$script:ProtocolsKey = 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols'

# --- Policy ------------------------------------------------------------------

# Builds that matter. Server 2025 got hybrid ML-KEM in SChannel with the
# July 14, 2026 update (KB5099536, 26100.33158); later builds have it too.
$script:Builds = @{ 2019 = 17763; 2022 = 20348; 2025 = 26100 }
$script:MlKemMinUbr2025 = 33158

# Hybrid ML-KEM first, classical ECDHE as the fallback, as on Linux.
$script:PqGroups      = @('x25519_mlkem768', 'secp256r1_mlkem768', 'secp384r1_mlkem1024')
$script:ClassicGroups = @('curve25519', 'NistP256', 'NistP384')

$script:Tls13Suites = @('TLS_AES_256_GCM_SHA384', 'TLS_AES_128_GCM_SHA256')
# Forward-secret AEAD only. These stay in the list even for 'hardened': the
# cipher suite order is machine-wide and also used for this server's own
# outbound (client) connections, which may still need TLS 1.2.
$script:Tls12Suites = @(
    'TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384'
    'TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384'
    'TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256'
    'TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256'
)

function Get-PqcTlsPlatform {
    <#
    .SYNOPSIS
    Describe this machine: Windows Server version, build, and what it can do.
    #>
    [CmdletBinding()]
    param()
    $cv = Get-PqcRegValue -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -Name CurrentBuildNumber
    $ubr = Get-PqcRegValue -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -Name UBR
    $name = Get-PqcRegValue -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -Name ProductName
    ConvertTo-PqcTlsPlatform -Build ([int]$cv.Data) -Ubr ([int]$ubr.Data) -ProductName $name.Data
}

function ConvertTo-PqcTlsPlatform {
    <#
    .SYNOPSIS
    Platform object from a build number (also used for GPOs, where the target
    isn't this machine).
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [int] $Build,
        [int] $Ubr = 0,
        [string] $ProductName = ''
    )
    $version = if ($Build -ge $script:Builds[2025]) { 2025 }
               elseif ($Build -ge $script:Builds[2022]) { 2022 }
               elseif ($Build -ge $script:Builds[2019]) { 2019 }
               else { $null }
    [pscustomobject]@{
        ProductName = $ProductName
        Version     = $version
        Build       = $Build
        Ubr         = $Ubr
        Supported   = $null -ne $version
        # Server 2022 is the first Windows Server with server-side TLS 1.3.
        Tls13       = $Build -ge $script:Builds[2022]
        MlKem       = ($Build -gt $script:Builds[2025]) -or
                      ($Build -eq $script:Builds[2025] -and $Ubr -ge $script:MlKemMinUbr2025)
    }
}

function Get-PqcTlsPolicy {
    <#
    .SYNOPSIS
    The TLS settings for a platform and profile.
    .DESCRIPTION
    hardened: server accepts TLS 1.3 only (needs Server 2022+).
    compat:   server accepts TLS 1.2 and 1.3 (1.2 only on Server 2019).
    Both: AEAD forward-secret suites only, hybrid ML-KEM groups first where the
    OS supports them, SSL 2/3 and TLS 1.0/1.1 off.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] $Platform,
        [ValidateSet('hardened', 'compat')] [string] $TlsProfile = 'hardened',
        # Leave the ML-KEM groups out even where they're available.
        [switch] $NoPq
    )
    if (-not $Platform.Supported) {
        throw "Windows build $($Platform.Build) isn't supported; Server 2019, 2022 and 2025 are."
    }
    if ($TlsProfile -eq 'hardened' -and -not $Platform.Tls13) {
        throw "Server $($Platform.Version) has no server-side TLS 1.3, so 'hardened' (TLS 1.3 only) would leave no protocol. Use -TlsProfile compat."
    }

    $enable = @(if ($TlsProfile -eq 'compat') { 'TLS 1.2' }) + @(if ($Platform.Tls13) { 'TLS 1.3' })
    $disable = @('SSL 2.0', 'SSL 3.0', 'TLS 1.0', 'TLS 1.1') + @(if ($TlsProfile -eq 'hardened') { 'TLS 1.2' })
    $pq = $Platform.MlKem -and -not $NoPq

    [pscustomobject]@{
        Profile         = $TlsProfile
        Platform        = $Platform
        ServerEnabled   = $enable
        ServerDisabled  = $disable
        CipherSuites    = @(if ($Platform.Tls13) { $script:Tls13Suites }) + $script:Tls12Suites
        Curves          = @(if ($pq) { $script:PqGroups }) + $script:ClassicGroups
        PostQuantum     = $pq
    }
}

# --- Registry plan -----------------------------------------------------------

function Get-PqcTlsRegistryPlan {
    <#
    .SYNOPSIS
    Every registry value the settings need, as Path/Name/Type/Data objects.
    .PARAMETER Target
    Local: the keys the TLS cmdlets write (for Set-PqcTls.ps1).
    Policy: the Group Policy keys (for New-PqcTlsGpo.ps1).
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] $Settings,
        [ValidateSet('Local', 'Policy')] [string] $Target = 'Local'
    )
    $plan = [System.Collections.Generic.List[object]]::new()
    $add = { param($p, $n, $t, $d) $plan.Add([pscustomobject]@{ Path = $p; Name = $n; Type = $t; Data = $d }) }

    foreach ($proto in $Settings.ServerEnabled) {
        & $add "$script:ProtocolsKey\$proto\Server" 'Enabled' 'DWord' 1
        & $add "$script:ProtocolsKey\$proto\Server" 'DisabledByDefault' 'DWord' 0
    }
    foreach ($proto in $Settings.ServerDisabled) {
        & $add "$script:ProtocolsKey\$proto\Server" 'Enabled' 'DWord' 0
        & $add "$script:ProtocolsKey\$proto\Server" 'DisabledByDefault' 'DWord' 1
    }
    if ($Target -eq 'Local') {
        & $add $script:LocalSslKey 'Functions' 'MultiString' ([string[]]$Settings.CipherSuites)
        & $add $script:LocalSslKey 'EccCurves' 'MultiString' ([string[]]$Settings.Curves)
    } else {
        # Same value types the SSL Configuration Settings administrative template writes.
        & $add $script:PolicySslKey 'Functions' 'String' ($Settings.CipherSuites -join ',')
        & $add $script:PolicySslKey 'EccCurves' 'MultiString' ([string[]]$Settings.Curves)
    }
    $plan
}

# --- Pre-flight --------------------------------------------------------------

# Services that accept TLS through SChannel and commonly still need TLS 1.2 from
# their clients. 'hardened' turns TLS 1.2 off for all of them, not just IIS.
$script:TlsServices = @(
    @{ Name = 'TermService';  Why = 'Remote Desktop: older RDP clients and gateways only do TLS 1.2' }
    @{ Name = 'TSGateway';    Why = 'RD Gateway' }
    @{ Name = 'MSSQLSERVER';  Why = 'SQL Server: versions before 2022 (and many drivers) only do TLS 1.2' }
    @{ Name = 'MSSQL$*';      Why = 'SQL Server named instance' }
    @{ Name = 'adfssrv';      Why = 'AD FS' }
    @{ Name = 'NTDS';         Why = 'Domain controller: LDAPS clients' }
    @{ Name = 'MSExchange*';  Why = 'Exchange: SMTP/IMAP/POP and older Outlook clients' }
    @{ Name = 'WsusService';  Why = 'WSUS over HTTPS: older clients' }
)

function Get-PqcTlsConflict {
    <#
    .SYNOPSIS
    Things that would break with, or override, the new settings.
    .OUTPUTS
    Objects with Severity (Block / Warn), Item and Detail.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Settings)

    if ($Settings.ServerDisabled -contains 'TLS 1.2') {
        foreach ($svc in $script:TlsServices) {
            foreach ($s in @(Get-Service -Name $svc.Name -ErrorAction SilentlyContinue | Where-Object Status -eq 'Running')) {
                [pscustomobject]@{ Severity = 'Block'; Item = "service $($s.Name)"
                    Detail = "$($svc.Why). 'hardened' turns server-side TLS 1.2 off machine-wide." }
            }
        }
        if (@(Get-ChildItem -Path WSMan:\localhost\Listener -ErrorAction SilentlyContinue |
              Where-Object { $_.Keys -contains 'Transport=HTTPS' }).Count -gt 0) {
            [pscustomobject]@{ Severity = 'Block'; Item = 'WinRM HTTPS listener'
                Detail = 'Remote PowerShell over HTTPS from older clients needs TLS 1.2.' }
        }
    }

    foreach ($name in 'Functions', 'EccCurves') {
        $v = Get-PqcRegValue -Path $script:PolicySslKey -Name $name
        if ($v.Exists) {
            [pscustomobject]@{ Severity = 'Warn'; Item = "Group Policy $name"
                Detail = "A GPO sets $name ($($v.Data -join ',')), which overrides the local setting. Use New-PqcTlsGpo.ps1 for these servers instead." }
        }
    }

    # IIS 10 on Server 2022+ can turn TLS 1.3 off per binding (sslFlags 32).
    if (Get-Command -Name Get-WebBinding -ErrorAction SilentlyContinue) {
        foreach ($b in @(Get-WebBinding -Protocol https -ErrorAction SilentlyContinue)) {
            if (([int]$b.sslFlags -band 32) -ne 0) {
                [pscustomobject]@{ Severity = 'Warn'; Item = "IIS binding $($b.bindingInformation)"
                    Detail = "Has 'Disable TLS 1.3 over TCP' set, so it gets no TLS 1.3 and no post-quantum key exchange." }
            }
        }
    }
}

# --- Apply / backup / restore ------------------------------------------------

function Backup-PqcTlsRegistry {
    <#
    .SYNOPSIS
    Save the current state of every value in the plan (including "absent") to JSON.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] $Plan,
        [Parameter(Mandatory)] [string] $Path
    )
    $state = foreach ($item in $Plan) {
        $v = Get-PqcRegValue -Path $item.Path -Name $item.Name
        [pscustomobject]@{ Path = $item.Path; Name = $item.Name; Exists = $v.Exists; Type = $v.Type; Data = $v.Data }
    }
    $dir = Split-Path -Parent $Path
    if ($dir -and -not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
    ConvertTo-Json -InputObject @($state) -Depth 4 | Set-Content -LiteralPath $Path -Encoding UTF8
}

function Restore-PqcTlsRegistry {
    <#
    .SYNOPSIS
    Put every value saved by Backup-PqcTlsRegistry back, deleting the ones that didn't exist.
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param([Parameter(Mandatory)] [string] $Path)
    foreach ($item in @(Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json)) {
        if ($item.Exists) {
            # Not "$data = if ...": that would unroll a one-item array into a string.
            $data = $item.Data
            if ($item.Type -eq 'MultiString') { $data = [string[]]@($item.Data) }
            if ($PSCmdlet.ShouldProcess("$($item.Path)\$($item.Name)", "restore $($item.Type) = $($data -join ',')")) {
                Set-PqcRegValue -Path $item.Path -Name $item.Name -Type $item.Type -Data $data
            }
        } elseif ($PSCmdlet.ShouldProcess("$($item.Path)\$($item.Name)", 'remove (did not exist before)')) {
            Remove-PqcRegValue -Path $item.Path -Name $item.Name
        }
    }
}

function Invoke-PqcTlsRegistryPlan {
    <#
    .SYNOPSIS
    Write every value in the plan that differs. Returns the number written.
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param([Parameter(Mandatory)] $Plan)
    $changed = 0
    foreach ($item in $Plan) {
        $cur = Get-PqcRegValue -Path $item.Path -Name $item.Name
        if ($cur.Exists -and (Compare-PqcRegData $cur.Data $item.Data)) { continue }
        if ($PSCmdlet.ShouldProcess("$($item.Path)\$($item.Name)", "set $($item.Type) = $($item.Data -join ',')")) {
            Set-PqcRegValue -Path $item.Path -Name $item.Name -Type $item.Type -Data $item.Data
        }
        $changed++
    }
    $changed
}

function Compare-PqcRegData($a, $b) {
    # Order matters for the multi-string lists (it's the preference order).
    (@($a) -join "`n") -ceq (@($b) -join "`n")
}

# --- Host access (mocked in tests) --------------------------------------------

function Restart-PqcTlsComputer {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '')]
    [CmdletBinding()]
    param()
    Restart-Computer -Force
}

function Test-PqcTlsAdmin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    ([Security.Principal.WindowsPrincipal]$id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Get-PqcRegValue {
    [CmdletBinding()]
    param([Parameter(Mandatory)] [string] $Path, [Parameter(Mandatory)] [string] $Name)
    $key = Get-Item -LiteralPath $Path -ErrorAction SilentlyContinue
    if ($null -eq $key -or $key.GetValueNames() -notcontains $Name) {
        return [pscustomobject]@{ Exists = $false; Type = $null; Data = $null }
    }
    [pscustomobject]@{ Exists = $true; Type = [string]$key.GetValueKind($Name); Data = $key.GetValue($Name) }
}

function Set-PqcRegValue {
    # Callers ask ShouldProcess before calling; asking again would prompt twice.
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '')]
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [string] $Path, [Parameter(Mandatory)] [string] $Name,
        [Parameter(Mandatory)] [string] $Type, [Parameter(Mandatory)] $Data
    )
    if (-not (Test-Path -LiteralPath $Path)) { New-Item -Path $Path -Force | Out-Null }
    New-ItemProperty -LiteralPath $Path -Name $Name -PropertyType $Type -Value $Data -Force | Out-Null
}

function Remove-PqcRegValue {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '')]
    [CmdletBinding()]
    param([Parameter(Mandatory)] [string] $Path, [Parameter(Mandatory)] [string] $Name)
    Remove-ItemProperty -LiteralPath $Path -Name $Name -ErrorAction SilentlyContinue
}

Export-ModuleMember -Function Test-PqcTlsAdmin, Restart-PqcTlsComputer, Get-PqcTlsPlatform, ConvertTo-PqcTlsPlatform, Get-PqcTlsPolicy,
    Get-PqcTlsRegistryPlan, Get-PqcTlsConflict, Backup-PqcTlsRegistry, Restore-PqcTlsRegistry,
    Invoke-PqcTlsRegistryPlan, Get-PqcRegValue, Set-PqcRegValue, Remove-PqcRegValue
