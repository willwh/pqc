# SPDX-License-Identifier: Apache-2.0
# Pester 5 tests for PqcTls.psm1, Set-PqcTls.ps1 and New-PqcTlsGpo.ps1. The
# registry, services and Group Policy cmdlets are faked, so these run anywhere
# pwsh does (including Linux and CI). They check the logic, not SChannel itself:
# validate on a real server too (see README).
#
#   Invoke-Pester windows/tests

BeforeAll {
    $root = Split-Path -Parent $PSScriptRoot
    Import-Module (Join-Path $root 'PqcTls.psm1') -Force
    $SetScript = Join-Path $root 'Set-PqcTls.ps1'
    $GpoScript = Join-Path $root 'New-PqcTlsGpo.ps1'

    # Windows-only commands don't exist on Linux, and Pester can only mock
    # commands that exist, so stub them.
    # The stubs need the real parameters for -ParameterFilter to see them.
    $stubs = @{
        'Get-Service'         = { [CmdletBinding()] param([string[]] $Name) }
        'Get-GPO'             = { [CmdletBinding()] param([string] $Name, [guid] $Guid, [string] $Domain) }
        'New-GPO'             = { [CmdletBinding()] param([string] $Name, [string] $Domain, [string] $Comment) }
        'Set-GPRegistryValue' = { [CmdletBinding()] param([guid] $Guid, [string] $Domain, [string] $Key,
                                    [string] $ValueName, [string] $Type, $Value) }
        'New-GPLink'          = { [CmdletBinding()] param([guid] $Guid, [string] $Domain, [string] $Target,
                                    [string] $LinkEnabled) }
    }
    foreach ($cmd in $stubs.Keys) {
        if (-not (Get-Command $cmd -ErrorAction SilentlyContinue)) {
            Set-Item -Path "function:global:$cmd" -Value $stubs[$cmd]
        }
    }

    $LocalSsl  = 'HKLM:\SYSTEM\CurrentControlSet\Control\Cryptography\Configuration\Local\SSL\00010002'
    $PolicySsl = 'HKLM:\SOFTWARE\Policies\Microsoft\Cryptography\Configuration\SSL\00010002'
    $Protocols = 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols'
    $CurrentVersion = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'

    # In-memory registry shared by the mocks: "path|name" -> @{ Type; Data }.
    function Reset-FakeRegistry([int] $Build = 26100, [int] $Ubr = 33158) {
        $global:PqcFakeReg = @{}
        Set-Fake $CurrentVersion CurrentBuildNumber String "$Build"
        Set-Fake $CurrentVersion UBR DWord $Ubr
        Set-Fake $CurrentVersion ProductName String 'Windows Server Test'
    }
    function Set-Fake($Path, $Name, $Type, $Data) { $global:PqcFakeReg["$Path|$Name"] = @{ Type = $Type; Data = $Data } }
    function Get-Fake($Path, $Name) { $global:PqcFakeReg["$Path|$Name"] }

    function Use-FakeHost {
        Mock -ModuleName PqcTls Get-PqcRegValue {
            $v = $global:PqcFakeReg["$Path|$Name"]
            if ($null -eq $v) { [pscustomobject]@{ Exists = $false; Type = $null; Data = $null } }
            else { [pscustomobject]@{ Exists = $true; Type = $v.Type; Data = $v.Data } }
        }
        Mock -ModuleName PqcTls Set-PqcRegValue { $global:PqcFakeReg["$Path|$Name"] = @{ Type = $Type; Data = $Data } }
        Mock -ModuleName PqcTls Remove-PqcRegValue { $global:PqcFakeReg.Remove("$Path|$Name") }
        Mock -ModuleName PqcTls Get-Service { }
        Mock -ModuleName PqcTls Test-PqcTlsAdmin { $true }
        Mock Test-PqcTlsAdmin { $true }
        Mock Restart-PqcTlsComputer { }
    }
}

Describe 'ConvertTo-PqcTlsPlatform' {
    It 'maps <Build>.<Ubr> to Server <Version>, TLS 1.3 <Tls13>, ML-KEM <MlKem>' -ForEach @(
        @{ Build = 17763; Ubr = 0;     Version = 2019; Tls13 = $false; MlKem = $false }
        @{ Build = 20348; Ubr = 9999;  Version = 2022; Tls13 = $true;  MlKem = $false }
        @{ Build = 26100; Ubr = 33157; Version = 2025; Tls13 = $true;  MlKem = $false }
        @{ Build = 26100; Ubr = 33158; Version = 2025; Tls13 = $true;  MlKem = $true }
        @{ Build = 29550; Ubr = 0;     Version = 2025; Tls13 = $true;  MlKem = $true }
    ) {
        $p = ConvertTo-PqcTlsPlatform -Build $Build -Ubr $Ubr
        $p.Version | Should -Be $Version
        $p.Tls13 | Should -Be $Tls13
        $p.MlKem | Should -Be $MlKem
    }

    It 'marks Server 2016 as unsupported' {
        (ConvertTo-PqcTlsPlatform -Build 14393).Supported | Should -BeFalse
    }
}

Describe 'Get-PqcTlsPolicy' {
    BeforeAll {
        $p2025 = ConvertTo-PqcTlsPlatform -Build 26100 -Ubr 33158
        $p2025old = ConvertTo-PqcTlsPlatform -Build 26100 -Ubr 100
        $p2022 = ConvertTo-PqcTlsPlatform -Build 20348
        $p2019 = ConvertTo-PqcTlsPlatform -Build 17763
    }

    It 'puts the hybrid ML-KEM groups first on patched Server 2025' {
        $s = Get-PqcTlsPolicy -Platform $p2025
        $s.PostQuantum | Should -BeTrue
        $s.Curves | Should -Be @('x25519_mlkem768', 'secp256r1_mlkem768', 'secp384r1_mlkem1024', 'curve25519', 'NistP256', 'NistP384')
    }

    It 'uses classical groups only on <Name>' -ForEach @(
        @{ Name = 'unpatched 2025'; P = 'p2025old' }, @{ Name = '2022'; P = 'p2022' }
    ) {
        $s = Get-PqcTlsPolicy -Platform (Get-Variable $P -ValueOnly)
        $s.PostQuantum | Should -BeFalse
        $s.Curves | Should -Be @('curve25519', 'NistP256', 'NistP384')
    }

    It 'leaves ML-KEM out with -NoPq' {
        (Get-PqcTlsPolicy -Platform $p2025 -NoPq).Curves | Should -Not -Contain 'x25519_mlkem768'
    }

    It "'hardened' is TLS 1.3 only on the server side" {
        $s = Get-PqcTlsPolicy -Platform $p2022 -TlsProfile hardened
        $s.ServerEnabled | Should -Be @('TLS 1.3')
        $s.ServerDisabled | Should -Be @('SSL 2.0', 'SSL 3.0', 'TLS 1.0', 'TLS 1.1', 'TLS 1.2')
    }

    It "'compat' keeps TLS 1.2" {
        $s = Get-PqcTlsPolicy -Platform $p2022 -TlsProfile compat
        $s.ServerEnabled | Should -Be @('TLS 1.2', 'TLS 1.3')
        $s.ServerDisabled | Should -Not -Contain 'TLS 1.2'
    }

    It "refuses 'hardened' on Server 2019 (no TLS 1.3)" {
        { Get-PqcTlsPolicy -Platform $p2019 -TlsProfile hardened } | Should -Throw '*Use -TlsProfile compat*'
    }

    It "'compat' on Server 2019 is TLS 1.2 with no TLS 1.3 suites" {
        $s = Get-PqcTlsPolicy -Platform $p2019 -TlsProfile compat
        $s.ServerEnabled | Should -Be @('TLS 1.2')
        $s.CipherSuites | Should -Not -Contain 'TLS_AES_256_GCM_SHA384'
    }

    It 'only offers forward-secret AEAD suites, and keeps TLS 1.2 suites for outbound connections' {
        $s = Get-PqcTlsPolicy -Platform $p2025
        $s.CipherSuites | ForEach-Object { $_ | Should -Match '^TLS_(AES_\d+_GCM_SHA\d+|ECDHE_(ECDSA|RSA)_WITH_AES_\d+_GCM_SHA\d+)$' }
        $s.CipherSuites | Should -Contain 'TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256'
    }

    It 'refuses unsupported Windows versions' {
        { Get-PqcTlsPolicy -Platform (ConvertTo-PqcTlsPlatform -Build 14393) } | Should -Throw '*Server 2019, 2022 and 2025*'
    }
}

Describe 'Get-PqcTlsRegistryPlan' {
    BeforeAll { $s = Get-PqcTlsPolicy -Platform (ConvertTo-PqcTlsPlatform -Build 26100 -Ubr 33158) }

    It 'writes the local SSL key as multi-strings' {
        $plan = Get-PqcTlsRegistryPlan -Settings $s -Target Local
        $f = $plan | Where-Object { $_.Path -eq $LocalSsl -and $_.Name -eq 'Functions' }
        $f.Type | Should -Be 'MultiString'
        $f.Data[0] | Should -Be 'TLS_AES_256_GCM_SHA384'
    }

    It 'writes the policy key the way the SSL Configuration Settings template does' {
        $plan = Get-PqcTlsRegistryPlan -Settings $s -Target Policy
        ($plan | Where-Object { $_.Path -eq $PolicySsl -and $_.Name -eq 'Functions' }).Type | Should -Be 'String'
        ($plan | Where-Object { $_.Path -eq $PolicySsl -and $_.Name -eq 'EccCurves' }).Type | Should -Be 'MultiString'
        $plan.Path | Should -Not -Contain $LocalSsl
    }

    It 'turns TLS 1.0 off and TLS 1.3 on for the server' {
        $plan = Get-PqcTlsRegistryPlan -Settings $s
        ($plan | Where-Object { $_.Path -eq "$Protocols\TLS 1.0\Server" -and $_.Name -eq 'Enabled' }).Data | Should -Be 0
        ($plan | Where-Object { $_.Path -eq "$Protocols\TLS 1.3\Server" -and $_.Name -eq 'Enabled' }).Data | Should -Be 1
        $plan.Path | Should -Not -BeLike '*\Client'
    }
}

Describe 'Get-PqcTlsConflict' {
    BeforeEach { Reset-FakeRegistry; Use-FakeHost }

    It "blocks 'hardened' when SQL Server is running" {
        Mock -ModuleName PqcTls Get-Service { [pscustomobject]@{ Name = 'MSSQLSERVER'; Status = 'Running' } } -ParameterFilter { $Name -eq 'MSSQLSERVER' }
        $s = Get-PqcTlsPolicy -Platform (ConvertTo-PqcTlsPlatform -Build 20348)
        $c = @(Get-PqcTlsConflict -Settings $s)
        $c.Count | Should -Be 1
        $c[0].Severity | Should -Be 'Block'
        $c[0].Item | Should -Be 'service MSSQLSERVER'
    }

    It "ignores stopped services" {
        Mock -ModuleName PqcTls Get-Service { [pscustomobject]@{ Name = 'TermService'; Status = 'Stopped' } } -ParameterFilter { $Name -eq 'TermService' }
        $s = Get-PqcTlsPolicy -Platform (ConvertTo-PqcTlsPlatform -Build 20348)
        @(Get-PqcTlsConflict -Settings $s).Count | Should -Be 0
    }

    It "doesn't block 'compat' (TLS 1.2 stays on)" {
        Mock -ModuleName PqcTls Get-Service { [pscustomobject]@{ Name = 'TermService'; Status = 'Running' } } -ParameterFilter { $Name -eq 'TermService' }
        $s = Get-PqcTlsPolicy -Platform (ConvertTo-PqcTlsPlatform -Build 20348) -TlsProfile compat
        @(Get-PqcTlsConflict -Settings $s).Count | Should -Be 0
    }

    It 'warns when Group Policy overrides the local curve order' {
        Set-Fake $PolicySsl EccCurves MultiString @('NistP256')
        $s = Get-PqcTlsPolicy -Platform (ConvertTo-PqcTlsPlatform -Build 20348) -TlsProfile compat
        $c = @(Get-PqcTlsConflict -Settings $s)
        $c[0].Severity | Should -Be 'Warn'
        $c[0].Item | Should -Be 'Group Policy EccCurves'
    }
}

Describe 'Backup, apply and restore' {
    BeforeEach {
        Reset-FakeRegistry; Use-FakeHost
        Set-Fake "$Protocols\TLS 1.0\Server" Enabled DWord 1          # existed before
        Set-Fake $LocalSsl EccCurves MultiString @('NistP256', 'curve25519')
        $s = Get-PqcTlsPolicy -Platform (ConvertTo-PqcTlsPlatform -Build 26100 -Ubr 33158)
        $plan = Get-PqcTlsRegistryPlan -Settings $s
        $backup = Join-Path $TestDrive 'backup.json'
    }

    It 'applies every value, then changes nothing on a second run' {
        $n = Invoke-PqcTlsRegistryPlan -Plan $plan
        $n | Should -Be $plan.Count
        (Get-Fake $LocalSsl EccCurves).Data[0] | Should -Be 'x25519_mlkem768'
        Invoke-PqcTlsRegistryPlan -Plan $plan | Should -Be 0
    }

    It "doesn't write anything with -WhatIf, but counts what would change" {
        $before = $global:PqcFakeReg.Count
        Invoke-PqcTlsRegistryPlan -Plan $plan -WhatIf | Should -Be $plan.Count
        $global:PqcFakeReg.Count | Should -Be $before
        (Get-Fake $LocalSsl EccCurves).Data[0] | Should -Be 'NistP256'
    }

    It 'restores changed values and removes the ones that were absent' {
        Backup-PqcTlsRegistry -Plan $plan -Path $backup
        Invoke-PqcTlsRegistryPlan -Plan $plan | Out-Null
        Restore-PqcTlsRegistry -Path $backup
        (Get-Fake "$Protocols\TLS 1.0\Server" Enabled).Data | Should -Be 1
        (Get-Fake $LocalSsl EccCurves).Data | Should -Be @('NistP256', 'curve25519')
        Get-Fake "$Protocols\TLS 1.3\Server" Enabled | Should -BeNullOrEmpty
        Get-Fake $LocalSsl Functions | Should -BeNullOrEmpty
    }

    It 'keeps a single-item multi-string a list after the JSON round trip' {
        Set-Fake $LocalSsl EccCurves MultiString @('NistP256')
        Backup-PqcTlsRegistry -Plan $plan -Path $backup
        Invoke-PqcTlsRegistryPlan -Plan $plan | Out-Null
        Restore-PqcTlsRegistry -Path $backup
        ,(Get-Fake $LocalSsl EccCurves).Data | Should -BeOfType [string[]]
    }
}

Describe 'Set-PqcTls.ps1' {
    BeforeEach { Reset-FakeRegistry -Build 26100 -Ubr 33158; Use-FakeHost; $backup = Join-Path $TestDrive 'b.json' }

    It 'applies hardened with ML-KEM and writes a backup' {
        & $SetScript -BackupPath $backup 6>$null 3>$null
        (Get-Fake $LocalSsl EccCurves).Data[0] | Should -Be 'x25519_mlkem768'
        (Get-Fake "$Protocols\TLS 1.2\Server" Enabled).Data | Should -Be 0
        $backup | Should -Exist
    }

    It 'changes nothing with -WhatIf' {
        & $SetScript -WhatIf 6>$null 3>$null
        Get-Fake $LocalSsl EccCurves | Should -BeNullOrEmpty
    }

    It 'stops when a service needs TLS 1.2, unless -Force' {
        Mock -ModuleName PqcTls Get-Service { [pscustomobject]@{ Name = 'TermService'; Status = 'Running' } } -ParameterFilter { $Name -eq 'TermService' }
        { & $SetScript -BackupPath $backup 6>$null 3>$null } | Should -Throw '*may need TLS 1.2*'
        Get-Fake $LocalSsl EccCurves | Should -BeNullOrEmpty
        & $SetScript -BackupPath $backup -Force 6>$null 3>$null
        (Get-Fake $LocalSsl EccCurves).Data[0] | Should -Be 'x25519_mlkem768'
    }

    It 'requires elevation' {
        Mock Test-PqcTlsAdmin { $false }
        { & $SetScript -BackupPath $backup 6>$null 3>$null } | Should -Throw '*elevated*'
    }

    It 'restores from a backup' {
        Set-Fake $LocalSsl EccCurves MultiString @('NistP384')
        & $SetScript -BackupPath $backup 6>$null 3>$null
        & $SetScript -Restore $backup 6>$null 3>$null
        (Get-Fake $LocalSsl EccCurves).Data | Should -Be @('NistP384')
    }

    It 'restarts only with -Restart and only if something changed' {
        & $SetScript -BackupPath $backup -Restart 6>$null 3>$null
        Should -Invoke Restart-PqcTlsComputer -Times 1 -Exactly
        & $SetScript -BackupPath $backup -Restart 6>$null 3>$null
        Should -Invoke Restart-PqcTlsComputer -Times 1 -Exactly
    }
}

Describe 'New-PqcTlsGpo.ps1' {
    BeforeEach {
        Use-FakeHost
        $global:PqcFakeGp = @()
        Mock Get-GPO { }
        Mock New-GPO { [pscustomobject]@{ Id = [guid]::Empty; DisplayName = $Name; GpoStatus = 'AllSettingsEnabled' } }
        Mock Set-GPRegistryValue { $global:PqcFakeGp += [pscustomobject]@{ Key = $Key; ValueName = $ValueName; Type = $Type; Value = $Value } }
        Mock New-GPLink { }
    }

    It 'creates an unlinked GPO with ML-KEM curves for 2025' {
        & $GpoScript -OSVersion 2025 6>$null 3>$null
        Should -Invoke New-GPO -Times 1 -Exactly -ParameterFilter { $Name -eq 'PQC TLS - Windows Server 2025 (hardened)' }
        Should -Invoke New-GPLink -Times 0
        $curves = $global:PqcFakeGp | Where-Object ValueName -eq 'EccCurves'
        $curves.Key | Should -Be ($PolicySsl -replace '^HKLM:\\', 'HKLM\')
        $curves.Value[0] | Should -Be 'x25519_mlkem768'
        ($global:PqcFakeGp | Where-Object ValueName -eq 'Functions').Type | Should -Be 'String'
    }

    It 'links only when -LinkTarget is given' {
        & $GpoScript -OSVersion 2022 -TlsProfile compat -LinkTarget 'OU=Web,DC=corp,DC=example' 6>$null 3>$null
        Should -Invoke New-GPLink -Times 1 -Exactly -ParameterFilter { $Target -eq 'OU=Web,DC=corp,DC=example' }
        ($global:PqcFakeGp | Where-Object ValueName -eq 'EccCurves').Value | Should -Not -Contain 'x25519_mlkem768'
    }

    It 'updates an existing GPO instead of creating one' {
        Mock Get-GPO { [pscustomobject]@{ Id = [guid]::NewGuid(); DisplayName = $Name } }
        & $GpoScript -OSVersion 2025 6>$null 3>$null
        Should -Invoke New-GPO -Times 0
        $global:PqcFakeGp.Count | Should -BeGreaterThan 0
    }

    It "refuses 'hardened' for 2019" {
        { & $GpoScript -OSVersion 2019 6>$null 3>$null } | Should -Throw '*Use -TlsProfile compat*'
    }

    It 'changes nothing with -WhatIf' {
        & $GpoScript -OSVersion 2025 -WhatIf 6>$null 3>$null
        Should -Invoke New-GPO -Times 0
        Should -Invoke Set-GPRegistryValue -Times 0
    }
}
