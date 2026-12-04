# SPDX-License-Identifier: Apache-2.0
# Lint the Windows scripts with PSScriptAnalyzer, then run the Pester tests.
# Installs Pester 5 and PSScriptAnalyzer for the current user if missing.
#
#   pwsh windows/tests/Invoke-Tests.ps1        # Windows, Linux or macOS
#   windows/tests/run.sh                       # same, in a container (podman or docker)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot

foreach ($m in @(@{ Name = 'Pester'; Min = '5.5.0' }, @{ Name = 'PSScriptAnalyzer'; Min = '1.22.0' })) {
    if (-not (Get-Module -ListAvailable $m.Name | Where-Object Version -ge $m.Min)) {
        Install-Module $m.Name -MinimumVersion $m.Min -Scope CurrentUser -Force -SkipPublisherCheck
    }
}
Import-Module Pester -MinimumVersion 5.5.0

$issues = @(Invoke-ScriptAnalyzer -Path $root -Settings (Join-Path $PSScriptRoot 'PSScriptAnalyzerSettings.psd1'))
$issues | Format-Table -AutoSize RuleName, Severity, ScriptName, Line, Message | Out-String -Width 200 | Write-Host
Write-Host "PSScriptAnalyzer: $($issues.Count) issue(s)"

$cfg = New-PesterConfiguration
$cfg.Run.Path = $PSScriptRoot
$cfg.Run.PassThru = $true
$cfg.Output.Verbosity = 'Detailed'
$result = Invoke-Pester -Configuration $cfg

if ($issues.Count -gt 0 -or $result.FailedCount -gt 0) { exit 1 }
