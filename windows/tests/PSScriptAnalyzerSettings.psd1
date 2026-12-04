@{
    Severity     = @('Error', 'Warning')
    ExcludeRules = @(
        # The scripts are interactive admin tools; Write-Host is their output.
        'PSAvoidUsingWriteHost'
    )
}
