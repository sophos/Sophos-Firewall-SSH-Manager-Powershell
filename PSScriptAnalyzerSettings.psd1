# Invoke-ScriptAnalyzer -Path .\SophosSshManager.ps1 -Settings .\PSScriptAnalyzerSettings.psd1
# Goal: a clean run, so any new finding stands out. Excluded rules do not fit an interactive console tool.
@{
    Severity     = @('Error', 'Warning')

    ExcludeRules = @(
        # Console UI: colored output is the product, not a side channel.
        'PSAvoidUsingWriteHost'
        # Internal helpers, not cmdlets: -WhatIf/-Confirm would never be used.
        'PSUseShouldProcessForStateChangingFunctions'
        # Names such as Get-Firewalls / Save-Firewalls read better for collections.
        'PSUseSingularNouns'
        # Best-effort cleanup (dispose, kill, delete temp files) must not stop the caller.
        'PSAvoidUsingEmptyCatchBlock'
        # False positives: script parameters used inside functions, and variables used
        # in script blocks invoked by another function (dynamic scope).
        'PSReviewUnusedParameter'
    )

    Rules        = @{
        # Target is Windows PowerShell 5.1: flag syntax that only PowerShell 7 parses.
        PSUseCompatibleSyntax = @{
            Enable         = $true
            TargetVersions = @('5.1')
        }
    }
}
