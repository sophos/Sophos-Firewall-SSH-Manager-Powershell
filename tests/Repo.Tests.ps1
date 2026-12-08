# Pester 5+. Run from the repo root: Invoke-Pester .\tests
# Repository rules from CLAUDE.md that a test can check.

BeforeDiscovery {
    $root = Split-Path $PSScriptRoot -Parent
    $scripts = @(Get-ChildItem -LiteralPath $root -Filter *.ps1 | ForEach-Object { @{ Name = $_.Name; Path = $_.FullName } })
    # Extension filter, not -Include: PS 5.1 ignores -Include with -LiteralPath and would scan downloads too.
    $psFiles = @(Get-ChildItem -LiteralPath $root -Recurse -File |
        Where-Object { @('.ps1', '.psd1') -contains $_.Extension -and $_.FullName -notmatch '\\\.git\\' } |
        ForEach-Object { @{ Name = $_.FullName.Substring($root.Length + 1); Path = $_.FullName } })
    $hasAnalyzer = [bool](Get-Module -ListAvailable PSScriptAnalyzer)
}

Describe 'Encoding' {
    # PowerShell 5.1 reads a file without BOM as ANSI: any non-ASCII byte gets garbled.
    It '<Name> is ASCII only' -ForEach $psFiles {
        $bytes = [IO.File]::ReadAllBytes($Path)
        $bad = @(for ($i = 0; $i -lt $bytes.Length; $i++) { if ($bytes[$i] -gt 127) { $i } })
        $bad.Count | Should -Be 0 -Because "first non-ASCII byte at offset $(if ($bad.Count) { $bad[0] })"
    }
}

Describe 'Version' {
    BeforeAll {
        $root = Split-Path $PSScriptRoot -Parent
        function Get-Match { param([string]$File, [string]$Pattern)
            $m = [regex]::Match([IO.File]::ReadAllText((Join-Path $root $File)), $Pattern, 'Multiline')
            if ($m.Success) { $m.Groups[1].Value }
        }
        $semVer = '(\d+\.\d+\.\d+)'
        $manager = Get-Match 'SophosSshManager.ps1' "^\`$Script:AppVersion\s*=\s*'$semVer'"
        $addOn = Get-Match 'SophosFleetExec.ps1' "^\`$addOnVersion\s*=\s*'$semVer'"
        $changelog = Get-Match 'CHANGELOG.md' "^## \[$semVer\] - \d{4}-\d{2}-\d{2}"
    }

    # One release ships both scripts; a version not in the changelog cannot be traced.
    It 'both scripts and the newest CHANGELOG release carry the same version' {
        $manager | Should -Not -BeNullOrEmpty
        $addOn | Should -Be $manager
        $changelog | Should -Be $manager
    }
}

Describe 'PSScriptAnalyzer' -Skip:(-not $hasAnalyzer) {
    BeforeAll {
        $settings = Join-Path (Split-Path $PSScriptRoot -Parent) 'PSScriptAnalyzerSettings.psd1'
    }

    It '<Name> has no findings' -ForEach $scripts {
        $found = @(Invoke-ScriptAnalyzer -Path $Path -Settings $settings)
        $found | ForEach-Object { "{0}:{1} {2}: {3}" -f $Name, $_.Line, $_.RuleName, $_.Message } | Write-Host -ForegroundColor Yellow
        $found.Count | Should -Be 0
    }
}
