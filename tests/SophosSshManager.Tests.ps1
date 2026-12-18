# Pester 5+. Run from the repo root: Invoke-Pester .\tests
# Dot-sourcing loads the functions only: the manager returns before its Main.

BeforeAll {
    . (Join-Path $PSScriptRoot '..\SophosSshManager.ps1') -DataPath (Join-Path $TestDrive 'data')

    # Reference parser for ConvertTo-QuotedArg: the same rules ssh.exe uses to split its command line.
    if (-not ('SsmTest.Argv' -as [type])) {
        Add-Type -Namespace SsmTest -Name Argv -MemberDefinition @'
[DllImport("shell32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
static extern IntPtr CommandLineToArgvW(string cmdLine, out int numArgs);
[DllImport("kernel32.dll")]
static extern IntPtr LocalFree(IntPtr mem);
public static string[] Split(string cmdLine) {
    int n;
    IntPtr p = CommandLineToArgvW(cmdLine, out n);
    try {
        string[] r = new string[n];
        for (int i = 0; i < n; i++) { r[i] = Marshal.PtrToStringUni(Marshal.ReadIntPtr(p, i * IntPtr.Size)); }
        return r;
    } finally { LocalFree(p); }
}
'@
    }
}

Describe 'Test-HostInput' {
    It 'accepts <h>' -ForEach @(
        @{ h = '192.168.1.1' }
        @{ h = '10.0.0.0' }
        @{ h = 'fw01.example.com' }
        @{ h = 'fw01.example.com.' }
        @{ h = 'localhost' }
        @{ h = '2001:db8::1' }
        @{ h = '::1' }
    ) {
        Test-HostInput $h | Should -BeTrue
    }

    It 'rejects <why>' -ForEach @(
        @{ h = ''; why = 'empty' }
        @{ h = '   '; why = 'blank' }
        @{ h = '-oProxyCommand=calc'; why = 'ssh option injection' }
        @{ h = '010.0.0.1'; why = 'leading zero (octal)' }
        @{ h = '256.1.1.1'; why = 'octet out of range' }
        @{ h = '10.1'; why = 'IPv4 shorthand' }
        @{ h = "fw01`n"; why = 'trailing newline' }
        @{ h = 'fw 01'; why = 'space' }
        @{ h = 'fw01;calc'; why = 'shell metacharacter' }
        @{ h = 'user@fw01'; why = 'user part' }
        @{ h = 'fe80::1%12'; why = 'IPv6 scope id' }
        @{ h = '-fw01'; why = 'leading dash' }
        @{ h = 'fw01-.example.com'; why = 'label ending in dash' }
        @{ h = ('a' * 64) + '.example.com'; why = 'label over 63 chars' }
    ) {
        Test-HostInput $h | Should -BeFalse
    }
}

Describe 'Test-NewHostInput' {
    It 'accepts <h>' -ForEach @(
        @{ h = '192.168.1.1' }
        @{ h = '127.0.0.1' }
        @{ h = '::1' }
        @{ h = '2001:db8::1' }
        @{ h = '::ffff:192.168.1.1' }
        @{ h = 'fw01.example.com' }
        @{ h = 'fw01.example.com.' }
        @{ h = '0x7f.example.com' }
        @{ h = '1e100.net' }
        @{ h = '223.255.255.255' }
        @{ h = '240.0.0.1' }
    ) {
        Test-NewHostInput $h | Should -BeTrue
    }

    It 'rejects <h> (<why>)' -ForEach @(
        @{ h = '0.0.0.0'; why = 'unspecified' }
        @{ h = '::'; why = 'unspecified' }
        @{ h = '::ffff:0.0.0.0'; why = 'mapped unspecified' }
        @{ h = '255.255.255.255'; why = 'broadcast' }
        @{ h = '224.0.0.1'; why = 'multicast' }
        @{ h = '239.255.255.250'; why = 'multicast' }
        @{ h = 'ff02::1'; why = 'multicast' }
        @{ h = '::ffff:224.0.0.1'; why = 'mapped multicast' }
        @{ h = '0x7f000001'; why = 'hex IPv4' }
        @{ h = '0X7F000001'; why = 'hex IPv4' }
        @{ h = '0x7f.1'; why = 'inet_aton form' }
        @{ h = '0xc0.0xa8.0x1.0x1'; why = 'inet_aton form' }
        @{ h = '0x7f.0x1.'; why = 'inet_aton form, trailing dot' }
        @{ h = '010.0.0.1'; why = 'refused by Test-HostInput' }
    ) {
        Test-NewHostInput $h | Should -BeFalse
    }

    It 'leaves old entries to Test-HostInput' { Test-HostInput '0.0.0.0' | Should -BeTrue }
}

Describe 'Get-CanonicalHost' {
    It 'maps <h> to <c>' -ForEach @(
        @{ h = '2001:0db8:0::1'; c = '2001:db8::1' }
        @{ h = '2001:DB8::1'; c = '2001:db8::1' }
        @{ h = 'FW01.Example.com.'; c = 'fw01.example.com' }
        @{ h = '10.0.0.1'; c = '10.0.0.1' }
        @{ h = 'fe80::1%12'; c = 'fe80::1%12' }
    ) {
        Get-CanonicalHost $h | Should -BeExactly $c
    }
}

Describe 'Split-HostPort' {
    It 'splits <text>' -ForEach @(
        @{ text = 'fw01.example.com'; h = 'fw01.example.com'; p = 22 }
        @{ text = ' FW01.Example.COM. '; h = 'fw01.example.com'; p = 22 }
        @{ text = '10.0.0.1:2222'; h = '10.0.0.1'; p = 2222 }
        @{ text = '[2001:db8::1]'; h = '2001:db8::1'; p = 22 }
        @{ text = '[2001:db8::1]:2200'; h = '2001:db8::1'; p = 2200 }
        @{ text = '2001:db8::1'; h = '2001:db8::1'; p = 22 }
        @{ text = '2001:0DB8:0::1'; h = '2001:db8::1'; p = 22 }
        @{ text = '[2001:0db8:0:0::1]:2200'; h = '2001:db8::1'; p = 2200 }
    ) {
        $rh, $rp = Split-HostPort $text
        $rh | Should -BeExactly $h
        $rp | Should -Be $p
    }
}

Describe 'ConvertTo-QuotedArg' {
    It 'leaves a plain value unquoted' { ConvertTo-QuotedArg 'abc' | Should -BeExactly 'abc' }
    It 'quotes an empty value' { ConvertTo-QuotedArg '' | Should -BeExactly '""' }
    It 'quotes spaces' { ConvertTo-QuotedArg 'a b' | Should -BeExactly '"a b"' }

    It 'round-trips <name> through CommandLineToArgvW' -ForEach @(
        @{ name = 'empty'; v = '' }
        @{ name = 'space'; v = 'a b' }
        @{ name = 'tab'; v = "a`tb" }
        @{ name = 'inner quote'; v = 'a"b' }
        @{ name = 'backslash before quote'; v = 'a\"b' }
        @{ name = 'trailing backslash'; v = 'C:\Program Files\x\' }
        @{ name = 'many trailing backslashes'; v = 'a b\\\' }
        @{ name = 'only quotes'; v = '""' }
        @{ name = 'UNC path'; v = '\\server\share\a b' }
        @{ name = 'ssh option'; v = 'UserKnownHostsFile=C:\Users\a b\known_hosts' }
    ) {
        # First token is the program name, parsed by different rules.
        $parsed = [SsmTest.Argv]::Split('ssh.exe ' + (ConvertTo-QuotedArg $v))
        $parsed.Count | Should -Be 2
        $parsed[1] | Should -BeExactly $v
    }
}

Describe 'Read-SshString' {
    BeforeAll {
        function New-WireString { param([string]$s)
            $b = [Text.Encoding]::ASCII.GetBytes($s)
            $n = $b.Length
            # Parenthesized: the comma binds tighter than -band.
            [byte[]]@((($n -shr 24) -band 255), (($n -shr 16) -band 255), (($n -shr 8) -band 255), ($n -band 255)) + $b
        }
    }

    It 'reads the string at offset 0' {
        Read-SshString (New-WireString 'aes256-ctr') 0 | Should -BeExactly 'aes256-ctr'
    }
    It 'reads the next string after the first' {
        [byte[]]$b = (New-WireString 'aes256-ctr') + (New-WireString 'bcrypt')
        Read-SshString $b 14 | Should -BeExactly 'bcrypt'
    }
    It 'reads an empty string' {
        Read-SshString (New-WireString '') 0 | Should -BeExactly ''
    }
    It 'returns null when the length field is cut off' {
        Read-SshString ([byte[]]@(0, 0, 1)) 0 | Should -BeNullOrEmpty
    }
    It 'returns null when the length points past the end' {
        Read-SshString ([byte[]]@(0, 0, 0, 9, 65, 66)) 0 | Should -BeNullOrEmpty
    }
    It 'returns null for a negative length (high bit set)' {
        Read-SshString ([byte[]]@(255, 255, 255, 255, 65)) 0 | Should -BeNullOrEmpty
    }
    It 'returns null when the offset is past the end' {
        Read-SshString (New-WireString 'x') 10 | Should -BeNullOrEmpty
    }
}

Describe 'Get-ScpDownloadArgLine' {
    BeforeAll {
        $Script:Algo = [ordered]@{ Ciphers = 'aes256-gcm@openssh.com' }
        function Split-ScpLine { param($Fw, [string]$Local) [SsmTest.Argv]::Split('scp.exe ' + (Get-ScpDownloadArgLine $Fw '/tmp/a.bin' $Local)) }
    }

    It 'uses the hardened base, the pinned host key and the absolute ssh.exe' {
        $a = Split-ScpLine ([pscustomobject]@{ Host = 'fw01.example.com'; Port = 22; User = 'admin' }) 'C:\x y\a.bin'
        $a | Should -Contain 'StrictHostKeyChecking=yes'
        $a | Should -Contain 'IdentitiesOnly=yes'
        $a[[array]::IndexOf($a, '-F') + 1] | Should -BeExactly 'none'
        $a[[array]::IndexOf($a, '-S') + 1] | Should -BeExactly $Script:SshExe
        $a[[array]::IndexOf($a, '-i') + 1] | Should -BeExactly $Script:Paths.Key
    }

    It 'passes user and port as -o options (scp reads -l and -p differently)' {
        $a = Split-ScpLine ([pscustomobject]@{ Host = 'fw01.example.com'; Port = 2222; User = 'admin' }) 'C:\a.bin'
        $a | Should -Contain 'User=admin'
        $a | Should -Contain 'Port=2222'
        foreach ($bad in '-l', '-p', '-P', '-O', '-q', '-r') { $a -ccontains $bad | Should -BeFalse -Because $bad }
    }

    It 'ends with --, the remote <want> and the local path' -ForEach @(
        @{ h = 'fw01.example.com'; want = 'fw01.example.com:/tmp/a.bin' }
        @{ h = '10.0.0.1'; want = '10.0.0.1:/tmp/a.bin' }
        @{ h = '2001:db8::1'; want = '[2001:db8::1]:/tmp/a.bin' }
    ) {
        $a = Split-ScpLine ([pscustomobject]@{ Host = $h; Port = 22; User = 'admin' }) 'C:\x y\a.bin'
        $a[-3..-1] | Should -BeExactly @('--', $want, 'C:\x y\a.bin')
    }
}

Describe 'Get-LastLine' {
    It 'returns the last non-blank line, trimmed' { Get-LastLine "a`r`n  b  `r`n`r`n" | Should -BeExactly 'b' }
    It 'returns an empty string for <name>' -ForEach @(
        @{ name = 'empty text'; t = '' }
        @{ name = 'blank lines'; t = "`r`n  `n" }
        @{ name = 'null'; t = $null }
    ) {
        Get-LastLine $t | Should -BeExactly ''
    }
}

Describe 'Get-DashboardColumns' {
    BeforeAll {
        function New-Fw { param([int]$NameLen, [int]$HostLen) [pscustomobject]@{ Name = 'n' * $NameLen; Host = 'h' * $HostLen; Port = 22 } }
    }

    It 'window <w>, name <n>, host <h>: NAME <name>, HOST:PORT <addr>' -ForEach @(
        # Room for everything: always 30, also with short entries.
        @{ w = 159; n = 8; h = 12; name = 30; addr = 30 }
        @{ w = 159; n = 40; h = 60; name = 30; addr = 30 }
        @{ w = 132; n = 29; h = 29; name = 30; addr = 30 }
        # 120-column window: unused width goes to DETAIL first, then HOST:PORT is cut before NAME.
        @{ w = 119; n = 28; h = 12; name = 29; addr = 18 }
        @{ w = 119; n = 8; h = 28; name = 18; addr = 29 }
        @{ w = 119; n = 28; h = 28; name = 29; addr = 18 }
        @{ w = 79; n = 28; h = 28; name = 18; addr = 18 }
    ) {
        $cw = Get-DashboardColumns $w @(New-Fw $n $h)
        $cw.NAME | Should -Be $name
        $cw['HOST:PORT'] | Should -Be $addr
    }

    It 'leaves room for DETAIL from 108 columns on, with long entries' {
        foreach ($w in 108..200) { $w - 1 - ((Get-DashboardColumns $w @(New-Fw 40 60)).Values | Measure-Object -Sum).Sum | Should -BeGreaterOrEqual 20 -Because "width $w" }
    }
    It 'works without firewalls' { (Get-DashboardColumns 119 @()).NAME | Should -BeGreaterOrEqual 18 }
    It 'widens # with the row count' { (Get-DashboardColumns 200 @(1..100 | ForEach-Object { New-Fw 5 5 }))['#'] | Should -Be 4 }
}

# Check times follow Get-SteadySeconds, so a wall clock step cannot hold or rush a check.
Describe 'Steady clock' {
    BeforeAll {
        $Script:Clock = 5000.0
        Mock Get-SteadySeconds { $Script:Clock }
        Mock Start-Check { $Row.Job = @{ Mode = $Mode; Handle = @{ IsCompleted = $false }; Flag = @{ Started = $false } } }
    }
    BeforeEach {
        $Script:Clock = 5000.0
        $row = New-RowState ([pscustomobject]@{ Id = 'a'; Name = 'fw01'; Host = '10.0.0.1'; Port = 22 })
        $Script:State = @{ a = $row }
    }

    It 'makes a new firewall due at once' {
        [void](Update-Checks)
        $row.Job.Mode | Should -BeExactly 'full'
    }
    It 'starts a check when the steady clock reaches its time, not before' {
        $row.NextSsh = 5100.0; $row.NextProbe = 5060.0
        $Script:Clock = 5059.0; [void](Update-Checks); $row.Job | Should -BeNullOrEmpty
        $Script:Clock = 5060.0; [void](Update-Checks); $row.Job.Mode | Should -BeExactly 'probe'
    }
    It 'shows <want> after <s> s' -ForEach @(
        @{ s = 0; want = '0s ago' }
        @{ s = 119; want = '119s ago' }
        @{ s = 600; want = '10m ago' }
        @{ s = 7200; want = '2h ago' }
    ) {
        $Script:Clock = 5000.0 + $s
        Format-Age 5000.0 | Should -BeExactly $want
    }
    It 'shows never without a time' { Format-Age $null | Should -BeExactly 'never' }
    It 'waits for a missing HA peer, then warns' {
        $new = { @{ Ssh = 'Shell OK'; HaState = 'Standalone'; HaRole = $null; Status = 'OK'; Reason = '' } }
        $res = & $new; Update-StandaloneWindow $row $res 5000.0 | Should -Be $HaRescanSeconds
        $res.Status | Should -BeExactly 'OK'
        $res = & $new; Update-StandaloneWindow $row $res (5000.0 + $HaGiveUpSeconds) | Should -Be $SshIntervalSeconds
        $res.Status | Should -BeExactly 'WARN'
    }
}

Describe 'Get-SteadySeconds' {
    It 'counts seconds' {
        $a = Get-SteadySeconds; Start-Sleep -Milliseconds 300
        (Get-SteadySeconds) - $a | Should -BeGreaterThan 0.25
        (Get-SteadySeconds) - $a | Should -BeLessThan 10
    }
}
