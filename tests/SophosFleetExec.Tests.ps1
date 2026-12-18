# Pester 5+. Run from the repo root: Invoke-Pester .\tests
# Dot-sourcing loads the functions only: the add-on returns before its Main.

BeforeAll {
    . (Join-Path $PSScriptRoot '..\SophosFleetExec.ps1') -DataPath (Join-Path $TestDrive 'data') -LogPath (Join-Path $TestDrive 'logs') -TransferPath (Join-Path $TestDrive 'transfer')
}

Describe 'Get-CriticalMatch' {
    It 'flags <cmd> (<mode>)' -ForEach @(
        @{ mode = 'shell'; cmd = 'reboot' }
        @{ mode = 'shell'; cmd = 'shutdown -h now' }
        @{ mode = 'shell'; cmd = 'systemctl reboot' }
        @{ mode = 'shell'; cmd = 'service ips:restart -ds nosync' }
        @{ mode = 'shell'; cmd = 'rm -rf /tmp/x' }
        @{ mode = 'shell'; cmd = 'find /var -name x -delete' }
        @{ mode = 'shell'; cmd = 'dd if=/dev/zero of=/dev/sda' }
        @{ mode = 'shell'; cmd = 'echo x > /etc/passwd' }
        @{ mode = 'shell'; cmd = 'iptables -F' }
        @{ mode = 'shell'; cmd = 'ip link set eth0 down' }
        @{ mode = 'shell'; cmd = 'kill -9 1234' }
        @{ mode = 'shell'; cmd = 'crontab -r' }
        @{ mode = 'shell'; cmd = 'chmod -R 777 /' }
        @{ mode = 'shell'; cmd = 'REBOOT' }
        @{ mode = 'console'; cmd = 'system reboot' }
        # Known false positive: costs one extra prompt, by design.
        @{ mode = 'shell'; cmd = 'cat /log/reboot.log' }
    ) {
        @(Get-CriticalMatch $mode $cmd).Count | Should -BeGreaterThan 0
    }

    It 'lets <cmd> (<mode>) through' -ForEach @(
        @{ mode = 'shell'; cmd = 'uptime' }
        @{ mode = 'shell'; cmd = 'ls -la /tmp' }
        @{ mode = 'shell'; cmd = 'iptables -L -n' }
        @{ mode = 'shell'; cmd = 'ip addr show' }
        @{ mode = 'shell'; cmd = 'systemctl status sshd' }
        @{ mode = 'shell'; cmd = 'crontab -l' }
        @{ mode = 'shell'; cmd = 'chmod 644 /tmp/x' }
        @{ mode = 'console'; cmd = 'system diagnostics show version-info' }
        # Shell-only rules do not apply to the device console.
        @{ mode = 'console'; cmd = 'rm -rf /tmp/x' }
    ) {
        @(Get-CriticalMatch $mode $cmd).Count | Should -Be 0
    }

    It 'names the matched text' {
        Get-CriticalMatch 'shell' 'sleep 5; reboot' | Should -Match "matched: 'reboot'"
    }
}

Describe 'ConvertTo-ScheduleTime' {
    BeforeAll {
        # Mid-January: no daylight saving change near this date in any time zone.
        $now = [datetime]::new(2026, 1, 15, 10, 0, 0, [DateTimeKind]::Local)
    }

    It 'parses <text>' -ForEach @(
        @{ text = 'today 19:30'; at = [datetime]::new(2026, 1, 15, 19, 30, 0) }
        @{ text = 'tomorrow 02:00'; at = [datetime]::new(2026, 1, 16, 2, 0, 0) }
        @{ text = 'Tomorrow 9:05'; at = [datetime]::new(2026, 1, 16, 9, 5, 0) }
        @{ text = 'today 10:02'; at = [datetime]::new(2026, 1, 15, 10, 2, 0) }
        @{ text = 'today 23:59'; at = [datetime]::new(2026, 1, 15, 23, 59, 0) }
    ) {
        $r = ConvertTo-ScheduleTime $text $now
        $r.Error | Should -BeNullOrEmpty
        $r.At | Should -Be $at
    }

    It 'refuses <text>' -ForEach @(
        @{ text = '' }
        @{ text = 'now' }
        @{ text = '19:30' }
        @{ text = 'today 24:00' }
        @{ text = 'today 19:60' }
        @{ text = 'today 7pm' }
        @{ text = 'next week 10:00' }
        @{ text = "today 19:30`n" }
        # Less than 2 minutes ahead, or in the past.
        @{ text = 'today 10:01' }
        @{ text = 'today 09:00' }
    ) {
        $r = ConvertTo-ScheduleTime $text $now
        $r.At | Should -BeNullOrEmpty
        $r.Error | Should -Not -BeNullOrEmpty
    }

    It 'refuses a time skipped by daylight saving' -Skip:(-not [TimeZoneInfo]::Local.IsInvalidTime([datetime]'2026-03-29T02:30')) {
        # Runs only in EU time zones (spring forward on 2026-03-29).
        $r = ConvertTo-ScheduleTime 'today 02:30' ([datetime]'2026-03-29T00:00')
        $r.At | Should -BeNullOrEmpty
        $r.Error | Should -Match 'daylight saving'
    }
}

Describe 'Get-RunState' {
    It '<status> rc=<rc> clean=<clean> is <run>' -ForEach @(
        @{ status = 'OK'; rc = $null; clean = $false; run = 'OK' }
        @{ status = 'OK'; rc = 0; clean = $false; run = 'OK' }
        @{ status = 'OK'; rc = 1; clean = $false; run = 'FAILED' }
        @{ status = 'CLOSED'; rc = $null; clean = $false; run = 'OK' }
        @{ status = 'STOPPED'; rc = $null; clean = $false; run = 'STOPPED' }
        @{ status = 'NOTRUN'; rc = $null; clean = $false; run = 'NOT RUN' }
        @{ status = 'TIMEOUT'; rc = $null; clean = $true; run = 'TIMEOUT' }
        @{ status = 'TIMEOUT'; rc = 0; clean = $true; run = 'TIMEOUT' }
        @{ status = 'TIMEOUT'; rc = 1; clean = $true; run = 'FAILED' }
        @{ status = 'TIMEOUT'; rc = $null; clean = $false; run = 'FAILED' }
        @{ status = 'FAIL'; rc = $null; clean = $false; run = 'FAILED' }
    ) {
        Get-RunState @{ Status = $status; Rc = $rc; Clean = $clean } | Should -BeExactly $run
    }
}

Describe 'Test-TransferName' {
    It 'accepts <n>' -ForEach @(
        @{ n = 'capture.pcap' }
        @{ n = 'a' }
        @{ n = 'x-1_2.tar.gz' }
        @{ n = '.profile' }
        @{ n = '-rf' }
        @{ n = 'a' * 128 }
    ) {
        Test-TransferName $n | Should -BeTrue
    }

    It 'rejects <why>' -ForEach @(
        @{ n = ''; why = 'empty' }
        @{ n = '.'; why = 'dot' }
        @{ n = '..'; why = 'parent' }
        @{ n = '../etc/passwd'; why = 'path traversal' }
        @{ n = 'a/b'; why = 'subfolder' }
        @{ n = 'a\b'; why = 'backslash' }
        @{ n = '*'; why = 'wildcard' }
        @{ n = 'a?.log'; why = 'single-char wildcard' }
        @{ n = 'a b'; why = 'space' }
        @{ n = 'a;rm -rf x'; why = 'shell metacharacter' }
        @{ n = '$(id)'; why = 'command substitution' }
        @{ n = 'file.'; why = 'trailing dot (Windows drops it)' }
        @{ n = 'CON'; why = 'Windows device name' }
        @{ n = 'nul.txt'; why = 'Windows device name with extension' }
        @{ n = 'com1'; why = 'Windows device name, lower case' }
        @{ n = 'a' * 129; why = 'over 128 chars' }
        @{ n = "a`n"; why = 'trailing newline' }
        @{ n = "caf$([char]0xE9)"; why = 'non-ASCII' }
    ) {
        Test-TransferName $n | Should -BeFalse
    }
}

Describe 'Get-TransferFolderName' {
    It 'maps <name> to <want>' -ForEach @(
        @{ name = 'FW Berlin'; want = 'FW Berlin' }
        @{ name = 'fw01.example.com'; want = 'fw01.example.com' }
        @{ name = 'a/b:c*d'; want = 'a_b_c_d' }
        @{ name = '..'; want = '10.0.0.1' }
        @{ name = ' . '; want = '10.0.0.1' }
        @{ name = 'CON'; want = '_CON' }
        @{ name = 'aux.lab'; want = '_aux.lab' }
        @{ name = 'x' * 70; want = 'x' * 64 }
    ) {
        Get-TransferFolderName ([pscustomobject]@{ Name = $name; Host = '10.0.0.1' }) | Should -BeExactly $want
    }

    It 'uses a Windows-safe IPv6 host when the name is empty' {
        Get-TransferFolderName ([pscustomobject]@{ Name = ''; Host = '2001:db8::1' }) | Should -BeExactly '2001_db8__1'
    }
}

Describe 'Get-FreeFilePath' {
    BeforeEach {
        $dir = Join-Path $TestDrive ([guid]::NewGuid().ToString('N'))
        [void](New-Item -ItemType Directory -Path $dir)
    }

    It 'keeps the name when it is free' {
        Get-FreeFilePath $dir 'a.pcap' '20261127-150000' | Should -BeExactly (Join-Path $dir 'a.pcap')
    }
    It 'adds the time stamp before the extension when the name is taken' {
        Set-Content -LiteralPath (Join-Path $dir 'a.pcap') -Value x
        Get-FreeFilePath $dir 'a.pcap' '20261127-150000' | Should -BeExactly (Join-Path $dir 'a-20261127-150000.pcap')
    }
    It 'counts up when the stamped name is taken too' {
        Set-Content -LiteralPath (Join-Path $dir 'a.pcap') -Value x
        Set-Content -LiteralPath (Join-Path $dir 'a-20261127-150000.pcap') -Value x
        Get-FreeFilePath $dir 'a.pcap' '20261127-150000' | Should -BeExactly (Join-Path $dir 'a-20261127-150000-2.pcap')
    }
    It 'appends the stamp to a dot file' {
        Set-Content -LiteralPath (Join-Path $dir '.profile') -Value x
        Get-FreeFilePath $dir '.profile' '20261127-150000' | Should -BeExactly (Join-Path $dir '.profile-20261127-150000')
    }
}

Describe 'Get-TransferPlan' {
    It 'gives each firewall its own folder under the transfer path' {
        $a = [pscustomobject]@{ Id = 'aaaaaaaa-0000-0000-0000-000000000001'; Name = 'FW-A'; Host = '10.0.0.1' }
        $b = [pscustomobject]@{ Id = 'bbbbbbbb-0000-0000-0000-000000000002'; Name = 'FW-B'; Host = '10.0.0.2' }
        $plan = @(Get-TransferPlan @($a, $b) 'x.log' '20261127-150000')
        $plan.Count | Should -Be 2
        $plan[0].Dest | Should -BeExactly (Join-Path $TransferPath 'FW-A\x.log')
        $plan[1].Dir | Should -BeExactly (Join-Path $TransferPath 'FW-B')
    }

    It 'separates firewalls whose names map to the same folder' {
        $a = [pscustomobject]@{ Id = 'aaaaaaaa-0000-0000-0000-000000000001'; Name = 'Lab FW'; Host = '10.0.0.1' }
        $b = [pscustomobject]@{ Id = 'bbbbbbbb-0000-0000-0000-000000000002'; Name = 'lab fw'; Host = '10.0.0.2' }
        $plan = @(Get-TransferPlan @($a, $b) 'x.log' '20261127-150000')
        Split-Path -Leaf $plan[0].Dir | Should -BeExactly 'Lab FW_aaaaaaaa'
        Split-Path -Leaf $plan[1].Dir | Should -BeExactly 'lab fw_bbbbbbbb'
    }
}

Describe 'Get-RunState without a Clean key' {
    It 'treats a TIMEOUT without Clean as FAILED instead of throwing' {
        Get-RunState @{ Status = 'TIMEOUT'; Rc = $null } | Should -BeExactly 'FAILED'
    }
}

# The end marker follows the command on the same line: anything that swallows it turns the run into a TIMEOUT.
# Same cases as the Linux edition, whose verdicts were cross-checked against /bin/sh.
Describe 'Get-ShellEndProblem' {
    It 'lets the marker run after <ok>' -ForEach @(
        @{ ok = 'uptime' }
        @{ ok = 'echo a#b' }
        @{ ok = 'echo $#' }
        @{ ok = 'echo ${#HOME}' }
        @{ ok = 'echo "#x"' }
        @{ ok = "echo '#x'" }
        @{ ok = 'echo \#x' }
        @{ ok = 'echo "a"#b' }
        @{ ok = "echo 'it''s'" }
        @{ ok = 'echo "a\"b"' }
        @{ ok = 'ls;' }
        @{ ok = 'ls ;;' }
        @{ ok = 'ls ; ;' }
        @{ ok = 'sleep 5 &' }
        @{ ok = 'df -h | grep /var' }
        @{ ok = 'find /tmp -name x -exec ls {} \;' }
        @{ ok = "printf '%s\n' x" }
    ) {
        Get-ShellEndProblem $ok | Should -BeNullOrEmpty
    }

    It 'refuses <bad> (<why>)' -ForEach @(
        @{ bad = 'uptime # note'; why = 'comment' }
        @{ bad = '#x'; why = 'comment' }
        @{ bad = 'ls;#x'; why = 'comment' }
        @{ bad = 'ls|#x'; why = 'comment' }
        @{ bad = "echo 'a#b' # c"; why = 'comment' }
        @{ bad = 'echo "abc'; why = 'unclosed " quote' }
        @{ bad = "echo 'abc"; why = "unclosed ' quote" }
        @{ bad = 'echo "a\"'; why = 'unclosed " quote' }
        @{ bad = 'ls |'; why = 'ends with |' }
        @{ bad = 'ls ||'; why = 'ends with |' }
        @{ bad = 'ls \'; why = 'backslash' }
        @{ bad = 'false &&'; why = 'ends with &&' }
        @{ bad = 'ls && ;'; why = 'ends with &&' }
        @{ bad = 'a && b &&'; why = 'ends with &&' }
        @{ bad = ';'; why = 'no command' }
        @{ bad = ' ; ; '; why = 'no command' }
    ) {
        Get-ShellEndProblem $bad | Should -BeLike "*$why*"
    }
}

# The run casts AnswerYes with [bool], and [bool]"false" is $true: a wrong type must make the file invalid.
Describe 'Read-Job' {
    BeforeAll {
        $Script:NewJobFile = { param([hashtable]$Change)
            $id = [guid]::NewGuid().ToString()
            $job = [ordered]@{ Id = $id; Status = 'Pending'; AtUtc = [DateTime]::UtcNow.AddHours(1).ToString('o'); Mode = 'shell'; Command = 'uptime'
                AnswerYes = $false; Critical = @(); FirewallIds = @([guid]::NewGuid().ToString()); TargetNames = @('fw01')
                Created = '2026-12-07 10:00:00'; CreatedBy = 'PC\user on PC'; Result = ''; Updated = ''; TaskGone = $false }
            foreach ($k in $Change.Keys) { $job[$k] = $Change[$k] }
            $path = Join-Path $TestDrive "$id.json"
            [IO.File]::WriteAllText($path, (ConvertTo-Json -InputObject $job -Depth 4))
            $path
        }
    }

    It 'reads a valid job' { Read-Job (& $Script:NewJobFile @{}) | Should -Not -BeNullOrEmpty }
    It 'reads one critical match' { Read-Job (& $Script:NewJobFile @{ Critical = @('reboot') }) | Should -Not -BeNullOrEmpty }
    It 'reads AnswerYes true as bool' { (Read-Job (& $Script:NewJobFile @{ AnswerYes = $true })).AnswerYes | Should -BeExactly $true }

    It 'ignores <field> = <shown>' -ForEach @(
        @{ field = 'AnswerYes'; value = 'false'; shown = '"false"' }
        @{ field = 'AnswerYes'; value = 0; shown = '0' }
        @{ field = 'AnswerYes'; value = $null; shown = 'null' }
        @{ field = 'TaskGone'; value = 'no'; shown = '"no"' }
        @{ field = 'Critical'; value = 5; shown = '5' }
        @{ field = 'Critical'; value = $null; shown = 'null' }
        @{ field = 'TargetNames'; value = @('fw01', 7); shown = '["fw01", 7]' }
        @{ field = 'Result'; value = 1; shown = '1' }
        @{ field = 'Created'; value = $null; shown = 'null' }
        @{ field = 'CreatedBy'; value = @('a'); shown = '["a"]' }
        @{ field = 'Updated'; value = $false; shown = 'false' }
        # Content checks: each of these has the right type.
        @{ field = 'Id'; value = '11111111-2222-3333-4444-555555555555'; shown = 'another Id than the file name' }
        @{ field = 'Mode'; value = 'bash'; shown = '"bash"' }
        @{ field = 'Mode'; value = 'Shell'; shown = '"Shell" (wrong case)' }
        @{ field = 'Command'; value = ''; shown = 'empty' }
        @{ field = 'Command'; value = "iptables $([char]0x2013)F"; shown = 'text with an en dash' }
        @{ field = 'Command'; value = "uptime`nreboot"; shown = 'two lines' }
        @{ field = 'FirewallIds'; value = @(); shown = 'an empty list' }
        @{ field = 'FirewallIds'; value = @('fw01'); shown = '["fw01"] (no GUID)' }
        @{ field = 'Status'; value = 'Ready'; shown = '"Ready"' }
        @{ field = 'Status'; value = 'pending'; shown = '"pending" (wrong case)' }
    ) {
        Read-Job (& $Script:NewJobFile @{ $field = $value }) | Should -BeNullOrEmpty
    }
}

# The line runs on the firewall's shell; Git for Windows brings a sh to run it here.
Describe 'Get-StageLine' {
    BeforeDiscovery {
        $git = Get-Command git.exe -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
        $sh = if ($git) { @('..\bin\sh.exe', '..\..\bin\sh.exe') | ForEach-Object { Join-Path (Split-Path $git.Source) $_ } | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1 }
    }
    BeforeAll {
        $src = Join-Path $TestDrive 'a.log'
        [IO.File]::WriteAllText($src, 'x' * 600)
        $stage = 'ssm-test-' + [guid]::NewGuid().ToString('N').Substring(0, 12)
        function Invoke-StageLine { param([string]$Sh, [string]$Prefix, [string]$Path, [long]$Max)
            $file = Join-Path $TestDrive 'stage.sh'
            [IO.File]::WriteAllText($file, $Prefix + (Get-StageLine $Path.Replace('\', '/') $stage $Max 't') + "`nrm -f /tmp/$stage`n")
            (@(& $Sh $file) -join "`n").Trim()
        }
    }

    It 'asks the file system for the size first' { Get-StageLine '/log/a.log' 'st' 10 't' | Should -BeLike '*s=$(stat -L -c %s "$f" 2>/dev/null) && * || s=$(($(wc -c < "$f")));*' }
    It 'fills in file, stage, limit and token' {
        $l = Get-StageLine '/log/a.log' 'ssm-xfer-1' 2147483648 'abc'
        $l | Should -BeLike "f='/log/a.log'; t='/tmp/ssm-xfer-1'; *"
        $l | Should -BeLike '*-gt 2147483648 ]*'
        $l | Should -BeLike '*echo "SSM_STAGE_$((1+1))_abc $w"'
    }
    It 'prints <want> for <case>' -Skip:(-not $sh) -ForEach @(
        @{ case = 'a file at the limit'; prefix = ''; max = 600; want = 'ok'; sh = $sh }
        @{ case = 'a file over the limit'; prefix = ''; max = 599; want = 'toobig'; sh = $sh }
        # A wrong wc proves that the size came from stat.
        @{ case = 'a size from stat, wc not asked'; prefix = 'wc() { echo 1; }; '; max = 599; want = 'toobig'; sh = $sh }
        @{ case = 'no stat'; prefix = 'stat() { return 1; }; '; max = 599; want = 'toobig'; sh = $sh }
        @{ case = 'stat without a number'; prefix = 'stat() { echo x; }; '; max = 599; want = 'toobig'; sh = $sh }
        @{ case = 'stat without output'; prefix = 'stat() { :; }; '; max = 599; want = 'toobig'; sh = $sh }
    ) {
        Invoke-StageLine $sh $prefix $src $max | Should -BeExactly "SSM_STAGE_2_t $want"
    }
    It 'prints missing for a missing file' -Skip:(-not $sh) -ForEach @(@{ sh = $sh }) {
        Invoke-StageLine $sh '' (Join-Path $TestDrive 'none.log') 600 | Should -BeExactly 'SSM_STAGE_2_t missing'
    }
}

Describe 'Get-ShellCommand' {
    It 'drops trailing semicolons' { Get-ShellCommand ' uptime ;; ' | Should -BeExactly 'uptime' }
    It 'drops semicolons separated by blanks' { Get-ShellCommand 'uptime ; ; ' | Should -BeExactly 'uptime' }
    It 'keeps an escaped semicolon before a dropped one' { Get-ShellCommand 'find . -exec ls {} \; ;' | Should -BeExactly 'find . -exec ls {} \;' }
    It 'keeps an escaped trailing semicolon' { Get-ShellCommand 'find . -exec ls {} \;' | Should -BeExactly 'find . -exec ls {} \;' }
    It 'drops only the unescaped one after it' { Get-ShellCommand 'find . -exec ls {} \;;' | Should -BeExactly 'find . -exec ls {} \;' }
}
