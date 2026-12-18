#requires -Version 5.1
<#
.SYNOPSIS
    EXPERIMENTAL add-on of SophosSshManager.ps1 - not fully supported or tested.
    Runs one command on a selected set of Sophos Firewalls (Advanced Shell or Device Console),
    shows a live RUN / RESPONSE table and appends every run to one log file per firewall.
    Uses key, pinned host keys and hardened ssh options of SophosSshManager.ps1 (same folder).
    Details: README-FleetExec.md.
.PARAMETER DataPath
    Data folder of the SSH Manager (key, known_hosts, firewalls.json).
.PARAMETER FirewallIds
    Comma-separated firewall Ids (passed by the SSH Manager [X]). Empty = select here.
.PARAMETER LogPath
    Folder for the per-firewall logs. Default: 'logs' next to the scripts.
.PARAMETER MaxParallel
    Maximum parallel SSH sessions.
.PARAMETER TimeoutSeconds
    Network / menu timeout per step.
.PARAMETER CommandTimeoutSeconds
    Maximum run time of the command itself per firewall.
.PARAMETER TransferPath
    Folder for downloaded files, one subfolder per firewall. Default: 'transfer' next to the scripts.
.PARAMETER TransferTimeoutSeconds
    Maximum time of one file download per firewall.
.PARAMETER MaxDownloadMB
    Largest file a download accepts per firewall; a bigger one is aborted and deleted.
.PARAMETER DryRun
    Dry-run session: no SSH session at all (no pre-check, no command). Every command only
    shows its dry-run summary. Set by the SSH Manager [X] when you choose dry-run mode.
.PARAMETER RunJob
    Id of a scheduled job. Set only by the Windows Task Scheduler task the add-on creates:
    runs that one job unattended (no prompts) and exits.
.EXAMPLE
    .\SophosFleetExec.ps1
#>
[CmdletBinding()]
param(
    [string]$DataPath = (Join-Path $env:LOCALAPPDATA 'SophosSshManager'),
    [string]$FirewallIds = '',
    [string]$LogPath = '',
    [ValidateRange(1, 32)][int]$MaxParallel = 8,
    [ValidateRange(3, 60)][int]$TimeoutSeconds = 10,
    [ValidateRange(5, 3600)][int]$CommandTimeoutSeconds = 60,
    [string]$TransferPath = '',
    [ValidateRange(10, 86400)][int]$TransferTimeoutSeconds = 600,
    [ValidateRange(1, 102400)][int]$MaxDownloadMB = 2048,
    [switch]$DryRun,
    # Part of a file path: GUID only.
    [ValidatePattern('^$|^[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$')][string]$RunJob = ''
)

$ErrorActionPreference = 'Stop'
$Script:SelfPath = $PSCommandPath
if (-not $LogPath) { $LogPath = Join-Path $PSScriptRoot 'logs' }
if (-not $TransferPath) { $TransferPath = Join-Path $PSScriptRoot 'transfer' }
# Cmdlets resolve a relative path against $PWD, [IO.File] and scp against the process directory.
$LogPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($LogPath)
$TransferPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($TransferPath)

# Shared helpers come from the manager itself, so the hardened ssh options, key unlock, host key
# pinning and the SSH session engine exist exactly once. The manager skips its Main when dot-sourced.
$managerScript = Join-Path $PSScriptRoot 'SophosSshManager.ps1'
if (-not (Test-Path -LiteralPath $managerScript -PathType Leaf)) { throw "SophosSshManager.ps1 not found in $PSScriptRoot. Keep both .ps1 files in the same folder." }
. $managerScript -DataPath $DataPath -MaxParallel $MaxParallel -TimeoutSeconds $TimeoutSeconds

# Both scripts ship as one release: the add-on calls the manager's internals, so a half-updated pair must not run.
$addOnVersion = '1.1.0'
if ($Script:AppVersion -ne $addOnVersion) { throw "SophosSshManager.ps1 is version $Script:AppVersion, this add-on is $addOnVersion. Copy both .ps1 files from the same release. Nothing was sent." }
$Script:AppName    = 'Fleet Exec for Sophos Firewall'
$Script:RunLog     = Join-Path $LogPath 'fleet-runs.log'
$Script:Who        = "$env:USERDOMAIN\$env:USERNAME on $env:COMPUTERNAME"
$Script:Blocked    = [System.Collections.Generic.List[string]]::new()
$Script:ExecCrash  = @{ Status = 'FAIL'; Rc = $null; Output = ''; Reason = ''; Ms = 0; Prompt = $null; Answered = @() }
$Script:JobNote    = ''   # set while a scheduled job runs; tags its log entries
$Script:LastDone   = ''

# --- Exec worker (runs inside a runspace) ---
# Status: OK (prompt came back), CLOSED (firewall ended the session after the command, e.g. reboot),
# PROMPT (command asks for input - never answered), TIMEOUT, STOPPED (by the user), NOTRUN (stopped before the
# command was sent: still queued or logging in), FAIL (login / menu / truncated).
# $Live (synchronized) feeds the live table: State, Start, Text (output so far), Mark (command sent at).
# The main thread sets $Live.Stop (interrupt with Ctrl+C, keep the output) and $Live.Kill (drop the session).
$Script:ExecScript = {
    param([string]$Mode, [string]$Command, [string]$SshExe, [string]$SshArgLine, [hashtable]$SshEnv,
        [int]$TimeoutSec, [int]$CmdTimeoutSec, [hashtable]$Pids, [hashtable]$Live, [bool]$AnswerYes = $false)
    Set-StrictMode -Version 2.0
    $ErrorActionPreference = 'Stop'
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $r = @{ Status = 'FAIL'; Rc = $null; Output = ''; Reason = ''; Ms = 0; Prompt = $null; Answered = @(); Clean = $false
        Serial = $null; Hostname = $null; Model = $null; Firmware = $null }
    # Queued behind MaxParallel when the user pressed stop: never connect.
    if ($Live.Stop) { $r.Status = 'NOTRUN'; $r.Reason = 'Not run: stop pressed while this firewall was still queued (waiting for a free slot). Nothing sent.'; return $r }
    $Live.Start = [DateTime]::UtcNow; $Live.State = 'connect'

    # Drop the terminal echo of the sent line (the TTY may wrap it over several lines).
    function Remove-Echo([string]$Text, [string]$Sent) {
        $lines = @($Text -split "`n")
        $want = $Sent -replace '\s', ''
        $acc = ''; $i = 0
        while ($i -lt $lines.Count -and $acc.Length -lt $want.Length) {
            $next = $acc + ($lines[$i] -replace '\s', '')
            if (-not $want.StartsWith($next, [StringComparison]::Ordinal)) { break }
            $acc = $next; $i++
        }
        if ($acc.Length -lt $want.Length) { $i = 0 }   # echo not recognized: keep everything
        $t = [string]::Join("`n", $lines, $i, $lines.Count - $i)
        (($t -replace '(?m)^\s*-+\s*More\s*-+\s*', '') -replace '^\s*\n', '').TrimEnd()
    }

    $ms = $TimeoutSec * 1000
    $s = Open-SshSession $SshExe $SshArgLine $SshEnv $Pids 1048576 $Live
    try {
        $Live.State = 'login'
        $mainTxt = Enter-SshMenu $s $ms
        if ($null -eq $mainTxt) {
            [void]$s.P.WaitForExit(3000)
            $line = Get-LastLine (Read-SshExitError $s)
            $r.Reason = if ($line) { "SSH login failed: $line. Nothing sent." } else { 'Logged in, but the Sophos main menu did not appear - user is not admin, or a firmware update changed the menu. Nothing sent.' }
            return $r
        }
        Read-MenuHeader $mainTxt $r   # identity for the per-firewall log

        $Live.State = 'menu'
        $levels = if ($Mode -eq 'shell') { 2 } else { 1 }   # menu levels to leave on exit
        if ($Mode -eq 'shell') {
            if (-not (Enter-AdvancedShell $s $mainTxt $ms)) { $r.Reason = 'Key login OK, but Advanced Shell not reached - user is not admin, or a firmware update changed the menu. Nothing sent.'; return $r }
            $tok = [guid]::NewGuid().ToString('N').Substring(0, 12)
            $c = Get-ShellCommand $Command
            $sep = if ($c.EndsWith('&')) { ' ' } else { ' ; ' }
            # The shell computes $((1+1)), so only the real output line reads "SSM_END_2_", never the echoed input.
            $sent = $c + $sep + 'echo "SSM_END_$((1+1))_' + $tok + ' rc=$?"'
            $endRx = 'SSM_END_2_' + $tok + ' rc=(?<rc>\d+)'
        }
        else {
            # Menu numbers are parsed, never guessed (see Enter-AdvancedShell).
            $dc = [regex]::Matches($mainTxt, '(\d+)\.\s*Device Console')
            if (-not $dc.Count) { $r.Reason = 'Key login OK, but "Device Console" not found in the menu (menu changed?). Nothing sent.'; return $r }
            Send-SshLine $s $dc[$dc.Count - 1].Groups[1].Value
            if (-not (Wait-SshOutput $s 'console>\s*$' $ms)) { $r.Reason = 'Key login OK, but Device Console prompt (console>) not reached. Nothing sent.'; return $r }
            $sent = $Command.Trim()
            $endRx = '(?:^|\n)console>\s*$'
        }

        if ($Live.Stop) { $r.Status = 'NOTRUN'; $r.Reason = 'Not run: stop pressed during login, before the command was sent. Nothing sent.'; Exit-SshMenus $s $levels; return $r }
        $mark = $s.Pos
        Send-SshLine $s $sent
        $Live.Mark = $mark; $Live.State = 'running'
        # A command that waits for input is detected after 3 s of silence. By default it is NOT
        # answered: the session is closed, so nothing gets confirmed. With $AnswerYes, explicit
        # y/n or yes/no choices get "y" / "yes" (max 3 times); passwords and open questions never.
        $askRx = '(?i)(\(y/n\)|\[y/n\]|\(yes/no\)|\[yes/no\]|\by/n\b\s*[:?]?|\?|password\s*:)\s*$'
        $answers = [System.Collections.Generic.List[string]]::new()
        $answeredLen = -1
        $until = [DateTime]::UtcNow.AddSeconds($CmdTimeoutSec)
        $end = $null; $ask = $null
        while (-not $Live.Stop -and ($left = [int]($until - [DateTime]::UtcNow).TotalMilliseconds) -gt 0) {
            $hit = Wait-SshOutput $s "(?<end>$endRx)|(?<more>-+\s*More\s*-+)" ([Math]::Min($left, 1000))
            if ($hit -and $hit.Groups['more'].Success) { $s.P.StandardInput.Write(' '); continue }
            if ($hit) { $end = $hit; break }
            if ($s.Eof) { break }
            if (([DateTime]::UtcNow - $s.LastRx).TotalMilliseconds -lt 3000 -or $s.Text.Length -le $answeredLen) { continue }
            $lines = @($s.Text.Substring($mark) -split "`n" | Where-Object { $_.Trim() })
            $tail = if ($lines.Count -gt 1) { $lines[-1].Trim() } else { '' }
            if (-not $tail -or $tail -notmatch $askRx) { continue }
            $reply = $null
            if ($AnswerYes -and $answers.Count -lt 3 -and $tail -notmatch '(?i)password') {
                if ($tail -match '(?i)\byes\s*/\s*no\b') { $reply = 'yes' } elseif ($tail -match '(?i)\by\s*/\s*n\b') { $reply = 'y' }
            }
            if (-not $reply) { $ask = $tail; break }
            Send-SshLine $s $reply
            $answers.Add("$tail -> $reply")
            $answeredLen = $s.Text.Length   # same question again only after new output
            $s.LastRx = [DateTime]::UtcNow
            $Live.State = 'answered'
        }
        $r.Answered = @($answers)
        # Stop key or timeout: Ctrl+C reaches the remote PTY as SIGINT, like typing it in the shell. ping / top
        # print their summary and exit, so the end marker still follows. A command killed by the signal
        # (tail -f) makes the shell skip the marker: its prompt then ends the output, exit code unknown.
        $intr = $null
        if (-not $end -and -not $ask -and -not $s.Eof) {
            $intr = if ($Live.Stop) { 'user' } else { 'timeout' }
            $Live.State = 'stopping'
            $intrRx = if ($Mode -eq 'shell') { "(?<end>$endRx)|" + '(?<prompt>(?:^|\n)[^\n]*[#$]\s*$)' } else { "(?<end>$endRx)" }
            for ($i = 0; $i -lt 2 -and -not $end -and -not $s.Eof -and -not $Live.Kill; $i++) {
                $s.P.StandardInput.Write([string][char]3)
                $until = [DateTime]::UtcNow.AddSeconds(5)
                while (-not $Live.Kill -and ($left = [int]($until - [DateTime]::UtcNow).TotalMilliseconds) -gt 0) {
                    $hit = Wait-SshOutput $s $intrRx ([Math]::Min($left, 500))
                    if ($hit) { $end = $hit; break }
                    if ($s.Eof) { break }
                }
            }
        }
        $stop = if ($end) { $s.Pos - $end.Length } else { $s.Text.Length }
        # Freeze the live tail at the command's end: the exit sequence (menus) is not part of the response.
        $Live.Text = $s.Text.Substring(0, $stop); $Live.Frozen = $true; $Live.State = 'exiting'
        $r.Output = Remove-Echo $s.Text.Substring($mark, $stop - $mark) $sent
        if ($intr) {
            $r.Status = if ($intr -eq 'user') { 'STOPPED' } else { 'TIMEOUT' }
            $what = if ($intr -eq 'user') { 'Stopped by user' } else { "No prompt within ${CmdTimeoutSec}s (interactive commands like ping or top never end)" }
            if (-not $end) {
                $how = if ($Live.Kill) { 'Force stop pressed' } elseif ($s.Cut) { 'Output exceeded 1 MB' } else { 'The command did not end on Ctrl+C' }
                $r.Reason = "$what. $how - session closed, the command may still run on the firewall until it notices. Partial output kept."
                return $r
            }
            if ($end.Groups['rc'].Success) { $r.Rc = [int]$end.Groups['rc'].Value }
            $r.Clean = $true
            $r.Reason = "$what - interrupted with Ctrl+C, output kept$(if ($Mode -eq 'shell' -and $null -eq $r.Rc) { ', exit code unknown' })."
            Exit-SshMenus $s $levels
            return $r
        }
        if (-not $end) {
            if ($ask) {
                $r.Status = 'PROMPT'; $r.Prompt = $ask
                $r.Reason = if ($AnswerYes) { 'Command started, then asked for input that auto-yes does not answer (password, open question or more than 3 questions) - session closed. It may be half done: check the firewall.' }
                            else { 'Command waits for input - not answered, session closed (nothing confirmed). Enable auto-yes for this run to answer y.' }
            }
            elseif ($s.Cut) { $r.Reason = 'Output exceeded 1 MB - session stopped, the command may not have finished. Partial output kept.' }
            else { $r.Status = 'CLOSED'; $r.Reason = 'Firewall closed the session after the command (expected for reboot / shutdown).' }
            return $r
        }
        $r.Status = 'OK'
        if ($Mode -eq 'shell') { $r.Rc = [int]$end.Groups['rc'].Value }
        Exit-SshMenus $s $levels
        return $r
    }
    finally {
        Stop-SshSession $s
        $r.Ms = [int]$sw.ElapsedMilliseconds
    }
}
$Script:WorkerScripts['Invoke-ExecWorker'] = $Script:ExecScript

# --- Download worker (runs inside a runspace) ---
# SCP/SFTP on SFOS runs as Unix user admin (uid 1, gid 0), but /log (-> /var/tslog) is root-only. So the
# Advanced Shell (root) copies the file to /tmp/$Stage with mode 640 (group 0 = admin's group), scp fetches
# that copy, and the shell deletes it on every path, with a fresh login if the first session is gone.
# scp writes to $Part; only a complete transfer is renamed to $Dest.
# Status: OK, STOPPED, NOTRUN (stopped before the copy), FAIL (login, menu, missing, too big, copy, transfer).
$Script:DownloadScript = {
    param([string]$SshExe, [string]$SshArgLine, [string]$ScpExe, [string]$ScpArgLine, [hashtable]$SshEnv,
        [string]$SrcPath, [string]$Stage, [string]$Part, [string]$Dest,
        [int]$TimeoutSec, [int]$TransferTimeoutSec, [long]$MaxBytes, [hashtable]$Pids, [hashtable]$Live)
    Set-StrictMode -Version 2.0
    $ErrorActionPreference = 'Stop'
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $r = @{ Status = 'FAIL'; Rc = $null; Output = ''; Reason = ''; Ms = 0; Prompt = $null; Answered = @(); File = $null; Bytes = $null; Sha256 = $null
        Leftover = $null; Serial = $null; Hostname = $null; Model = $null; Firmware = $null }
    if ($Live.Stop) { $r.Status = 'NOTRUN'; $r.Reason = 'Not run: stop pressed while this firewall was still queued. Nothing copied.'; return $r }
    function Format-Size([long]$B) { if ($B -ge 1MB) { '{0:N1} MB' -f ($B / 1MB) } elseif ($B -ge 1KB) { '{0:N1} KB' -f ($B / 1KB) } else { "$B bytes" } }
    $ms = $TimeoutSec * 1000
    $tok = [guid]::NewGuid().ToString('N').Substring(0, 12)

    function Remove-Stage {
        # Returns $true once /tmp/$Stage is gone. Reuses the open shell, else logs in again (e.g. after force stop).
        $cs = $s; $fresh = $false
        try {
            if ($cs.P.HasExited -or $cs.Eof) {
                $cs = Open-SshSession $SshExe $SshArgLine $SshEnv $Pids; $fresh = $true
                $m = Enter-SshMenu $cs $ms
                if ($null -eq $m -or -not (Enter-AdvancedShell $cs $m $ms)) { return $false }
            }
            Send-SshLine $cs ('rm -f ''/tmp/{0}''; [ -e ''/tmp/{0}'' ] || echo "SSM_CLEAN_$((1+1))_{1}"' -f $Stage, $tok)
            $gone = [bool](Wait-SshOutput $cs ('SSM_CLEAN_2_' + $tok) $ms)
            Exit-SshMenus $cs 2
            $gone
        }
        catch { $false }
        finally { if ($fresh) { Stop-SshSession $cs } }
    }

    $Live.Start = [DateTime]::UtcNow; $Live.State = 'connect'
    $s = Open-SshSession $SshExe $SshArgLine $SshEnv $Pids
    $p = $null; $staged = $false; $inShell = $false
    try {
        $Live.State = 'login'
        $mainTxt = Enter-SshMenu $s $ms
        if ($null -eq $mainTxt) {
            [void]$s.P.WaitForExit(3000)
            $line = Get-LastLine (Read-SshExitError $s)
            $r.Reason = if ($line) { "SSH login failed: $line. Nothing copied." } else { 'Logged in, but the Sophos main menu did not appear - user is not admin, or a firmware update changed the menu. Nothing copied.' }
            return $r
        }
        Read-MenuHeader $mainTxt $r
        $Live.State = 'menu'
        if (-not (Enter-AdvancedShell $s $mainTxt $ms)) { $r.Reason = 'Key login OK, but Advanced Shell not reached - user is not admin, or a firmware update changed the menu. Nothing copied.'; return $r }
        $inShell = $true
        if ($Live.Stop) { $r.Status = 'NOTRUN'; $r.Reason = 'Not run: stop pressed during login. Nothing copied.'; return $r }

        $Live.State = 'copy'; $Live.Mark = 0; $Live.Tail = "copying $SrcPath to /tmp"
        $staged = $true
        Send-SshLine $s (Get-StageLine $SrcPath $Stage $MaxBytes $tok)
        $until = [DateTime]::UtcNow.AddSeconds($TransferTimeoutSec)
        $hit = $null
        while (-not $hit -and -not $s.Eof -and -not $Live.Stop -and [DateTime]::UtcNow -lt $until) { $hit = Wait-SshOutput $s ('SSM_STAGE_2_' + $tok + ' (?<w>\w+)') 1000 }
        $w = if ($hit) { $hit.Groups['w'].Value } else { '' }
        if (-not $hit -and -not $s.Eof) { $s.P.StandardInput.Write([string][char]3) }   # interrupt cp, the clean-up follows
        if ($w -ne 'ok') {
            $r.Reason = switch ($w) {
                'missing' { "File not found on the firewall: $SrcPath" }
                'toobig'  { "File larger than $(Format-Size $MaxBytes) (-MaxDownloadMB) - nothing copied." }
                'nospace' { 'Not enough free space in /tmp on the firewall (the copy must leave 512 MB free) - nothing copied.' }
                'nomem'   { 'Not enough free memory on the firewall (/tmp is in RAM; the copy must leave 20% of its memory available) - nothing copied.' }
                'fail'    { 'Copy to /tmp failed on the firewall (disk full?) - nothing downloaded.' }
                default   { if ($Live.Stop) { $r.Status = 'STOPPED'; 'Stopped by user while copying to /tmp - nothing downloaded.' } else { "Copy to /tmp did not finish within ${TransferTimeoutSec}s (-TransferTimeoutSeconds) - nothing downloaded." } }
            }
            return $r
        }
        if ($Live.Stop) { $r.Status = 'STOPPED'; $r.Reason = 'Stopped by user before the download - nothing downloaded.'; return $r }

        $Live.State = 'download'; $Live.Tail = $null
        if (Test-Path -LiteralPath $Part) { Remove-Item -LiteralPath $Part -Force }
        $p = Start-NativeProcess $ScpExe $ScpArgLine $SshEnv
        $Pids[$p.Id] = $true
        $p.StandardInput.Close()
        $errTask = $p.StandardError.ReadToEndAsync(); $outTask = $p.StandardOutput.ReadToEndAsync()
        $until = [DateTime]::UtcNow.AddSeconds($TransferTimeoutSec)
        $abort = $null
        $fi = [IO.FileInfo]::new($Part)
        while (-not $p.WaitForExit(250)) {
            $fi.Refresh()
            if ($fi.Exists) { $Live.Tail = "$(Format-Size $fi.Length) received" }
            if ($Live.Stop) { $abort = 'Stopped by user'; break }
            if ($fi.Exists -and $fi.Length -gt $MaxBytes) { $abort = "File larger than $(Format-Size $MaxBytes) (-MaxDownloadMB)"; break }
            if ([DateTime]::UtcNow -gt $until) { $abort = "Not complete within ${TransferTimeoutSec}s (-TransferTimeoutSeconds)"; break }
        }
        if ($abort) { try { $p.Kill() } catch {}; [void]$p.WaitForExit(5000) } else { $p.WaitForExit() }
        # scp's ssh child shares the stderr pipe and may outlive a killed scp for a moment: never wait forever.
        $err = if ($errTask.Wait(3000)) { [string]$errTask.Result } else { '' }
        if ($outTask.Wait(1000)) { $err += [string]$outTask.Result }
        if ($err.Length -gt 4000) { $err = $err.Substring(0, 4000) }
        $line = (Get-LastLine ($err -replace '[\x00-\x08\x0B-\x1F\x7F-\x9F]', '')) -replace '^[A-Za-z]:\\[^:]*\\scp\.exe:\s*', ''
        if ($abort) {
            $r.Status = if ($Live.Stop) { 'STOPPED' } else { 'FAIL' }
            $r.Reason = "$abort - transfer aborted, partial file deleted."
            return $r
        }
        $fi.Refresh()
        # A fast transfer can finish between two size polls.
        if ($fi.Exists -and $fi.Length -gt $MaxBytes) { $r.Reason = "File larger than $(Format-Size $MaxBytes) (-MaxDownloadMB) - partial file deleted."; return $r }
        if ($p.ExitCode -eq 0 -and $fi.Exists) {
            $Live.State = 'verify'
            Move-Item -LiteralPath $Part -Destination $Dest
            $r.File = $Dest; $r.Bytes = (Get-Item -LiteralPath $Dest).Length
            $r.Sha256 = (Get-FileHash -LiteralPath $Dest -Algorithm SHA256).Hash
            $r.Status = 'OK'
            $r.Output = "saved $(Split-Path -Leaf $Dest)  ($(Format-Size $r.Bytes), SHA-256 $($r.Sha256.Substring(0, 16))...)"
            return $r
        }
        $r.Reason = if ($line) { "Download failed: $line" } else { "Download failed, scp exit code $($p.ExitCode)." }
        return $r
    }
    finally {
        if ($p) { try { if (-not $p.HasExited) { $p.Kill() } } catch {}; [void]$Pids.Remove($p.Id); $p.Dispose() }
        if (Test-Path -LiteralPath $Part) { Remove-Item -LiteralPath $Part -Force -ErrorAction SilentlyContinue }
        if ($staged) {
            $Live.State = 'cleanup'
            if (-not (Remove-Stage)) {
                $r.Leftover = "/tmp/$Stage"
                $r.Reason = ("$($r.Reason) Temporary copy /tmp/$Stage could not be deleted on the firewall: remove it in the Advanced Shell (rm /tmp/$Stage).").Trim()
            }
        }
        elseif ($inShell -and -not $s.P.HasExited) { Exit-SshMenus $s 2 }
        Stop-SshSession $s
        $r.Ms = [int]$sw.ElapsedMilliseconds
    }
}
$Script:WorkerScripts['Invoke-DownloadWorker'] = $Script:DownloadScript

# --- Critical commands ---
# Accident guard, not a security boundary: a match only demands a second, typed confirmation.
# False positives (e.g. "cat reboot.log") cost one extra prompt, which is the cheaper mistake.
$Script:CriticalRules = @(
    # power / runlevel
    @{ Modes = 'shell,console'; Why = 'reboot / shutdown / power off'; Rx = '\b(reboot|shutdown|halt|poweroff|restart)\b' }
    @{ Modes = 'shell'; Why = 'runlevel change (init / telinit)'; Rx = '\b(tel)?init\s+[0-6sS]\b' }
    @{ Modes = 'shell'; Why = 'systemctl power / state change'; Rx = '\bsystemctl\s+(\S+\s+)*(reboot|poweroff|halt|kexec|suspend|hibernate|emergency|rescue|isolate|default)\b' }
    @{ Modes = 'shell'; Why = 'kernel SysRq trigger'; Rx = 'sysrq' }
    # services / processes (SFOS: "service <name>:stop -ds nosync", opcode)
    @{ Modes = 'shell'; Why = 'stop / restart / disable services'; Rx = '\bservice\s+\S+(\s+|:)(stop|restart|start|reload|disable)\b|\bsystemctl\s+(\S+\s+)*(stop|restart|start|reload|disable|mask|kill)\b' }
    @{ Modes = 'shell'; Why = 'SFOS opcode (configuration / service operation)'; Rx = '\bopcode\b' }
    @{ Modes = 'shell'; Why = 'kill processes'; Rx = '\b(kill|killall|pkill|killall5)\b' }
    # files / disks
    @{ Modes = 'shell'; Why = 'delete files (rm, rmdir, find -delete, shred, unlink)'; Rx = '\b(rm|rmdir|shred|unlink)\b|\bfind\b.*\s-delete\b' }
    @{ Modes = 'shell'; Why = 'disk / filesystem write (dd, mkfs, fdisk, parted, wipefs, mount)'; Rx = '\bdd\b.*\bof=|\b(mkfs(\.\w+)?|mke2fs|fdisk|sfdisk|gdisk|parted|wipefs|mkswap|swapoff|e2fsck|fsck(\.\w+)?|umount)\b|\bmount\b.*(\bremount\b|\s-o\b)' }
    @{ Modes = 'shell'; Why = 'overwrite device or system file (> /dev, /etc, /boot ...)'; Rx = '>\s*/(dev/(sd|hd|nvme|mmc|vd|xvd|md|mapper)|etc/|boot/|bin/|sbin/|lib|usr/|var/)' }
    @{ Modes = 'shell'; Why = 'move / truncate system files'; Rx = '\bmv\b.*\s/(etc|boot|bin|sbin|lib\w*|usr|var|conf|content)\b|\btruncate\b' }
    @{ Modes = 'shell'; Why = 'recursive permission / owner change'; Rx = '\bch(mod|own|grp|attr)\s+(\S+\s+)*-\S*R' }
    @{ Modes = 'shell'; Why = 'fork bomb'; Rx = ':\s*\(\s*\)\s*\{' }
    # network / firewall rules
    @{ Modes = 'shell'; Why = 'flush / change packet filter rules'; Rx = '\b(ip6?tables|ebtables|arptables)\b.*\s-(?-i:[FXPDZAIRN])\b|\b(ip6?tables-restore|nft)\b' }   # flags case-sensitive: -n / -L are read-only
    @{ Modes = 'shell'; Why = 'take interface down / change routes or addresses'; Rx = '\b(ifdown|ifconfig\b.*\bdown)\b|\bip\s+(-\S+\s+)*(link|addr|address|route|rule|neigh)\s+(\S+\s+)*(set|del|delete|flush|add|replace|change)\b|\broute\s+(add|del)\b' }
    # accounts / scheduler / packages
    @{ Modes = 'shell'; Why = 'change accounts or passwords'; Rx = '\b(passwd|chpasswd|usermod|userdel|useradd|groupdel|deluser|adduser)\b' }
    @{ Modes = 'shell'; Why = 'change crontab'; Rx = '\bcrontab\s+(-\S*[re]|(?!-)\S+\s*$)' }
    @{ Modes = 'shell'; Why = 'install / remove packages or firmware'; Rx = '\b(opkg|rpm|dpkg|apt(-get)?|yum|dnf)\b\s+(\S+\s+)*(remove|erase|purge|install|upgrade|-e|-i|-U)\b' }
)

$Script:CriticalLimit = 'It is a text pattern check, no safety guarantee: commands hidden in a script, a variable or encoded text are not seen.'

function Get-CriticalMatch {
    # Returns one line per matching rule: "<why>  (matched: '<text>')".
    param([string]$Mode, [string]$Command)
    foreach ($rule in $Script:CriticalRules) {
        if (@($rule.Modes -split ',') -notcontains $Mode) { continue }
        $m = [regex]::Match($Command, $rule.Rx, 'IgnoreCase')
        if ($m.Success) { "$($rule.Why)  (matched: '$($m.Value.Trim())')" }
    }
}

function Write-CriticalWarning {
    # Same box for the real confirmation and the dry run, so a dry run shows what the real run will demand.
    param([string[]]$Findings, [object[]]$Targets, [bool]$AnswerYes)
    Write-Lines Red @(
        ''
        '======================== CRITICAL COMMAND ========================'
        $Findings | ForEach-Object { " - $_" }
        "Target: $($Targets.Count) firewall(s) at the same time."
        if ($Targets.Count -gt 1) { 'An accidental reboot / shutdown here takes down every selected site.' }
        if ($AnswerYes) { 'AUTO-YES ON: y/n questions are answered yes.' }
        "A real run requires typing CONFIRM $($Targets.Count) after RUN."
        '==================================================================')
}

# --- Helpers ---
function Clear-InputBuffer { try { $Host.UI.RawUI.FlushInputBuffer() } catch {} }   # not every host has a console buffer

# Typed confirmations: drop buffered keystrokes first, so extra pasted lines cannot answer them.
function Read-Fresh { param([string]$Prompt) Clear-InputBuffer; ([string](Read-Host $Prompt)).Trim() }

function Add-ExecLog { param([string]$Path, [string[]]$Lines)
    # Retry: a scheduled run and an interactive window may append to fleet-runs.log at the same moment.
    for ($i = 1; ; $i++) {
        try { [IO.File]::AppendAllText($Path, (($Lines -join "`r`n") + "`r`n"), [Text.UTF8Encoding]::new($false)); return }
        catch [IO.IOException] { if ($i -ge 20) { throw }; Start-Sleep -Milliseconds 50 }
    }
}

function Add-RunLogEntry {
    # fleet-runs.log entry: blank line, "==== <stamp> | <fields> | <user> | v<version> | <tail>", then the detail lines.
    param([string[]]$Fields, [string[]]$Tail = @(), [string[]]$Details = @(), [string]$Stamp = (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'))
    $head = (@("==== $Stamp") + $Fields + $Script:Who + "v$Script:AppVersion" + $Tail | Where-Object { $_ }) -join ' | '
    Add-ExecLog $Script:RunLog (@('', $head) + $Details)
}

function Get-RunTags { param([bool]$AnswerYes, [string[]]$Critical, [string]$CriticalTag = 'CRITICAL (confirmed twice)')
    if ($AnswerYes) { 'AUTO-YES ON' }
    if ($Critical.Count) { $CriticalTag }
}

function Format-TargetList { param([object[]]$Targets) ($Targets | ForEach-Object { "$($_.Name) [$(Format-HostPort $_)]" }) -join ', ' }

function Get-FirewallLogPath { param($Fw)
    # Stable per firewall (display name + host), so every run appends to the same file.
    $base = if ($Fw.Name -and $Fw.Name -ne $Fw.Host) { "$($Fw.Name)_$($Fw.Host)" } else { [string]$Fw.Host }
    if ([int]$Fw.Port -ne 22) { $base += "_$($Fw.Port)" }
    Join-Path $LogPath (($base -replace '[^\w.\-]', '_') + '.log')
}

function Initialize-LogDir {
    # Logs hold commands and firewall output: same owner-only rule as the data folder (repaired, not just warned).
    try { $fixed = Initialize-OwnerOnlyDir $LogPath }
    catch { throw "Log folder ${LogPath}: $($_.Exception.Message) Fix its permissions, or start SophosFleetExec.ps1 with -LogPath <folder>." }
    if ($fixed) { $Script:Notices.Add("Log folder $LogPath was readable by other accounts; now restricted to you. Older logs (command output) may have been read - check who created the folder.") }
}

# --- File transfer helpers ---
$Script:WinReservedRx = '^(CON|PRN|AUX|NUL|COM[0-9]|LPT[0-9])(\..*)?\z'
$Script:DownloadDir = '/log'   # the only firewall folder downloads read from

function Get-StageLine {
    # Advanced Shell line that copies $SrcPath to /tmp/$Stage and prints SSM_STAGE_2_<tok> ok|missing|toobig|nospace|nomem|fail.
    # Only allow-listed names reach it.
    # Size from stat, not wc -c: busybox wc reads the whole file (19 s for a 3.7 GB log on SFOS 23). -L: cp follows
    # a symlink, so the size must be the target's. wc -c only if stat fails or prints no number;
    # $(( $(wc ...) )) drops busybox's leading blanks.
    # The copy must leave 512 MB of /tmp free for the firewall's own services; no df number = no check.
    # /tmp is a tmpfs in RAM (half the memory), so the copy must also leave 20% of MemTotal available;
    # no MemAvailable = no check. ma/mt: t already holds the target path.
    # umask 077: cp would create the copy with the source's mode (often 644) until the chmod.
    param([string]$SrcPath, [string]$Stage, [long]$MaxBytes, [string]$Tok)
    'f=''{0}''; t=''/tmp/{1}''; if [ ! -f "$f" ]; then w=missing; else s=$(stat -L -c %s "$f" 2>/dev/null) && [ "$s" -ge 0 ] 2>/dev/null || s=$(($(wc -c < "$f"))); a=$(df -Pk /tmp | {{ read -r x; read -r x x x a x; echo "$a"; }}); ma=; mt=0; [ -r /proc/meminfo ] && while read -r k v x; do case $k in MemTotal:) mt=$v;; MemAvailable:) ma=$v;; esac; done < /proc/meminfo; if [ $s -gt {2} ]; then w=toobig; elif [ $((s / 1024 + 524288)) -gt "$a" ] 2>/dev/null; then w=nospace; elif [ $((s / 1024 + mt * 20 / 100)) -gt "$ma" ] 2>/dev/null; then w=nomem; elif (umask 077; cp "$f" "$t") && chmod 640 "$t"; then w=ok; else w=fail; fi; fi; echo "SSM_STAGE_$((1+1))_{3} $w"' -f $SrcPath, $Stage, $MaxBytes, $Tok
}

function Test-TransferName {
    # A plain file name in $Script:DownloadDir. The allow-list keeps out paths, wildcards, shell characters
    # (the name goes into an Advanced Shell line) and anything Windows cannot store as a file name.
    param([string]$Name)
    ($Name -cmatch '^[A-Za-z0-9._-]{1,128}\z') -and ($Name -notmatch '^\.+\z') -and -not $Name.EndsWith('.') -and ($Name -notmatch $Script:WinReservedRx)
}

function Get-TransferFolderName { param($Fw)
    $n = ([string]$Fw.Name -replace '[^A-Za-z0-9._ -]', '_').Trim(' ', '.')
    if ($n.Length -gt 64) { $n = $n.Substring(0, 64).TrimEnd(' ', '.') }
    if (-not $n) { $n = [string]$Fw.Host -replace '[^A-Za-z0-9.-]', '_' }
    if ($n -match $Script:WinReservedRx) { $n = "_$n" }
    $n
}

function Get-FreeFilePath {
    # Never overwrite an earlier download: a taken name gets the run's time stamp before the extension.
    param([string]$Dir, [string]$Name, [string]$Stamp)
    $p = Join-Path $Dir $Name
    if (-not (Test-Path -LiteralPath $p)) { return $p }
    $base = [IO.Path]::GetFileNameWithoutExtension($Name); $ext = [IO.Path]::GetExtension($Name)
    if (-not $base) { $base = $Name; $ext = '' }   # ".profile"
    for ($i = 1; ; $i++) {
        $p = Join-Path $Dir ("$base-$Stamp$(if ($i -gt 1) { "-$i" })$ext")
        if (-not (Test-Path -LiteralPath $p)) { return $p }
    }
}

function Get-TransferPlan {
    # One folder per firewall. Firewalls whose names map to the same folder get their Id prefix appended.
    param([object[]]$Targets, [string]$FileName, [string]$Stamp)
    $count = @{}
    foreach ($fw in $Targets) { $k = (Get-TransferFolderName $fw).ToLowerInvariant(); $count[$k] = 1 + [int]$count[$k] }
    foreach ($fw in $Targets) {
        $folder = Get-TransferFolderName $fw
        if ($count[$folder.ToLowerInvariant()] -gt 1) { $folder += '_' + ([string]$fw.Id).Substring(0, 8) }
        $dir = Join-Path $TransferPath $folder
        @{ Fw = $fw; Dir = $dir; Dest = (Get-FreeFilePath $dir $FileName $Stamp) }
    }
}

function Initialize-TransferDir {
    # Downloads can hold configs, captures or keys: same owner-only rule as the logs (repaired, not just warned).
    try { $fixed = Initialize-OwnerOnlyDir $TransferPath }
    catch { throw "Transfer folder ${TransferPath}: $($_.Exception.Message) Fix its permissions, or start SophosFleetExec.ps1 with -TransferPath <folder>." }
    if ($fixed) { Write-Host "  Transfer folder $TransferPath was readable by other accounts; now restricted to you. Earlier downloads may have been read." -ForegroundColor Yellow }
}

function Get-RunState { param([hashtable]$Res)
    if ($Res.Status -eq 'STOPPED') { 'STOPPED' }
    elseif ($Res.Status -eq 'NOTRUN') { 'NOT RUN' }
    elseif ($Res.Status -eq 'CLOSED' -or ($Res.Status -eq 'OK' -and -not $Res.Rc)) { 'OK' }
    # Cut off cleanly (ping, top): output is complete, so not a failure. A non-zero exit code
    # (ping with no replies) or a command that ignored Ctrl+C still is.
    elseif ($Res.Status -eq 'TIMEOUT' -and $Res['Clean'] -and -not $Res.Rc) { 'TIMEOUT' }
    else { 'FAILED' }
}

function Get-RunColor { param([string]$Run)
    if ($Run -eq 'OK') { 'Green' } elseif ($Run -eq 'STOPPED' -or $Run -eq 'TIMEOUT') { 'Yellow' } elseif ($Run -eq 'NOT RUN') { 'DarkYellow' } else { 'Red' }
}

function Get-ResponseSummary { param([hashtable]$Res)
    # One line for the RESPONSE column: first output line, or why there is none.
    $lines = @($Res.Output -split "`n" | Where-Object { $_.Trim() })
    $first = if ($lines.Count) { ($lines[0].Trim() -replace '\s+', ' ') + $(if ($lines.Count -gt 1) { "  (+$($lines.Count - 1) lines)" }) } else { '(no response)' }
    # Interrupted commands: the last line is the useful one (ping statistics).
    $last = if ($lines.Count) { $lines[-1].Trim() -replace '\s+', ' ' } else { '(no response)' }
    $s = switch ($Res.Status) {
        'OK'      { if ($Res.Rc) { "rc=$($Res.Rc): $first" } else { $first } }
        'CLOSED'  { if ($lines.Count) { "$first - session closed by firewall" } else { '(no response - session closed by firewall, e.g. reboot)' } }
        'PROMPT'  { "asks for input, not answered: $($Res.Prompt)" }
        'STOPPED' { if ($lines.Count) { "stopped: $last" } else { $Res.Reason } }
        'TIMEOUT' { "timeout: $last" }
        default   { $Res.Reason }
    }
    if ($Res.Answered.Count) { "[auto-yes x$($Res.Answered.Count)] $s" } else { $s }
}

function Get-LiveTail { param([hashtable]$Live)
    # Latest output line of a running command (the first line after Mark is the echo).
    $t = [string]$Live.Text
    if ($Live.Mark -lt 0 -or $t.Length -le $Live.Mark) { return '' }
    $from = [Math]::Max([int]$Live.Mark, $t.Length - 2000)
    $lines = @($t.Substring($from) -split "`n" | Where-Object { $_.Trim() })
    if ($lines.Count -eq 0 -or ($from -eq $Live.Mark -and $lines.Count -le 1)) { return '' }
    $lines[-1].Trim()
}

$Script:RunCols = @{ N = 4; Name = 20; Host = 24; Run = 9; Time = 8 }

function Write-RunHeader { param([string]$Prefix = '')
    $c = $Script:RunCols
    Write-Host ($Prefix + ' ' + (Fit '#' $c.N) + (Fit 'NAME' $c.Name) + (Fit 'HOST:PORT' $c.Host) + (Fit 'RUN' $c.Run) + (Fit 'TIME' $c.Time) + 'RESPONSE') -ForegroundColor White
}

function Write-RunRow { param($Row, [int]$W)
    $c = $Script:RunCols
    if ($Row.Res) {
        $run = $Row.Run; $runColor = Get-RunColor $run
        $sec = $Row.Res.Ms / 1000; $resp = $Row.Resp
    }
    else {
        $run = if ($Row.Live.State) { $Row.Live.State } else { 'queued' }; $runColor = if ($Row.Live.State) { 'Cyan' } else { 'DarkGray' }
        $sec = if ($Row.Live.Start) { ([DateTime]::UtcNow - $Row.Live.Start).TotalSeconds } else { $null }
        $resp = if ($Row.Live.Tail) { $Row.Live.Tail } else { Get-LiveTail $Row.Live }
    }
    $time = if ($null -ne $sec) { '{0:N1}s' -f $sec } else { '-' }
    $respW = [Math]::Max(10, $W - (1 + $c.N + $c.Name + $c.Host + $c.Run + $c.Time))
    Write-Host (' ' + (Fit ([string]$Row.N) $c.N) + (Fit $Row.Fw.Name $c.Name) + (Fit (Format-HostPort $Row.Fw) $c.Host)) -NoNewline
    Write-Host (Fit $run $c.Run) -ForegroundColor $runColor -NoNewline
    Write-Host (Fit $time $c.Time) -NoNewline
    # TABs (Device Console output) render up to 8 columns but count as 1: collapse whitespace, or rows wrap and the redraw drifts.
    Write-Host (Fit ([string]$resp -replace '\s+', ' ') $respW) -ForegroundColor $(if ($Row.Res -and $Row.Run -ne 'OK') { Get-RunColor $Row.Run } else { 'Gray' })
}

function Invoke-Parallel {
    # Runs $Worker on every firewall in the pool; $OnResult($fw, $hashtable) as each one finishes,
    # $OnTick every 100 ms while waiting.
    param($Pool, [object[]]$Targets, [string]$Worker, [hashtable]$OnCrash, [scriptblock]$GetParams, [scriptblock]$OnResult, [scriptblock]$OnTick = $null)
    $jobs = [System.Collections.Generic.List[object]]::new()
    foreach ($fw in $Targets) { $j = Start-Worker $Pool $Worker (& $GetParams $fw); $j.Fw = $fw; $jobs.Add($j) }
    while ($jobs.Count) {
        foreach ($j in @($jobs | Where-Object { $_.Handle.IsCompleted })) {
            [void]$jobs.Remove($j)
            & $OnResult $j.Fw (Receive-Worker $j $OnCrash)
        }
        if ($OnTick) { & $OnTick }
        Start-Sleep -Milliseconds 100
    }
}

function Invoke-PreCheck {
    # Fresh full check (same as the dashboard): dashboard state can be up to 2 h old, and the
    # standalone start has none. Offline / failing firewalls are dropped before any command.
    param($Pool, [object[]]$Targets)
    Write-Host "  Pre-check (key login + Advanced Shell) on $($Targets.Count) firewall(s) ..." -ForegroundColor DarkGray
    $ok = [System.Collections.Generic.List[object]]::new()
    Invoke-Parallel $Pool $Targets 'Invoke-CheckWorker' $Script:CheckCrash { param($fw) Get-CheckParams $fw 'full' } {
        param($fw, $res)
        $why = Get-ExecBlockReason $res
        if ($why) {
            $Script:Blocked.Add("$($fw.Name) ($(Format-HostPort $fw)): $why")
            Write-Host ("    BLOCKED  {0,-20} {1}" -f $fw.Name, $why) -ForegroundColor Red
        }
        else { $ok.Add($fw); Write-Host "    ready    $($fw.Name)" -ForegroundColor Green }
    }
    Write-Host ''
    @($Targets | Where-Object { $ok -contains $_ })   # keep selection order
}

function Write-FirewallLog { param($Row, [string]$Stamp, [string]$Label, [string]$Command, [bool]$AnswerYes, [string[]]$Critical)
    $res = $Row.Res
    $id = @("$($Row.Fw.Name) ($(Format-HostPort $Row.Fw))") + @('Hostname', 'Serial', 'Model', 'Firmware' | Where-Object { $res[$_] } | ForEach-Object { "$_ $($res[$_])" })
    $lines = @(
        ''
        '==== {0} | {1} > {2} | RUN: {3} | {4:N1}s{5}' -f $Stamp, $Label, $Command, $Row.Run, ($res.Ms / 1000), $(if ($Script:JobNote) { ' | SCHEDULED' })
        "Firewall : $($id -join ' | ')"
        "User     : $Script:Who | v$Script:AppVersion | EXPERIMENTAL - execution at own risk"
        if ($Script:JobNote) { "Schedule : $Script:JobNote" }
        if ($Label -ne 'Download') { "Auto-yes : $(if ($AnswerYes) { 'ON (y/n questions answered yes)' } else { 'off' })" }
        $Critical | ForEach-Object { "Critical : $_ (confirmed twice)" }
        $res.Answered | ForEach-Object { "Answered : $_" }
        "Response : $($Row.Resp)"
        if ($res['Sha256']) { "File     : $($res.File) | $($res.Bytes) bytes | SHA-256 $($res.Sha256)" }
        if ($res.Output) { '--- output ---'; $res.Output -split "`n"; '--------------' }
        if ($res.Reason) { "Detail   : $($res.Reason)" }
    )
    Add-ExecLog $Row.Log $lines
}

function Show-DryRun {
    # Shows exactly what a run would do. Opens no SSH session; only fleet-runs.log gets a DRY RUN entry.
    param([object[]]$Targets, [string]$Mode, [string]$Command, [string]$Label, [bool]$AnswerYes, [string[]]$Critical, $At = $null)
    $w = Get-ConsoleWidth
    $path = if ($Mode -eq 'shell') { 'main menu > Device Management > Advanced Shell' } else { 'main menu > Device Console' }
    $sent = if ($Mode -eq 'shell') { (Get-ShellCommand $Command) + '   (+ end marker "; echo SSM_END_... rc=$?" for the exit code)' } else { $Command }
    Write-Host "`n  ---------------- DRY RUN - nothing is sent to any firewall ----------------" -ForegroundColor Cyan
    Write-Lines Gray "Mode     : $Label ($path)", "Sent     : $sent"
    if ($At) { Write-Host "  When     : $(Format-JobTime $At) (this PC's clock) - unattended, fresh pre-check first, skipped if started more than $Script:JobGraceMin min late" -ForegroundColor Yellow }
    else { Write-Host '  When     : now' }
    Write-Host "  Auto-yes : $(if ($AnswerYes) { 'ON - y/n questions answered yes, max 3 per firewall' } else { 'off - questions are not answered' })" -ForegroundColor $(if ($AnswerYes) { 'Red' } else { 'Gray' })
    if ($Critical.Count) { Write-Host "  Critical : YES - see warning below, a real run needs CONFIRM $($Targets.Count)" -ForegroundColor Red }
    else { Write-Host "  Critical : no match. $Script:CriticalLimit" }
    Write-Lines Gray "Timeout  : ${CommandTimeoutSeconds}s per firewall, max $MaxParallel parallel", "Logs     : $LogPath", ''
    Write-Host "  Targets ($($Targets.Count)):" -ForegroundColor White
    $i = 0
    foreach ($fw in $Targets) {
        Write-Host (' ' + (Fit ([string](++$i)) 4) + (Fit $fw.Name 20) + (Fit (Format-HostPort $fw) 24) + (Fit (Split-Path -Leaf (Get-FirewallLogPath $fw)) ([Math]::Max(10, $w - 49)))) -ForegroundColor Green
    }
    if ($DryRun) { Write-Host '  Pre-check skipped (dry-run session): a real run first drops offline / failing firewalls.' -ForegroundColor DarkGray }
    if ($Script:Blocked.Count) {
        Write-Host "  Not targeted - blocked by pre-check ($($Script:Blocked.Count)):" -ForegroundColor Red
        Write-Lines DarkGray ($Script:Blocked | ForEach-Object { "   - $_" })
    }
    if ($Critical.Count) { Write-CriticalWarning $Critical $Targets $AnswerYes }
    Write-Host "  ---------------------------------------------------------------------------`n" -ForegroundColor Cyan
    $tags = @('DRY RUN'; if ($At) { "SCHEDULE FOR $(Format-JobTime $At)" }; Get-RunTags $AnswerYes $Critical 'CRITICAL')
    Add-RunLogEntry (@("$Label > $Command", "$($Targets.Count) firewall(s)") + $tags) 'nothing sent' "     targets: $(Format-TargetList $Targets)"
}

function Show-DownloadDryRun {
    # Opens no SSH session and creates no folder; only fleet-runs.log gets a DRY RUN entry.
    param([object[]]$Targets, [string]$FileName)
    $w = Get-ConsoleWidth
    Write-Host "`n  ---------------- DRY RUN - nothing is downloaded ----------------" -ForegroundColor Cyan
    Write-Lines Gray "Download : $Script:DownloadDir/$FileName from every target (Advanced Shell copies it to /tmp, scp fetches the copy, the copy is deleted)",
        "Saved to : $TransferPath\<firewall>\ - an existing file is kept, the new one gets a time stamp",
        "Limits   : ${TransferTimeoutSeconds}s and $MaxDownloadMB MB per firewall, max $MaxParallel parallel", "Logs     : $LogPath", ''
    Write-Host "  Targets ($($Targets.Count)):" -ForegroundColor White
    $i = 0
    foreach ($t in @(Get-TransferPlan $Targets $FileName (Get-Date -Format 'yyyyMMdd-HHmmss'))) {
        $rel = $t.Dest.Substring($TransferPath.Length).TrimStart('\')
        Write-Host (' ' + (Fit ([string](++$i)) 4) + (Fit $t.Fw.Name 20) + (Fit (Format-HostPort $t.Fw) 24) + (Fit $rel ([Math]::Max(10, $w - 49)))) -ForegroundColor Green
    }
    if ($DryRun) { Write-Host '  Pre-check skipped (dry-run session): a real run first drops offline / failing firewalls.' -ForegroundColor DarkGray }
    if ($Script:Blocked.Count) {
        Write-Host "  Not targeted - blocked by pre-check ($($Script:Blocked.Count)):" -ForegroundColor Red
        Write-Lines DarkGray ($Script:Blocked | ForEach-Object { "   - $_" })
    }
    Write-Host "  -----------------------------------------------------------------`n" -ForegroundColor Cyan
    Add-RunLogEntry @("Download > $Script:DownloadDir/$FileName", "$($Targets.Count) firewall(s)", 'DRY RUN') 'nothing downloaded' "     targets: $(Format-TargetList $Targets)"
}

function Invoke-DownloadFlow { param($Pool, [object[]]$Targets, [string]$FileName)
    if ($DryRun) {
        Show-DownloadDryRun $Targets $FileName
        Write-Host "  Dry-run session: nothing downloaded. To download, close this window and press [X] without dry run.`n" -ForegroundColor Cyan
        return
    }
    Write-Host "  About to download $Script:DownloadDir/$FileName from $($Targets.Count) firewall(s) to $TransferPath\<firewall>\" -ForegroundColor Yellow
    $ans = Read-Fresh '  Type RUN to download, DRY for a dry run without downloading (anything else = cancel)'
    while ($ans -ceq 'DRY') {
        Show-DownloadDryRun $Targets $FileName
        $ans = Read-Fresh '  Type RUN to download now, DRY to show again (anything else = cancel)'
    }
    if ($ans -cne 'RUN') { Write-Host "  Cancelled.`n"; return }
    Initialize-TransferDir
    Invoke-FleetCommand $Pool $Targets 'download' "$Script:DownloadDir/$FileName" 'Download' $false @() -FileName $FileName
}

function Invoke-FleetCommand { param($Pool, [object[]]$Targets, [string]$Mode, [string]$Command, [string]$Label, [bool]$AnswerYes, [string[]]$Critical, [string]$FileName = '')
    $stamp = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'
    $isDl = $Mode -eq 'download'
    $plan = @{}
    if ($isDl) {
        foreach ($t in @(Get-TransferPlan $Targets $FileName (Get-Date -Format 'yyyyMMdd-HHmmss'))) {
            if (-not (Test-Path -LiteralPath $t.Dir)) { [void](New-Item -ItemType Directory -Path $t.Dir) }
            $plan[$t.Fw.Id] = $t
        }
    }
    $tags = @(if ($Script:JobNote) { "SCHEDULED ($Script:JobNote)" }; Get-RunTags $AnswerYes $Critical)
    Add-RunLogEntry (@("$Label > $Command", "$($Targets.Count) firewall(s)") + $tags) 'EXPERIMENTAL - execution at own risk' -Stamp $stamp -Details @(
        $Critical | ForEach-Object { "     CRITICAL  $_" }
        $Script:Blocked | ForEach-Object { "     BLOCKED (pre-check)  $_" })

    $rows = [System.Collections.Generic.List[object]]::new()
    $byId = @{}
    foreach ($fw in $Targets) {
        $row = @{ N = $rows.Count + 1; Fw = $fw; Res = $null; Run = ''; Resp = ''; Log = (Get-FirewallLogPath $fw)
            Live = [hashtable]::Synchronized(@{ State = $null; Start = $null; Text = ''; Tail = $null; Mark = -1; Frozen = $false; Stop = $false; Kill = $false }) }
        $rows.Add($row); $byId[$fw.Id] = $row
    }

    $w = Get-ConsoleWidth
    Write-Host ("`n  {0}  {1} > {2}   ({3} firewall(s), max {4} parallel){5}" -f $stamp, $Label, $Command, $Targets.Count, $MaxParallel, (-join ($tags | ForEach-Object { " | $_" }))) -ForegroundColor $(if ($AnswerYes) { 'Red' } else { 'Cyan' })
    Write-RunHeader
    $keys = -not $RunJob   # a scheduled run has a minimized window nobody watches
    $ctl = @{ Stopped = $null; Killed = $false; Hint = $(if ($isDl) { '  Stop all: S, Esc or Ctrl+C - aborts the downloads, partial files are deleted' }
                                                            else { '  Stop all: S, Esc or Ctrl+C - sends Ctrl+C to the firewalls, output is kept and logged' }) }
    # Live table redraws rows in place. A list taller than the window gets a fixed-height view instead:
    # a count line, the running firewalls and the latest finished ones; the full table follows at the end.
    # Scheduled runs (no one watching): one line per finished firewall.
    $liveMode = $false; $compact = $false; $slots = $rows.Count
    if ($keys) {
        try {
            $wh = [Console]::WindowHeight
            $liveMode = $true
            if (($rows.Count + 9) -ge $wh) { $compact = $true; $slots = [Math]::Max(3, $wh - 11) }
        } catch {}
    }
    $finished = [System.Collections.Generic.List[object]]::new()   # finish order, for the compact view
    $region = $slots + 1 + [int]$compact   # rows + hint (+ count line)
    if ($liveMode) {
        1..$region | ForEach-Object { Write-Host '' }
        $top = [Console]::CursorTop - $region
        [Console]::CursorVisible = $false
    }
    elseif ($keys) { Write-Host $ctl.Hint -ForegroundColor Yellow }
    $draw = {
        if ($compact) {
            $runN = 0; $queueN = 0; $cnt = [ordered]@{}
            foreach ($rw in $rows) {
                if ($rw.Res) { $cnt[$rw.Run] = 1 + [int]$cnt[$rw.Run] } elseif ($rw.Live.State) { $runN++ } else { $queueN++ }
            }
            $res = ($cnt.Keys | ForEach-Object { "$_ $($cnt[$_])" }) -join ', '
            $line = "  running $runN  queued $queueN  done $($finished.Count)$(if ($res) { " ($res)" })  - showing running + latest finished, full table at the end"
            [Console]::SetCursorPosition(0, $top); Write-Host (Fit $line $w) -ForegroundColor White
            $show = @(@($rows | Where-Object { -not $_.Res -and $_.Live.State }) + @(for ($i = $finished.Count - 1; $i -ge 0; $i--) { $finished[$i] }) | Select-Object -First $slots)
            for ($i = 0; $i -lt $slots; $i++) {
                [Console]::SetCursorPosition(0, $top + 1 + $i)
                if ($i -lt $show.Count) { Write-RunRow $show[$i] $w } else { Write-Host (' ' * $w) }
            }
        }
        else { foreach ($rw in $rows) { [Console]::SetCursorPosition(0, $top + $rw.N - 1); Write-RunRow $rw $w } }
        [Console]::SetCursorPosition(0, $top + $region - 1); Write-Host (Fit $ctl.Hint $w) -ForegroundColor Yellow
        [Console]::SetCursorPosition(0, $top + $region)
    }
    $onKey = {
        try { if (-not [Console]::KeyAvailable) { return } } catch { return }
        while ([Console]::KeyAvailable) {
            $k = [Console]::ReadKey($true)
            $ctrlC = $k.Key -eq 'C' -and ($k.Modifiers -band [ConsoleModifiers]::Control)
            if (-not ($ctrlC -or $k.Key -eq 'S' -or $k.Key -eq 'Escape')) { continue }
            $open = @($rows | Where-Object { -not $_.Res })
            if (-not $ctl.Stopped) {
                $ctl.Stopped = [DateTime]::UtcNow
                foreach ($rw in $open) { $rw.Live.Stop = $true }
                # Queued firewalls never start after a stop: say so, or a stop looks like "10 s on every firewall".
                $sentN = @($open | Where-Object { $_.Live.Mark -ge 0 }).Count
                $ctl.Hint = if ($isDl) { "  Stopping: $sentN download(s) aborted, $($open.Count - $sentN) not started = NOT RUN." }
                            else { "  Stopping: Ctrl+C to $sentN running, $($open.Count - $sentN) not started = NOT RUN. Waiting up to 10 s for output. Again = force stop" }
            }
            # A double-tapped Ctrl+C must not skip the graceful stop.
            elseif (-not $ctl.Killed -and ([DateTime]::UtcNow - $ctl.Stopped).TotalSeconds -ge 1) {
                $ctl.Killed = $true
                foreach ($rw in $open) { $rw.Live.Kill = $true }
                Stop-AllChecks   # kills this run's ssh.exe; workers return what arrived so far
                $ctl.Hint = '  Force stop: sessions closed, partial output is logged'
            }
            else { continue }
            if (-not $liveMode) { Write-Host $ctl.Hint -ForegroundColor Yellow }
        }
    }
    # Ctrl+C is read as a key while commands run: ending the whole add-on would lose every log entry.
    $oldCtrlC = $null
    if ($keys) { try { $oldCtrlC = [Console]::TreatControlCAsInput; [Console]::TreatControlCAsInput = $true } catch {} }
    try {
        $worker = if ($isDl) { 'Invoke-DownloadWorker' } else { 'Invoke-ExecWorker' }
        Invoke-Parallel $Pool $Targets $worker $Script:ExecCrash {
            param($fw)
            if ($isDl) {
                $t = $plan[$fw.Id]
                $stage = 'ssm-xfer-' + [guid]::NewGuid().ToString('N').Substring(0, 12)
                return @{ SshExe = $Script:SshExe; SshArgLine = (Get-SshArgLine $fw); ScpExe = $Script:ScpExe
                    ScpArgLine = (Get-ScpDownloadArgLine $fw "/tmp/$stage" "$($t.Dest).part"); SshEnv = (Get-AskpassEnv)
                    SrcPath = $Command; Stage = $stage; Part = "$($t.Dest).part"; Dest = $t.Dest; TimeoutSec = $TimeoutSeconds
                    TransferTimeoutSec = $TransferTimeoutSeconds; MaxBytes = [long]$MaxDownloadMB * 1MB; Pids = $Script:Pids; Live = $byId[$fw.Id].Live }
            }
            @{ Mode = $Mode; Command = $Command; SshExe = $Script:SshExe; SshArgLine = (Get-SshArgLine $fw); SshEnv = (Get-AskpassEnv)
                TimeoutSec = $TimeoutSeconds; CmdTimeoutSec = $CommandTimeoutSeconds; Pids = $Script:Pids; Live = $byId[$fw.Id].Live; AnswerYes = $AnswerYes }
        } {
            param($fw, $res)
            $rw = $byId[$fw.Id]
            # Force stop kills ssh.exe: the worker then sees a closed session, not a stop.
            if ($rw.Live.Kill -and @('OK', 'STOPPED', 'NOTRUN') -notcontains $res.Status) {
                if ($rw.Live.Mark -lt 0) { $res.Status = 'NOTRUN'; $res.Reason = 'Not run: force-stopped before the command was sent. Nothing sent.' }
                elseif ($isDl) {
                    $res.Status = 'STOPPED'
                    $res.Reason = 'Force-stopped by user - download aborted, partial file deleted.' + $(if ($res['Leftover']) { " Temporary copy $($res.Leftover) is still on the firewall: remove it in the Advanced Shell (rm $($res.Leftover))." })
                }
                else { $res.Status = 'STOPPED'; $res.Reason = 'Force-stopped by user - session closed, the command may still run on the firewall until it notices. Partial output kept.' }
            }
            $rw.Res = $res; $rw.Run = Get-RunState $res; $rw.Resp = Get-ResponseSummary $res
            Write-FirewallLog $rw $stamp $Label $Command $AnswerYes $Critical
            Add-ExecLog $Script:RunLog ('     {0,-6} {1} ({2}) {3:N1}s: {4}' -f $rw.Run, $fw.Name, (Format-HostPort $fw), ($res.Ms / 1000), $rw.Resp)
            $finished.Add($rw)
            if (-not $liveMode) { Write-RunRow $rw $w }
        } $(if ($keys) { { & $onKey; if ($liveMode) { & $draw } } })
        $ctl.Hint = if ($ctl.Stopped) { '  Stopped by user.' } else { '' }
        if ($liveMode) { & $draw }
        if ($compact) {
            Write-RunHeader "`n"
            foreach ($rw in $rows) { Write-RunRow $rw $w }
        }
    }
    finally {
        if ($liveMode) { [Console]::CursorVisible = $true }
        if ($null -ne $oldCtrlC) { try { [Console]::TreatControlCAsInput = $oldCtrlC } catch {} }
        Clear-InputBuffer   # keys pressed during the run must not answer the next prompt
        # Aborted run (error, or the add-on stopped): log what each unfinished firewall sent so far.
        foreach ($rw in @($rows | Where-Object { -not $_.Res })) {
            try {
                $sent = $rw.Live.Mark -ge 0
                $t = [string]$rw.Live.Text
                $rw.Res = @{ Status = 'FAIL'; Rc = $null; Prompt = $null; Answered = @()
                    Output = $(if ($sent -and $t.Length -gt $rw.Live.Mark) { $t.Substring($rw.Live.Mark).Trim() } else { '' })
                    Ms = $(if ($rw.Live.Start) { [int]([DateTime]::UtcNow - $rw.Live.Start).TotalMilliseconds } else { 0 })
                    Reason = $(if ($sent -and $isDl) { 'Interrupted: the add-on stopped before this download finished. A partial .part file may remain in the transfer folder.' }
                               elseif ($sent) { 'Interrupted: the add-on stopped before this firewall finished. The command may still run on the firewall. Partial output kept.' }
                               else { 'Interrupted: the add-on stopped before the command was sent. Nothing sent.' }) }
                $rw.Run = 'INTERRUPTED'; $rw.Resp = $rw.Res.Reason
                Write-FirewallLog $rw $stamp $Label $Command $AnswerYes $Critical
                Add-ExecLog $Script:RunLog "     INTERRUPTED $($rw.Fw.Name) ($(Format-HostPort $rw.Fw)): $($rw.Resp)"
            } catch {}
        }
    }

    $n = @{ OK = 0; STOPPED = 0; TIMEOUT = 0; 'NOT RUN' = 0; FAILED = 0 }
    $closedN = 0
    foreach ($rw in $rows) {
        if ($n.ContainsKey($rw.Run)) { $n[$rw.Run]++ } else { $n.FAILED++ }   # INTERRUPTED counts as FAILED
        if ($rw.Res.Status -eq 'CLOSED') { $closedN++ }
    }
    $done = "Done: OK $($n.OK)$(if ($closedN) { " ($closedN closed by firewall, e.g. reboot)" })$(if ($n.TIMEOUT) { "  TIMEOUT $($n.TIMEOUT)" })$(if ($n.STOPPED) { "  STOPPED $($n.STOPPED)" })$(if ($n['NOT RUN']) { "  NOT RUN $($n['NOT RUN']) (stopped before sent)" })  FAILED $($n.FAILED)"
    Add-ExecLog $Script:RunLog "     $done"
    $Script:LastDone = $done

    # Full responses (the table shows one line each) with each firewall's log file.
    foreach ($rw in $rows) {
        $color = Get-RunColor $rw.Run
        Write-Host ("`n=== {0} ({1})  RUN: {2}  {3:N1}s" -f $rw.Fw.Name, (Format-HostPort $rw.Fw), $rw.Run, ($rw.Res.Ms / 1000)) -ForegroundColor $color
        if ($rw.Res.Output) { Write-Host $rw.Res.Output } else { Write-Host '(no response)' -ForegroundColor DarkGray }
        Write-Lines Yellow ($rw.Res.Answered | ForEach-Object { "Auto-answered: $_" })
        Write-Lines $color (@($(if ($rw.Res.Prompt) { "Asked: $($rw.Res.Prompt)" }), $rw.Res.Reason) | Where-Object { $_ })
        Write-Host "  Log: $($rw.Log)" -ForegroundColor DarkGray
    }
    Write-Host "`n  $done" -ForegroundColor $(if ($n.FAILED) { 'Red' } elseif ($n.STOPPED -or $n.TIMEOUT -or $n['NOT RUN']) { 'Yellow' } else { 'Green' })
    if ($isDl) { Write-Host "  Files: $TransferPath (one folder per firewall)" -ForegroundColor DarkGray }
    Write-Host "  Logs: $LogPath (one file per firewall, appended per run; fleet-runs.log = run index)`n" -ForegroundColor DarkGray
}

# --- Scheduled jobs ---
# A scheduled command must not block this window until its time. Each job is one JSON file in the
# data folder plus a one-shot Windows Task Scheduler task (built into Windows) that starts this script
# minimized with -RunJob <id>. The window is free at once and may be closed; the task survives a reboot
# and wakes the PC from sleep. It runs as this user and only while logged on (locked is fine): the key
# passphrase is DPAPI CurrentUser, which needs the user's logon session, and no password is stored.
$Script:JobDir        = Join-Path $Script:Paths.Root 'jobs'
$Script:JobTaskPrefix = 'SophosSshManager-Exec-'
$Script:JobGraceMin   = 15   # later start = missed: a 02:00 reboot must never run at 08:00 because the PC was off
$Script:JobKeepDays   = 30
$Script:JobStates     = 'Pending', 'Running', 'Done', 'Missed', 'Cancelled', 'Error', 'Interrupted'
$Script:Job           = $null   # set once a run owns its job; a failure from then on marks it Error
$Script:Inv           = [Globalization.CultureInfo]::InvariantCulture
$Script:ScheduleHint  = 'New scheduled job: back in the menu pick [1] or [2], type the command, then at When? enter e.g. tomorrow 02:00.'

function Get-ModeLabel { param([string]$Mode) if ($Mode -ceq 'shell') { 'Advanced Shell' } else { 'Device Console' } }

function Test-CommandText { param([string]$Cmd)
    # Printable ASCII only: ssh stdin encodes with best-fit, so a fullwidth "reboot" or an en dash in
    # "iptables -F" would arrive as ASCII and slip past the critical check, which sees the Unicode text.
    $Cmd.Length -gt 0 -and $Cmd.Length -le 1000 -and $Cmd -cnotmatch '[^\x20-\x7E]'
}

function Get-ShellCommand { param([string]$Command)
    # The command as it goes before the end marker: trailing ";" dropped (" ; ;" is a syntax error), except an
    # escaped one ("find ... -exec ... \;" needs it).
    ($Command.Trim() -replace '(?<!\\)(;\s*)+$', '').TrimEnd()
}
$Script:WorkerFunctions += 'Get-ShellCommand', 'Get-StageLine'

function Get-ShellEndProblem {
    # Why the end marker appended to this Advanced Shell command would never run, or $null. Without the marker
    # the run waits for the command timeout and ends as TIMEOUT with no exit code. A small sh lexer: quotes,
    # backslash escapes and comments; not a full parser (here-documents, an open "do ... done" are not caught).
    # It errs on the side of rejecting: a "#" inside backticks counts as a comment.
    param([string]$Command)
    $c = Get-ShellCommand $Command
    if (-not $c) { return 'It has no command, only ";", which the shell would read as a syntax error.' }
    $wordEnd = " `t;&|()<>"   # unquoted, these end a word, so a "#" right after one starts a comment
    $quote = ''; $prev = ' '; $i = 0
    while ($i -lt $c.Length) {
        $ch = [string]$c[$i]
        if ($quote) {
            if ($ch -eq '\' -and $quote -eq '"') { $prev = if ($i + 1 -lt $c.Length) { [string]$c[$i + 1] } else { '' }; $i += 2; continue }
            if ($ch -eq $quote) { $quote = '' }
        }
        elseif ($ch -eq '\') {
            if ($i -eq $c.Length - 1) { return 'It ends with a backslash, which would change how the shell reads the end marker.' }
            $prev = [string]$c[$i + 1]; $i += 2; continue
        }
        elseif ($ch -eq "'" -or $ch -eq '"') { $quote = $ch }
        elseif ($ch -eq '#' -and $wordEnd.Contains($prev)) { return 'It contains a shell comment (#), which would also comment out the end marker. Remove the comment.' }
        $prev = $ch; $i++
    }
    if ($quote) { return "It has an unclosed $quote quote, so the shell would wait for more input." }
    if ($c.EndsWith('|')) { return 'It ends with | or ||, so the shell would wait for the rest of the command.' }
    if ($c.EndsWith('&&')) { return 'It ends with &&, so the end marker would run only if the command succeeds. Remove the &&.' }
    $null
}

function Format-JobTime { param([datetime]$At) $At.ToString('ddd yyyy-MM-dd HH:mm', $Script:Inv) }

function ConvertTo-ScheduleTime {
    # Only "today HH:mm" / "tomorrow HH:mm" on this PC's clock. Returns @{ At; Error }, one of them $null
    # (both keys always: StrictMode, set by the manager, throws on reading a missing key).
    param([string]$Text, [datetime]$Now)
    $fail = { param($Msg) @{ At = $null; Error = $Msg } }
    if ($Text -notmatch '^(?i)(today|tomorrow)\s+([01]?\d|2[0-3]):([0-5]\d)\z') { return & $fail 'Use "today HH:mm" or "tomorrow HH:mm" (24-hour clock), e.g. today 19:30 or tomorrow 02:00.' }
    $day = if ($Matches[1] -eq 'tomorrow') { $Now.Date.AddDays(1) } else { $Now.Date }
    $at = $day.AddHours([int]$Matches[2]).AddMinutes([int]$Matches[3])
    # On a spring-forward night 02:30 does not exist, on a fall-back night it exists twice.
    if ([TimeZoneInfo]::Local.IsInvalidTime($at) -or [TimeZoneInfo]::Local.IsAmbiguousTime($at)) { return & $fail "$(Format-JobTime $at) falls into a daylight saving clock change. Pick another time." }
    if ($at -lt $Now.AddMinutes(2)) { return & $fail "$(Format-JobTime $at) is less than 2 minutes from now. Pick a later time$(if ($day -eq $Now.Date) { ', or tomorrow' })." }
    @{ At = $at; Error = $null }
}

function Read-RunTime {
    # $null = run now, else the local time to schedule.
    while ($true) {
        $t = Read-Fresh '  When? Enter = now, or "today HH:mm" / "tomorrow HH:mm" on this PC''s clock (e.g. tomorrow 02:00)'
        if (-not $t) { return $null }
        $r = ConvertTo-ScheduleTime $t (Get-Date)
        if (-not $r.At) { Write-Host "  $($r.Error)" -ForegroundColor Yellow; continue }
        # Checked before RUN, not only after it: a blocked schedule must never turn into "Enter = now" by habit.
        if ($why = Get-ScheduleProblem) { Write-Host "  $why" -ForegroundColor Red; Write-Host '  Enter = run now instead, or fix it and enter the time again.' -ForegroundColor Yellow; continue }
        if ($Script:SelfPath -like "$env:USERPROFILE\Downloads\*" -or $Script:SelfPath -like "$env:TEMP\*") {
            Write-Lines Yellow "Note: the scripts are in $(Split-Path $Script:SelfPath). Security tools flag scheduled scripts there,",
                'and moving or deleting them breaks the job. Better: a fixed folder only you can write, such as %USERPROFILE%\Tools\SophosSshManager.'
        }
        return $r.At
    }
}

function Get-JobPath { param([string]$Id) Join-Path $Script:JobDir "$Id.json" }

function Get-JobUtc { param($Job)
    $v = $Job.AtUtc
    if ($v -isnot [datetime]) { $v = [DateTime]::Parse([string]$v, $Script:Inv, [Globalization.DateTimeStyles]::RoundtripKind) }   # PS 7 ConvertFrom-Json already parses it
    $v.ToUniversalTime()
}

function Get-JobLocalTime { param($Job) Format-JobTime ((Get-JobUtc $Job).ToLocalTime()) }

function Save-Job { param($Job)
    # Owner-only, like the data folder: only this user can plant or edit a job.
    New-OwnerOnlyDir $Script:JobDir
    Write-Utf8File (Get-JobPath $Job.Id) (ConvertTo-Json -InputObject $Job -Depth 4)
}

function Read-Job { param([string]$Path)
    # Re-validated like typed input: the file is executed later without anyone watching.
    try { $j = [IO.File]::ReadAllText($Path) | ConvertFrom-Json } catch { return $null }
    # Every property read later must exist: under StrictMode a missing one throws instead of being $null.
    $need = 'Id', 'Status', 'AtUtc', 'Mode', 'Command', 'AnswerYes', 'Critical', 'FirewallIds', 'TargetNames', 'Created', 'CreatedBy', 'Result', 'Updated', 'TaskGone'
    if (-not $j -or @($need | Where-Object { $j.PSObject.Properties.Name -notcontains $_ }).Count) { return $null }
    $ok = ([string]$j.Id -eq [IO.Path]::GetFileNameWithoutExtension($Path)) -and (@('shell', 'console') -ccontains $j.Mode) -and
        (Test-CommandText ([string]$j.Command)) -and (@($j.FirewallIds).Count -gt 0) -and
        (-not @($j.FirewallIds | Where-Object { [string]$_ -notmatch $Script:GuidRx }).Count) -and ($Script:JobStates -ccontains $j.Status)
    # Exact types: [bool]"false" is $true, so a string AnswerYes would turn auto-yes on.
    # A list may be a bare string (one element); $null or a non-string element is refused.
    $strList = { param($v) -not @($v | Where-Object { $_ -isnot [string] }).Count }
    $ok = $ok -and ($j.AnswerYes -is [bool]) -and ($j.TaskGone -is [bool]) -and (& $strList $j.Critical) -and (& $strList $j.TargetNames) -and
        -not @($j.Result, $j.Created, $j.CreatedBy, $j.Updated | Where-Object { $_ -isnot [string] }).Count
    if (-not $ok) { return $null }
    try { [void](Get-JobUtc $j) } catch { return $null }
    $j
}

function Set-JobState { param($Job, [string]$Status, [string]$Result)
    $Job.Status = $Status; $Job.Result = $Result; $Job.Updated = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')
    Save-Job $Job
}

function Get-JobTaskName { param($Job) $Script:JobTaskPrefix + $Job.Id }

function Get-JobTaskState { param($Job)
    try { [string](Get-ScheduledTask -TaskPath '\' -TaskName (Get-JobTaskName $Job) -ErrorAction Stop).State } catch { $null }
}

function Remove-JobTask { param($Job)
    try { Unregister-ScheduledTask -TaskPath '\' -TaskName (Get-JobTaskName $Job) -Confirm:$false -ErrorAction Stop } catch {}
}

function Get-JobList {
    # Marks overdue jobs, removes their leftover tasks, drops finished jobs older than $JobKeepDays.
    if (-not (Test-Path -LiteralPath $Script:JobDir)) { return }
    $now = [DateTime]::UtcNow
    foreach ($f in @(Get-ChildItem -LiteralPath $Script:JobDir -Filter '*.json' -File)) {
        if ($f.BaseName -notmatch $Script:GuidRx -or -not ($j = Read-Job $f.FullName)) { continue }
        $at = Get-JobUtc $j
        $over = $now -gt $at.AddMinutes($Script:JobGraceMin)
        if ($over -and $j.Status -ceq 'Pending') { Set-JobState $j 'Missed' 'Not started in time (PC off, asleep or user logged off). Nothing sent.' }
        elseif ($over -and $j.Status -ceq 'Running' -and (Get-JobTaskState $j) -cne 'Running') { Set-JobState $j 'Interrupted' 'Stopped before the end (PC shut down, user logged off or 4 h limit). Check the logs.' }
        if (@('Pending', 'Running') -cnotcontains $j.Status) {
            if (-not $j.TaskGone) { Remove-JobTask $j; $j.TaskGone = $true; Save-Job $j }
            if (($now - $at).TotalDays -gt $Script:JobKeepDays) { Remove-Item -LiteralPath $f.FullName -Force; continue }
        }
        $j
    }
}

function Get-TaskExecutionPolicy {
    # The policy the task will get: a fresh process without this window's -ExecutionPolicy (inherited via env).
    # '' on timeout: reported as a policy that blocks scripts.
    try { (Invoke-Native $Script:PsExe @('-NoLogo', '-NoProfile', '-NonInteractive', '-Command', 'Get-ExecutionPolicy') @{ PSExecutionPolicyPreference = $null }).Out.Trim() }
    catch { '' }
}

function Get-ScheduleProblem {
    # The task never passes -ExecutionPolicy (Bypass on a hidden or scheduled PowerShell is a classic EDR
    # alert), so the user's own policy must allow both scripts. Returns why not, or $null.
    $pol = Get-TaskExecutionPolicy
    $fix = 'Fix: Unblock-File both .ps1 files and Set-ExecutionPolicy -Scope CurrentUser RemoteSigned, or sign the scripts. Nothing scheduled.'
    # The task runs these files later with nobody watching: others must not be able to change them.
    try { $risk = Get-ScriptWriteRisk } catch { $risk = "Cannot read the permissions of $Script:ScriptDir ($($_.Exception.Message))." }
    if ($risk) { return "$risk Nothing scheduled." }
    if ($pol -eq 'Bypass') { return $null }
    if (@('RemoteSigned', 'AllSigned', 'Unrestricted') -notcontains $pol) { return "Scheduled runs use your own PowerShell execution policy, which is '$pol' and blocks scripts. $fix" }
    foreach ($f in @($Script:SelfPath, $managerScript)) {
        $signed = (Get-AuthenticodeSignature -LiteralPath $f).Status -eq 'Valid'
        if ($pol -eq 'AllSigned' -and -not $signed) { return "Execution policy AllSigned, but $f has no valid signature. $fix" }
        # Downloaded (Zone.Identifier) and unsigned: RemoteSigned blocks it, Unrestricted asks - and nobody answers.
        if (-not $signed -and (Get-Item -LiteralPath $f -Stream Zone.Identifier -ErrorAction SilentlyContinue)) { return "$f is marked as downloaded from the internet, so the scheduled run would be blocked. $fix" }
    }
    $null
}

function Register-JobTask { param($Job, [datetime]$At)
    # Minimized, not hidden, and no -ExecutionPolicy: both are common EDR alerts on scheduled PowerShell.
    $a = @('-NoLogo', '-NoProfile', '-NonInteractive', '-WindowStyle', 'Minimized',
        '-File', $Script:SelfPath, '-RunJob', $Job.Id, '-DataPath', $Script:Paths.Root, '-LogPath', $LogPath,
        '-MaxParallel', [string]$MaxParallel, '-TimeoutSeconds', [string]$TimeoutSeconds, '-CommandTimeoutSeconds', [string]$CommandTimeoutSeconds)
    $trigger = New-ScheduledTaskTrigger -Once -At $At
    $trigger.EndBoundary = $At.AddMinutes($Script:JobGraceMin).ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", $Script:Inv)   # UTC like StartBoundary
    # No StartWhenAvailable: a missed start stays missed. WakeToRun needs wake timers allowed in the power plan.
    $settings = New-ScheduledTaskSettingsSet -WakeToRun -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -MultipleInstances IgnoreNew `
        -ExecutionTimeLimit (New-TimeSpan -Hours 4) -DeleteExpiredTaskAfter (New-TimeSpan -Days 1)
    $principal = New-ScheduledTaskPrincipal -UserId ([Security.Principal.WindowsIdentity]::GetCurrent().Name) -LogonType Interactive -RunLevel Limited
    $action = New-ScheduledTaskAction -Execute $Script:PsExe -Argument (Join-ArgLine $a) -WorkingDirectory $PSScriptRoot
    # The command stays out of the description: job files and logs are owner-only, the task list is not meant to be.
    [void](Register-ScheduledTask -TaskPath '\' -TaskName (Get-JobTaskName $Job) -Action $action -Trigger $trigger -Settings $settings -Principal $principal `
        -Description "SSH Manager for Sophos Firewall - scheduled fleet command, job $($Job.Id.Substring(0, 8)). Details and cancel: Exec add-on, [3] Scheduled jobs.")
}

function New-FleetJob { param([object[]]$Targets, [string]$Mode, [string]$Command, [bool]$AnswerYes, [string[]]$Critical, [datetime]$At)
    if ($At -lt (Get-Date).AddMinutes(1)) { throw "$(Format-JobTime $At) is now less than a minute away. Nothing scheduled - enter a later time." }
    if (-not (Get-Command Register-ScheduledTask -ErrorAction SilentlyContinue)) { throw 'Windows Task Scheduler cmdlets (ScheduledTasks module) are missing on this PC. Nothing scheduled.' }
    if ($why = Get-ScheduleProblem) { throw $why }
    $job = [ordered]@{ Id = [guid]::NewGuid().ToString(); Status = 'Pending'; AtUtc = $At.ToUniversalTime().ToString('o', $Script:Inv)
        Mode = $Mode; Command = $Command; AnswerYes = $AnswerYes; Critical = @($Critical)
        FirewallIds = @($Targets | ForEach-Object { $_.Id }); TargetNames = @($Targets | ForEach-Object { [string]$_.Name })
        Created = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss'); CreatedBy = $Script:Who; Result = ''; Updated = ''; TaskGone = $false }
    Save-Job $job
    try { Register-JobTask $job $At }
    catch {
        Remove-Item -LiteralPath (Get-JobPath $job.Id) -Force
        throw "Windows Task Scheduler refused the job (blocked by policy?): $($_.Exception.Message) Nothing scheduled."
    }
    $fields = @("$(Get-ModeLabel $Mode) > $Command", "$($Targets.Count) firewall(s)", "SCHEDULED job $($job.Id.Substring(0, 8)) for $(Format-JobTime $At)"; Get-RunTags $AnswerYes $Critical)
    Add-RunLogEntry $fields 'nothing sent yet' "     targets: $(Format-TargetList $Targets)"
    $job
}

function Stop-FleetJob { param($Job)
    if ([DateTime]::UtcNow -gt (Get-JobUtc $Job).AddMinutes(-1) -or (Get-JobTaskState $Job) -ceq 'Running') {
        Write-Host '  Starting or running now - cannot be cancelled. Check [3] and the logs when it ends.' -ForegroundColor Red; return
    }
    Remove-JobTask $Job
    # Even if the task survived, a run only starts from a Pending job file.
    $fresh = Read-Job (Get-JobPath $Job.Id)
    if (-not $fresh -or $fresh.Status -cne 'Pending') { Write-Host "  Not cancelled: the job is $(if ($fresh) { $fresh.Status } else { 'gone' }) now." -ForegroundColor Red; return }
    $fresh.TaskGone = $true
    Set-JobState $fresh 'Cancelled' "Cancelled $(Get-Date -Format 'yyyy-MM-dd HH:mm') by $Script:Who. Nothing sent."
    Add-RunLogEntry @("$(Get-ModeLabel $fresh.Mode) > $($fresh.Command)", "CANCELLED scheduled job $($fresh.Id.Substring(0, 8)) for $(Get-JobLocalTime $fresh)") 'nothing sent'
    Write-Host '  Cancelled. Nothing will be sent.' -ForegroundColor Green
}

function Show-ScheduledJobs {
    while ($true) {
        $jobs = @(Get-JobList)
        $open = @($jobs | Where-Object { @('Pending', 'Running') -ccontains $_.Status } | Sort-Object { Get-JobUtc $_ })
        $past = @($jobs | Where-Object { @('Pending', 'Running') -cnotcontains $_.Status } | Sort-Object { Get-JobUtc $_ } -Descending | Select-Object -First 10)
        $list = @($open + $past)
        Write-Host "`n  Scheduled jobs on $env:COMPUTERNAME (clock now: $(Format-JobTime (Get-Date)))" -ForegroundColor White
        if (-not $list.Count) { Write-Host '  None.' -ForegroundColor DarkGray; Write-Host "  $Script:ScheduleHint`n" -ForegroundColor Cyan; return }
        $w = Get-ConsoleWidth
        $i = 0
        foreach ($j in $list) {
            $i++
            $color = switch -CaseSensitive ($j.Status) {
                'Pending' { 'Cyan' } 'Running' { 'Yellow' } 'Cancelled' { 'DarkGray' }
                'Done' { if ($j.Result -match 'FAILED [1-9]') { 'Red' } else { 'Green' } }
                default { 'Red' }
            }
            Write-Host (' ' + (Fit ([string]$i) 4) + (Fit (Get-JobLocalTime $j) 22)) -NoNewline
            Write-Host (Fit $j.Status 12) -ForegroundColor $color -NoNewline
            Write-Host (Fit "$(Get-ModeLabel $j.Mode) > $($j.Command)" ([Math]::Max(10, $w - 39)))
            $flags = -join @(if ($j.AnswerYes) { ' | AUTO-YES' }; if (@($j.Critical).Count) { ' | CRITICAL' })
            Write-Host (Fit "      $(@($j.FirewallIds).Count) firewall(s): $(@($j.TargetNames) -join ', ')$flags" $w) -ForegroundColor DarkGray
            if ($j.Result) { Write-Host (Fit "      $($j.Result)" $w) -ForegroundColor $color }
        }
        Write-Host "  Details: $Script:RunLog and the per-firewall logs." -ForegroundColor DarkGray
        Write-Host "  $Script:ScheduleHint" -ForegroundColor Cyan
        $pending = @(1..$list.Count | Where-Object { $list[$_ - 1].Status -ceq 'Pending' } | ForEach-Object { [string]$_ })
        if (-not $pending.Count) { Wait-Enter 'Press Enter to go back'; return }
        $n = Read-Valid '  Cancel a Pending job: number (Enter = back)' { $pending -contains $args[0] } 'Enter the number of a Pending job, or Enter to go back.'
        if (-not $n) { return }
        $j = $list[[int]$n - 1]
        Write-Host "  Job ${n}: $(Get-JobLocalTime $j)  $(Get-ModeLabel $j.Mode) > $($j.Command)  ($(@($j.FirewallIds).Count) firewall(s))" -ForegroundColor Yellow
        if (Read-YesNo '  Cancel this job?' $false) { Stop-FleetJob $j }
    }
}

function Invoke-ScheduledJob {
    # Unattended: powershell -NonInteractive turns any prompt into an error instead of a hang.
    Initialize-Session
    $path = Get-JobPath $RunJob
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { throw "Scheduled job $RunJob not found (deleted?). Nothing sent." }
    if (-not ($job = Read-Job $path)) { throw "Scheduled job file $path is invalid (edited by hand?). Nothing sent." }
    $label = Get-ModeLabel $job.Mode
    $Script:JobNote = "job $($job.Id.Substring(0, 8)) for $(Get-JobLocalTime $job), set $($job.Created) by $($job.CreatedBy)"
    $late = ([DateTime]::UtcNow - (Get-JobUtc $job)).TotalMinutes
    # Status first: Cancelled or already run. Too early = started by hand in Task Scheduler: keep it for its real time.
    $skip = if ($job.Status -cne 'Pending') { "job is $($job.Status)" }
            elseif ($late -lt -2) { "started $([int](-$late)) min early (by hand?), job stays Pending" }
            elseif ($late -gt $Script:JobGraceMin) { "MISSED: started $([int]$late) min late (PC off, asleep or user logged off)" }
    if (-not $skip) { $Script:Job = $job }
    Initialize-LogDir
    $head = "$label > $($job.Command)", "SCHEDULED ($Script:JobNote)"
    if ($skip) {
        if ($skip -like 'MISSED*') { Set-JobState $job 'Missed' "Started $([int]$late) min late (PC off, asleep or user logged off). Nothing sent." }
        Add-RunLogEntry $head @($skip, 'nothing sent')
        return
    }
    Set-JobState $job 'Running' ''
    # The rules may have changed since scheduling: a new match was never confirmed.
    $crit = @(Get-CriticalMatch $job.Mode $job.Command)
    $new = @($crit | Where-Object { @($job.Critical) -cnotcontains $_ })
    if ($new.Count) { throw "Critical command check now matches something not confirmed when scheduling: $($new -join '; '). Nothing sent." }
    Assert-ManagerKey 'No SSH Manager key found. Nothing sent.'
    $all = @(Get-Firewalls)
    $targets = @(foreach ($id in @($job.FirewallIds)) {
        $fw = @($all | Where-Object { $_.Id -eq $id })
        if ($fw.Count) { $fw[0] } else { $Script:Blocked.Add("firewall Id ${id}: removed from the SSH Manager after scheduling") }
    })
    $pool = New-WorkerPool
    try {
        if ($targets.Count) { $targets = @(Invoke-PreCheck $pool $targets) }
        if (-not $targets.Count) {
            Add-RunLogEntry $head @('no target passed the pre-check', 'nothing sent') @($Script:Blocked | ForEach-Object { "     BLOCKED (pre-check)  $_" })
            Set-JobState $job 'Error' "No target passed the pre-check: $($Script:Blocked -join '; '). Nothing sent."
            return
        }
        Invoke-FleetCommand $pool $targets $job.Mode $job.Command $label ([bool]$job.AnswerYes) $crit
        Set-JobState $job 'Done' ($Script:LastDone + $(if ($Script:Blocked.Count) { "  BLOCKED $($Script:Blocked.Count) (pre-check, not run)" }))
    }
    finally {
        Stop-AllChecks
        $pool.Close(); $pool.Dispose()
    }
}

function Read-FleetCommand {
    param([int]$TargetCount)
    # Asks for mode + command. Returns @{ Mode; Label; Command } (download: also FileName), 'back' to ask again, 'jobs' for the job list, $null to quit.
    try {
        $open = @(Get-JobList | Where-Object { $_.Status -ceq 'Pending' } | Sort-Object { Get-JobUtc $_ })
        $jobInfo = if ($open.Count) { "$($open.Count) pending, next $(Get-JobLocalTime $open[0])" } else { 'none pending' }
    }
    catch { $jobInfo = "cannot read: $($_.Exception.Message)" }
    Write-Lines Gray ' [1] Advanced Shell   Linux shell (e.g. uptime, df -h, ping)', ' [2] Device Console   Sophos CLI, prompt console> (commands like show / set / system)',
        " [3] Scheduled jobs   list / cancel ($jobInfo) - to schedule: pick 1 or 2, then enter a time at When?",
        " [4] Download file    copy one file from $Script:DownloadDir of every target to this PC", ' [Enter] Quit'
    $c = Read-Choice '  Choose' @('1', '2', '3', '4') 'Enter 1 to 4, or Enter to quit.'
    if (-not $c) { return $null }
    if ($c -eq '3') { return 'jobs' }
    if ($c -eq '4') {
        Write-Host "`n  DOWNLOAD FROM $TargetCount FIREWALL(S)" -ForegroundColor Black -BackgroundColor Cyan -NoNewline
        Write-Host "  file name in $Script:DownloadDir (no folders, no wildcards), Enter = back" -ForegroundColor DarkGray
        Write-Host "  $Script:DownloadDir/" -ForegroundColor Cyan -NoNewline
        $name = ([string](Read-Host)).Trim() -replace "^$([regex]::Escape($Script:DownloadDir))/", ''
        if (-not $name) { return 'back' }
        if (-not (Test-TransferName $name)) {
            Write-Host '  Rejected: file name only, letters, digits, . _ - (max 128), not ending in a dot, no Windows device name (CON, NUL ...).' -ForegroundColor Red
            return 'back'
        }
        return @{ Mode = 'download'; Label = 'Download'; Command = "$Script:DownloadDir/$name"; FileName = $name }
    }
    $mode, $label = if ($c -eq '1') { 'shell', 'Advanced Shell' } else { 'console', 'Device Console' }
    # Colored prompt + echoed input: the text typed here goes to every target, so it must not look like a menu answer.
    Write-Host "`n  COMMAND TO RUN ON $TargetCount FIREWALL(S)" -ForegroundColor Black -BackgroundColor Yellow -NoNewline
    Write-Host "  $label, one line, Enter = back" -ForegroundColor DarkGray
    Write-Host '  > ' -ForegroundColor Yellow -NoNewline
    $ui = $Host.UI.RawUI; $fg = $ui.ForegroundColor
    try { $ui.ForegroundColor = 'Yellow'; $cmd = ([string](Read-Host)).Trim() }
    finally { $ui.ForegroundColor = $fg }
    if (-not $cmd) { return 'back' }
    if (-not (Test-CommandText $cmd)) {
        Write-Host '  Rejected: only printable ASCII (no umlauts, smart quotes, dashes from Word) and max 1000 characters.' -ForegroundColor Red
        return 'back'
    }
    if ($mode -eq 'shell' -and ($why = Get-ShellEndProblem $cmd)) { Write-Host "  Rejected: $why" -ForegroundColor Red; return 'back' }
    @{ Mode = $mode; Label = $label; Command = $cmd }
}

function Invoke-Main {
    Initialize-Session
    Assert-ManagerKey 'No SSH Manager key found. Run SophosSshManager.ps1 first (onboarding).'
    Initialize-LogDir

    $all = @(Get-Firewalls)
    if ($all.Count -eq 0) { throw 'No firewalls in the SSH Manager yet. Add them there first.' }
    Write-Title $(if ($DryRun) { 'Fleet command - DRY-RUN SESSION' } else { 'Fleet command (EXPERIMENTAL add-on)' })
    if ($DryRun) { Write-Lines Cyan 'DRY-RUN SESSION: no SSH session is opened and nothing is executed.', 'Each command only shows what a real run would do.', '' }
    Write-Lines Yellow 'EXPERIMENTAL add-on - not fully supported or tested.',
        'Commands run as the firewall SSH user (admin) and CAN change configuration.',
        'Changes take effect immediately. There is no undo. You are responsible.'
    Write-Lines Red 'EXECUTION AT YOUR OWN RISK.', ''
    Write-Lines Yellow ($Script:Notices | ForEach-Object { "! $_" })
    if ($FirewallIds) {
        $want = @($FirewallIds -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
        foreach ($id in $want) { if ($id -notmatch $Script:GuidRx) { throw "Invalid firewall Id: $id" } }
        $targets = @($all | Where-Object { $want -contains $_.Id })
    }
    else { $targets = @(Read-FleetSelection @($all | ForEach-Object { @{ Fw = $_; Blocked = $null } })) }
    if ($targets.Count -eq 0) { Write-Host '  No firewalls selected.' -ForegroundColor Yellow; Wait-Enter; return }

    $pool = New-WorkerPool
    try {
        # Dry-run session: no pre-check, it logs in. Targets come from the selection (the dashboard already blocked offline / failing ones).
        if ($DryRun) { Write-Host "  Pre-check skipped (dry-run session).`n" -ForegroundColor DarkGray }
        else { $targets = @(Invoke-PreCheck $pool $targets) }
        if ($targets.Count -eq 0) { Write-Host '  All selected firewalls are offline or have errors. Nothing to run. Fix them on the dashboard, then try again.' -ForegroundColor Red; Wait-Enter 'Press Enter to close'; return }
        $names = ($targets | ForEach-Object { $_.Name }) -join ', '
        if ($names.Length -gt 300) { $names = $names.Substring(0, 297) + '...' }
        while ($true) {
            Write-Host "  Targets ($($targets.Count)): $names`n" -ForegroundColor White
            $run = Read-FleetCommand $targets.Count
            if ($null -eq $run) { return }
            if ($run -is [string]) { if ($run -eq 'jobs') { Show-ScheduledJobs }; Write-Host ''; continue }
            if ($run.Mode -eq 'download') { Clear-InputBuffer; Invoke-DownloadFlow $pool $targets $run.FileName; continue }
            $mode = $run.Mode; $label = $run.Label; $cmd = $run.Command
            Clear-InputBuffer   # extra pasted lines must not answer the next prompts
            # Opt-in per run, default No: confirming on every firewall at once is the riskiest mode.
            $yes = Read-YesNo '  Auto-yes: answer up to 3 y/n questions per firewall with yes, also "Are you sure?"?' $false
            $when = Read-RunTime
            Write-Host ''
            $crit = @(Get-CriticalMatch $mode $cmd)
            if ($DryRun) {
                Show-DryRun $targets $mode $cmd $label $yes $crit $when
                Write-Host "  Dry-run session: nothing executed or scheduled. To execute, close this window and press [X] without dry run.`n" -ForegroundColor Cyan
                continue
            }
            if ($when) {
                Write-Host "  About to SCHEDULE for $(Format-JobTime $when) on $($targets.Count) firewall(s):  $label > $cmd" -ForegroundColor Yellow
                Write-Lines Yellow 'It runs unattended in its own minimized window. This window stays free and may be closed.',
                    "Keep this PC on and stay logged on (locked is fine). Started more than $Script:JobGraceMin min late = skipped."
            }
            else { Write-Host "  About to run on $($targets.Count) firewall(s):  $label > $cmd" -ForegroundColor Yellow }
            if ($yes) { Write-Host "  AUTO-YES ON: y/n questions are answered yes on all $($targets.Count) firewall(s)." -ForegroundColor Red }
            if ($crit.Count) { Write-Host '  CRITICAL command detected - a second confirmation follows.' -ForegroundColor Red }
            else { Write-Host "  No critical rule matched. $Script:CriticalLimit" -ForegroundColor DarkGray }
            $verb = if ($when) { 'schedule it' } else { 'execute' }
            $ans = Read-Fresh "  Type RUN to $verb, DRY for a dry run without executing (anything else = cancel)"
            while ($ans -ceq 'DRY') {
                Show-DryRun $targets $mode $cmd $label $yes $crit $when
                $ans = Read-Fresh "  Type RUN to $(if ($when) { 'schedule it' } else { 'execute now' }), DRY to show again (anything else = cancel)"
            }
            if ($ans -cne 'RUN') { Write-Host "  Cancelled.`n"; continue }
            if ($crit.Count) {
                # Second, typed confirmation. The phrase contains the target count, so it cannot be typed on autopilot.
                Write-CriticalWarning $crit $targets $yes
                if ((Read-Fresh "  Type CONFIRM $($targets.Count) to run it anyway (anything else = cancel)") -cne "CONFIRM $($targets.Count)") {
                    Write-Host "  Cancelled - critical command not confirmed.`n" -ForegroundColor Yellow; continue
                }
            }
            if ($when) {
                try { $job = New-FleetJob $targets $mode $cmd $yes $crit $when }
                catch { Write-Host "  $($_.Exception.Message)`n" -ForegroundColor Red; continue }
                Write-Host "  Scheduled for $(Format-JobTime $when) (job $($job.Id.Substring(0, 8))). Run more commands, or close this window." -ForegroundColor Green
                Write-Host "  Results: [3] Scheduled jobs, $Script:RunLog and the per-firewall logs.`n" -ForegroundColor DarkGray
                continue
            }
            Invoke-FleetCommand $pool $targets $mode $cmd $label $yes $crit
        }
    }
    finally {
        Stop-AllChecks   # kills any ssh.exe still registered in $Script:Pids (Ctrl+C)
        $pool.Close(); $pool.Dispose()
    }
}

# --- Main ---
# Dot-sourced (tests): helpers only.
if ($MyInvocation.InvocationName -eq '.') { return }
if ($RunJob) {
    # Unattended: never wait for Enter. The job file, fleet-runs.log and the exit code carry the result.
    try { $Host.UI.RawUI.WindowTitle = "$Script:AppName - scheduled job $($RunJob.Substring(0, 8)) running" } catch {}
    try { Invoke-ScheduledJob; exit 0 }
    catch {
        $msg = $_.Exception.Message
        try { if ($Script:Job -and @('Pending', 'Running') -ccontains $Script:Job.Status) { Set-JobState $Script:Job 'Error' $msg } } catch {}
        try { Add-RunLogEntry @("scheduled job $RunJob", "ERROR: $msg") } catch {}
        exit 1
    }
}
$Host.UI.RawUI.WindowTitle = "$Script:AppName $Script:AppVersion (EXPERIMENTAL)$(if ($DryRun) { ' - DRY RUN' })"
try { Invoke-Main }
catch { Write-Lines Red "Error: $($_.Exception.Message)", "Check the logs in $LogPath to see what ran."; Wait-Enter 'Press Enter to close' }
