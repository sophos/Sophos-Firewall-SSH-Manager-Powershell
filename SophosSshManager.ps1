#requires -Version 5.1
<#
.SYNOPSIS
    Monitor-only SSH dashboard for Sophos Firewalls. Details: README.md.
.PARAMETER DataPath
    Key, pinned host keys, firewall list.
.PARAMETER ProbeIntervalSeconds
    DNS + TCP probe interval (no login). Default 2 h, same as the full check (which includes DNS + TCP).
.PARAMETER SshIntervalSeconds
    Full check interval (key login + Advanced Shell + uptime; logged on firewall).
.PARAMETER HaRescanSeconds
    Full check interval while an HA cluster runs Standalone (peer missing).
.PARAMETER HaGiveUpSeconds
    How long to wait for the HA peer to rejoin before flagging Standalone as WARN.
.PARAMETER MaxParallel
    Maximum parallel checks.
.PARAMETER TimeoutSeconds
    Network timeout per step.
.EXAMPLE
    .\SophosSshManager.ps1
#>
[CmdletBinding()]
param(
    [string]$DataPath = (Join-Path $env:LOCALAPPDATA 'SophosSshManager'),
    [ValidateRange(5, 86400)][int]$ProbeIntervalSeconds = 7200,
    [ValidateRange(15, 86400)][int]$SshIntervalSeconds = 7200,
    [ValidateRange(30, 3600)][int]$HaRescanSeconds = 180,
    [ValidateRange(60, 86400)][int]$HaGiveUpSeconds = 900,
    [ValidateRange(1, 32)][int]$MaxParallel = 8,
    [ValidateRange(3, 60)][int]$TimeoutSeconds = 10
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Security
# Cmdlets resolve a relative path against $PWD, [IO.File] and ssh against the process directory.
$DataPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($DataPath)

# --- Constants and paths ---
$Script:AppName    = 'SSH Manager for Sophos Firewall'
$Script:AppVersion = '1.1.0'

# Absolute paths only: never resolve ssh via PATH (prevents binary planting / Git ssh mix-ups).
$Script:OpenSshDir = Join-Path $env:SystemRoot 'System32\OpenSSH'
$Script:SshExe     = Join-Path $Script:OpenSshDir 'ssh.exe'
$Script:ScpExe     = Join-Path $Script:OpenSshDir 'scp.exe'
$Script:KeygenExe  = Join-Path $Script:OpenSshDir 'ssh-keygen.exe'
$Script:PsExe      = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'

$Script:Paths = @{
    Root       = $DataPath
    KeyDir     = Join-Path $DataPath 'key'
    Key        = Join-Path $DataPath 'key\id_sshmgr'
    Pub        = Join-Path $DataPath 'key\id_sshmgr.pub'
    Pass       = Join-Path $DataPath 'key\passphrase.dpapi'
    KnownHosts = Join-Path $DataPath 'known_hosts'
    Firewalls  = Join-Path $DataPath 'firewalls.json'
    Askpass    = Join-Path $DataPath 'askpass.cmd'
}

# Sophos Firewall public key authentication for admin: use RSA. Ed25519 is not supported
# and ECDSA keys are rejected in practice (despite the online help listing them).
# RSA 4096 bit; signatures restricted to SHA-2 (rsa-sha2-512/256), never SHA-1 'ssh-rsa'.
$Script:KeySpec = @{ Label = 'RSA 4096'; PubType = 'ssh-rsa'; Args = @('-t', 'rsa', '-b', '4096') }
$Script:PubkeySigAlgs = 'rsa-sha2-512,rsa-sha2-256'
# bcrypt KDF rounds. The passphrase is 256 random bits, so brute force is infeasible
# regardless of rounds; rounds only cost CPU on every login. 32 is a sane middle.
$Script:KdfRounds = 32

# Algorithm preferences, modern only. Key = ssh option, value = 'ssh -Q' query + preference list
# (intersected with what the local client supports).
$Script:PrefAlgos = [ordered]@{
    KexAlgorithms     = 'kex', @('mlkem768x25519-sha256', 'sntrup761x25519-sha512', 'sntrup761x25519-sha512@openssh.com',
        'curve25519-sha256', 'curve25519-sha256@libssh.org', 'ecdh-sha2-nistp521', 'ecdh-sha2-nistp384',
        'ecdh-sha2-nistp256', 'diffie-hellman-group18-sha512', 'diffie-hellman-group16-sha512')
    # AES-GCM first: not affected by Terrapin (CVE-2023-48795) when either side lacks strict KEX.
    Ciphers           = 'cipher', @('aes256-gcm@openssh.com', 'aes128-gcm@openssh.com', 'chacha20-poly1305@openssh.com',
        'aes256-ctr', 'aes192-ctr', 'aes128-ctr')
    MACs              = 'mac', @('hmac-sha2-512-etm@openssh.com', 'hmac-sha2-256-etm@openssh.com', 'umac-128-etm@openssh.com',
        'hmac-sha2-512', 'hmac-sha2-256')
    HostKeyAlgorithms = 'key-sig', @('ssh-ed25519', 'ecdsa-sha2-nistp521', 'ecdsa-sha2-nistp384', 'ecdsa-sha2-nistp256',
        'rsa-sha2-512', 'rsa-sha2-256')
}
$Script:AllowedHostKeyTypes = @('ssh-ed25519', 'ecdsa-sha2-nistp256', 'ecdsa-sha2-nistp384', 'ecdsa-sha2-nistp521', 'ssh-rsa')
$Script:GuidRx = '^[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}\z'

# Askpass helper. ssh/ssh-keygen call it to obtain the key passphrase.
# It answers ONLY passphrase prompts (never password, host-key or keyboard-interactive
# prompts) and reads the DPAPI blob itself, so the passphrase never appears in a
# command line, environment variable or file in clear text.
$Script:AskpassContent = @'
@echo off
setlocal DisableDelayedExpansion
set "SSM_PROMPT=%~1"
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoLogo -NoProfile -NonInteractive -Command "$p=[string]$env:SSM_PROMPT; if(-not ($p -like 'Enter passphrase*' -or $p -like 'Enter same passphrase*')){exit 1}; Add-Type -AssemblyName System.Security; $b=[IO.File]::ReadAllBytes($env:SSM_PASSFILE); $c=[Security.Cryptography.ProtectedData]::Unprotect($b,$null,'CurrentUser'); [Console]::Out.Write([Text.Encoding]::ASCII.GetString($c)+[char]10); [Array]::Clear($c,0,$c.Length)"
'@ -replace "`r?`n", "`r`n"

$Script:Notices = [System.Collections.Generic.List[string]]::new()
$Script:Events  = [System.Collections.Generic.List[string]]::new()   # dashboard runtime events, newest $Script:MaxEvents kept
$Script:MaxEvents = 5
$Script:ScriptDir = $PSScriptRoot
$Script:LinkRefusal = 'is a link or junction. Refusing to run (a link can redirect your key files). Replace it with a normal folder or file.'
$Script:Flash   = $null   # short-lived feedback line under the footer: @{ Text; Until }

# --- Generic helpers ---
function ConvertTo-QuotedArg {
    # Windows CRT argument quoting (CommandLineToArgvW rules).
    param([string]$Value)
    if ($Value.Length -gt 0 -and $Value -notmatch '[\s"]') { return $Value }
    $sb = [System.Text.StringBuilder]::new()
    [void]$sb.Append('"')
    $bs = 0
    foreach ($c in $Value.ToCharArray()) {
        if ($c -eq '\') { $bs++; continue }
        if ($c -eq '"') { [void]$sb.Append([char]'\', $bs * 2 + 1).Append('"'); $bs = 0; continue }
        if ($bs) { [void]$sb.Append([char]'\', $bs) }
        [void]$sb.Append($c); $bs = 0
    }
    if ($bs) { [void]$sb.Append([char]'\', $bs * 2) }
    $sb.Append('"').ToString()
}

function Join-ArgLine { param([string[]]$Arguments) ($Arguments | ForEach-Object { ConvertTo-QuotedArg $_ }) -join ' ' }

function Get-AskpassEnv {
    @{ SSH_ASKPASS = $Script:Paths.Askpass; SSH_ASKPASS_REQUIRE = 'force'; DISPLAY = 'none'; SSM_PASSFILE = $Script:Paths.Pass }
}

function Start-NativeProcess {
    # All streams redirected, no agent socket. Also runs inside worker runspaces.
    param([string]$Exe, [string]$ArgLine, [hashtable]$Environment)
    $psi = [Diagnostics.ProcessStartInfo]::new($Exe, $ArgLine)
    $psi.UseShellExecute = $false; $psi.CreateNoWindow = $true
    $psi.RedirectStandardInput = $true; $psi.RedirectStandardOutput = $true; $psi.RedirectStandardError = $true
    [void]$psi.EnvironmentVariables.Remove('SSH_AUTH_SOCK')
    # $null value = remove the variable from the child's environment.
    foreach ($k in $Environment.Keys) {
        if ($null -eq $Environment[$k]) { [void]$psi.EnvironmentVariables.Remove($k) } else { $psi.EnvironmentVariables[$k] = [string]$Environment[$k] }
    }
    [Diagnostics.Process]::Start($psi)
}

function Invoke-Native {
    # Runs a native exe with stdin closed (so nothing can ever prompt on the console).
    param([string]$Exe, [string[]]$Arguments, [hashtable]$Environment = @{}, [int]$TimeoutMs = 30000)
    $p = Start-NativeProcess $Exe (Join-ArgLine $Arguments) $Environment
    try {
        $p.StandardInput.Close()
        $o = $p.StandardOutput.ReadToEndAsync()
        $e = $p.StandardError.ReadToEndAsync()
        if (-not $p.WaitForExit($TimeoutMs)) { try { $p.Kill() } catch {}; throw "$([IO.Path]::GetFileName($Exe)) did not answer within $([int]($TimeoutMs / 1000))s." }
        $p.WaitForExit()
        [pscustomobject]@{ Exit = $p.ExitCode; Out = $o.Result; Err = $e.Result }
    }
    finally { $p.Dispose() }
}

function Get-LastLine { param([string]$Text) $l = @($Text -split "`r?`n" | Where-Object { $_.Trim() }); if ($l.Count) { $l[-1].Trim() } else { '' } }

function Write-Utf8File { param([string]$Path, [string]$Text)
    # Per-process temp name and a short retry: the dashboard and a scheduled add-on run may touch the same file.
    # File.Replace swaps atomically (Move-Item -Force deletes first, so a reader could find no file) and keeps the target's DACL.
    $tmp = "$Path.$PID.tmp"
    [IO.File]::WriteAllText($tmp, $Text, [Text.UTF8Encoding]::new($false))
    for ($i = 1; ; $i++) {
        try { if ([IO.File]::Exists($Path)) { [IO.File]::Replace($tmp, $Path, [NullString]::Value) } else { [IO.File]::Move($tmp, $Path) }; return }
        catch { if ($i -ge 10) { Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue; throw }; Start-Sleep -Milliseconds 100 }
    }
}

function Add-DashboardEvent { param([string]$Text)
    $Script:Events.Add("$(Get-Date -Format 'yyyy-MM-dd HH:mm') $Text")
    while ($Script:Events.Count -gt $Script:MaxEvents) { $Script:Events.RemoveAt(0) }
}

function Read-Valid {
    # Re-asks until $Test accepts the trimmed input: a typo must not silently become the default or a cancel.
    # Enter returns $Default ('' = cancel).
    param([string]$Prompt, [scriptblock]$Test, [string]$Hint, [string]$Default = '')
    while ($true) {
        $a = ([string](Read-Host $Prompt)).Trim()
        if (-not $a) { return $Default }
        if (& $Test $a) { return $a }
        Write-Host "  $Hint" -ForegroundColor Yellow
    }
}

function Read-Choice { param([string]$Prompt, [string[]]$Allowed, [string]$Hint)
    Read-Valid $Prompt { $Allowed -contains $args[0] } "Invalid input. $Hint"
}

function Read-YesNo { param([string]$Question, [bool]$Default = $false)
    $a = Read-Valid "$Question $(if ($Default) { '[Y/n]' } else { '[y/N]' })" { $args[0] -match '^(y|yes|j|ja|n|no|nein)$' } 'Please answer y or n (Enter = default).'
    if ($a) { $a -match '^[yj]' } else { $Default }
}

function Write-Lines { param([string]$Color, [string[]]$Lines) foreach ($l in $Lines) { Write-Host "  $l" -ForegroundColor $Color } }

function Write-Title { param([string]$Text)
    Clear-Host
    Write-Host "`n  $Script:AppName - $Text" -ForegroundColor Cyan
    Write-Host ('  ' + ('=' * ([Math]::Min(76, $Text.Length + $Script:AppName.Length + 3)))) -ForegroundColor DarkCyan
    Write-Host ''
}

function Wait-Enter { param([string]$Text = 'Press Enter to continue') [void](Read-Host "  $Text") }

function Get-ConsoleWidth { try { [Math]::Max(60, [Console]::WindowWidth - 1) } catch { 120 } }

function Get-SteadySeconds {
    # Check times and ages must not follow the wall clock: a time sync, a restored VM snapshot or the end of
    # daylight saving time would hold every check or show wrong ages. The performance counter keeps counting
    # while the PC sleeps. Not [Environment]::TickCount: negative after 24.9 days of uptime.
    [Diagnostics.Stopwatch]::GetTimestamp() / [Diagnostics.Stopwatch]::Frequency
}

function Format-HostPort { param($Fw)
    # IPv6 in brackets, same syntax Split-HostPort accepts: "fe80::1:2222" would be ambiguous.
    if ([int]$Fw.Port -eq 22) { $Fw.Host } elseif ($Fw.Host -match ':') { "[$($Fw.Host)]:$($Fw.Port)" } else { "$($Fw.Host):$($Fw.Port)" }
}

function Get-StatusColor { param([string]$Status) switch ($Status) { 'FAIL' { 'Red' } 'WARN' { 'Yellow' } 'OK' { 'Green' } default { 'DarkGray' } } }

# --- Prerequisites, data folder, ACL ---
function Test-Prerequisites {
    if ($Host.Name -ne 'ConsoleHost') { throw 'Start this tool in Windows PowerShell or Windows Terminal (not PowerShell ISE or the VS Code PowerShell extension).' }
    foreach ($exe in @($Script:SshExe, $Script:KeygenExe, $Script:PsExe)) {
        if (-not (Test-Path -LiteralPath $exe -PathType Leaf)) {
            throw "Missing $exe. Install the Windows 'OpenSSH Client' optional feature (Settings > System > Optional features)."
        }
    }
    $v = Invoke-Native $Script:SshExe @('-V')
    $m = [regex]::Match(($v.Err + $v.Out), 'OpenSSH_(?:for_Windows_)?(\d+)\.(\d+)')
    if (-not $m.Success) { throw "Cannot read the OpenSSH version: $($v.Err.Trim()). Reinstall the Windows 'OpenSSH Client' optional feature." }
    $Script:SshVersion = [version]"$($m.Groups[1].Value).$($m.Groups[2].Value)"
    if ($Script:SshVersion -lt [version]'8.4') {
        throw "OpenSSH $Script:SshVersion is too old; 8.4 or newer is needed. Update Windows (Windows 11 includes a newer OpenSSH)."
    }
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    if (([Security.Principal.WindowsPrincipal]::new($id)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        $Script:Notices.Add('Tip: no need to run as administrator. A normal (ideally dedicated) Windows user is enough.')
    }
}

function Get-CurrentSid { [Security.Principal.WindowsIdentity]::GetCurrent().User }

function Get-ScriptWriteRisk {
    # Whoever can change the .ps1 files runs code as this user, with the firewall key. Folders made
    # directly under C:\ inherit Modify for Authenticated Users, so "C:\Tools" is not owner-only.
    # Returns a one-line warning, or $null.
    $trusted = @((Get-CurrentSid).Value, 'S-1-5-18', 'S-1-5-32-544', 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464')
    $mask = 0x500D0046   # write/append data, delete (child), change permissions, take ownership, generic write/all
    $paths = @($Script:ScriptDir) + @('SophosSshManager.ps1', 'SophosFleetExec.ps1' | ForEach-Object { Join-Path $Script:ScriptDir $_ } | Where-Object { Test-Path -LiteralPath $_ })
    $who = @(foreach ($p in $paths) {
        $acl = Get-Acl -LiteralPath $p
        $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value
        $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]) |
            Where-Object { $_.AccessControlType -eq 'Allow' -and -not ($_.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly) -and
                ([int]$_.FileSystemRights -band $mask) } |
            ForEach-Object { $_.IdentityReference.Value }
    })
    $bad = @($who | Where-Object { $trusted -notcontains $_ } | Select-Object -Unique | ForEach-Object {
        $sid = $_
        try { [Security.Principal.SecurityIdentifier]::new($sid).Translate([Security.Principal.NTAccount]).Value } catch { $sid } })
    if (-not $bad.Count) { return $null }
    "Others can edit the scripts ($($bad -join ', ')) and so run code as you with the firewall key. Move the folder $Script:ScriptDir to one only you can write, e.g. under $env:USERPROFILE."
}

function Set-OwnerOnlyAcl {
    # Replace the DACL: no inheritance from parent, only the current user, full control.
    param([string]$Path)
    $sid = Get-CurrentSid
    $isDir = Test-Path -LiteralPath $Path -PathType Container
    $new = { if ($isDir) { [System.Security.AccessControl.DirectorySecurity]::new() } else { [System.Security.AccessControl.FileSecurity]::new() } }
    $acl = & $new
    $acl.SetAccessRuleProtection($true, $false)
    $acl.AddAccessRule($(if ($isDir) { [System.Security.AccessControl.FileSystemAccessRule]::new($sid, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow') }
        else { [System.Security.AccessControl.FileSystemAccessRule]::new($sid, 'FullControl', 'Allow') }))
    # DACL first, owner second: the owner may always rewrite the DACL, but changing the owner needs
    # WRITE_OWNER, which e.g. ssh-keygen's own DACL on the private key does not grant. The new DACL does.
    # Only DACL and owner are written (Set-Acl would also try the SACL and needs SeSecurityPrivilege).
    $item = Get-Item -LiteralPath $Path -Force
    $ps51 = $item.PSObject.Methods.Name -contains 'SetAccessControl'
    $set = { param($a) if ($ps51) { $item.SetAccessControl($a) } else { [System.IO.FileSystemAclExtensions]::SetAccessControl($item, $a) } }
    & $set $acl
    $cur = if ($ps51) { $item.GetAccessControl('Owner') } else { [System.IO.FileSystemAclExtensions]::GetAccessControl($item, 'Owner') }
    if ($cur.GetOwner([Security.Principal.SecurityIdentifier]) -ne $sid) { $own = & $new; $own.SetOwner($sid); & $set $own }
}

function Test-OwnerOnlyAcl {
    # Root must be protected (no inheritance); children may inherit from the (protected) root.
    param([string]$Path, [bool]$RequireProtected = $false)
    $sid = (Get-CurrentSid).Value
    $acl = Get-Acl -LiteralPath $Path
    # BUILTIN\Administrators owns files created elevated; admins can take ownership anyway.
    if (@($sid, 'S-1-5-32-544') -notcontains $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value) { return $false }
    if ($RequireProtected -and -not $acl.AreAccessRulesProtected) { return $false }
    -not @($acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]) | Where-Object { $_.IdentityReference.Value -ne $sid }).Count
}

function Get-DirItems {
    # Own recursion: PS 5.1 Get-ChildItem -Recurse follows junctions, so the ACL repair could rewrite a foreign tree.
    param([string]$Dir)
    foreach ($i in @(Get-ChildItem -LiteralPath $Dir -Force)) {
        if ($i.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw "$($i.FullName) $Script:LinkRefusal" }
        $i
        if ($i.PSIsContainer) { Get-DirItems $i.FullName }
    }
}

function New-OwnerOnlyDir { param([string]$Dir)
    if (-not (Test-Path -LiteralPath $Dir)) { [void](New-Item -ItemType Directory -Path $Dir); Set-OwnerOnlyAcl $Dir }
}

function Initialize-OwnerOnlyDir {
    # Creates $Dir, or verifies (and repairs) that it and everything below is accessible by this user only.
    # Returns the number of repaired items.
    param([string]$Dir)
    New-OwnerOnlyDir $Dir
    if ((Get-Item -LiteralPath $Dir -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw "$Dir $Script:LinkRefusal" }
    $fixed = 0
    if (-not (Test-OwnerOnlyAcl $Dir $true)) { Set-OwnerOnlyAcl $Dir; $fixed++ }
    foreach ($i in @(Get-DirItems $Dir)) { if (-not (Test-OwnerOnlyAcl $i.FullName)) { Set-OwnerOnlyAcl $i.FullName; $fixed++ } }
    $fixed
}

function Initialize-DataDir {
    $fixed = Initialize-OwnerOnlyDir $Script:Paths.Root
    if ($fixed) { $Script:Notices.Add("Repaired too-open permissions on $fixed item(s) in the data folder; other accounts had access. Check who changed it: icacls ""$($Script:Paths.Root)""") }
    New-OwnerOnlyDir $Script:Paths.KeyDir

    # (Re)write the askpass helper if missing or modified.
    $current = if (Test-Path -LiteralPath $Script:Paths.Askpass) { [IO.File]::ReadAllText($Script:Paths.Askpass) } else { $null }
    if ($current -ne $Script:AskpassContent) {
        if ($null -ne $current) { $Script:Notices.Add('askpass.cmd was changed on disk and has been restored. Only your account (or an admin) can write there - check this PC for malware.') }
        [IO.File]::WriteAllText($Script:Paths.Askpass, $Script:AskpassContent, [Text.Encoding]::ASCII)
        Set-OwnerOnlyAcl $Script:Paths.Askpass
    }
    if (-not (Test-Path -LiteralPath $Script:Paths.KnownHosts)) {
        [IO.File]::WriteAllText($Script:Paths.KnownHosts, '', [Text.Encoding]::ASCII)
        Set-OwnerOnlyAcl $Script:Paths.KnownHosts
    }
}

function Get-SupportedAlgorithms {
    $Script:Algo = [ordered]@{}
    foreach ($opt in $Script:PrefAlgos.Keys) {
        $query, $pref = $Script:PrefAlgos[$opt]
        $have = @((Invoke-Native $Script:SshExe @('-Q', $query)).Out -split "`r?`n")
        $Script:Algo[$opt] = @($pref | Where-Object { $have -contains $_ }) -join ','
        # An empty list would drop the -o option and let ssh fall back to its defaults (hmac-sha1, umac-64).
        if (-not $Script:Algo[$opt]) { throw "This PC's OpenSSH is too old (no modern $opt). Update Windows." }
    }
}

# --- Key management ---
function Get-SshFingerprint { param([string]$Base64Blob)
    $sha = [Security.Cryptography.SHA256]::Create()
    try { 'SHA256:' + [Convert]::ToBase64String($sha.ComputeHash([Convert]::FromBase64String($Base64Blob))).TrimEnd('=') } finally { $sha.Dispose() }
}

function Read-SshString {
    # SSH wire string at $At: uint32 big-endian length + bytes. $null when out of bounds.
    param([byte[]]$B, [int]$At)
    if ($At + 4 -gt $B.Length) { return $null }
    $len = ([int]$B[$At] -shl 24) -bor ([int]$B[$At + 1] -shl 16) -bor ([int]$B[$At + 2] -shl 8) -bor [int]$B[$At + 3]
    if ($len -lt 0 -or $At + 4 + $len -gt $B.Length) { return $null }
    [Text.Encoding]::ASCII.GetString($B, $At + 4, $len)
}

function Get-PrivateKeyProtection {
    # Parses the openssh-key-v1 header and returns cipher + KDF. Proves the key is encrypted.
    param([string]$Path)
    $m = [regex]::Match([IO.File]::ReadAllText($Path), '-----BEGIN OPENSSH PRIVATE KEY-----([A-Za-z0-9+/=\s]+)-----END OPENSSH PRIVATE KEY-----')
    if (-not $m.Success) { return $null }
    $b = [Convert]::FromBase64String(($m.Groups[1].Value -replace '\s', ''))
    $magic = "openssh-key-v1`0"
    if ($b.Length -lt $magic.Length -or [Text.Encoding]::ASCII.GetString($b, 0, $magic.Length) -ne $magic) { return $null }
    $cipher = Read-SshString $b $magic.Length
    if ($null -eq $cipher) { return $null }
    [pscustomobject]@{ Cipher = $cipher; Kdf = Read-SshString $b ($magic.Length + 4 + $cipher.Length) }
}

function Test-KeyProtected { param([string]$Path)
    $p = Get-PrivateKeyProtection $Path
    $null -ne $p -and $p.Kdf -eq 'bcrypt' -and @('aes256-ctr', 'aes256-gcm@openssh.com', 'chacha20-poly1305@openssh.com') -contains $p.Cipher
}

function Test-KeyPresent { @($Script:Paths.Key, $Script:Paths.Pub, $Script:Paths.Pass | Where-Object { -not (Test-Path -LiteralPath $_) }).Count -eq 0 }

function Get-PublicKeyInfo {
    $line = ([IO.File]::ReadAllText($Script:Paths.Pub)).Trim()
    $parts = $line -split '\s+', 3
    $info = (Invoke-Native $Script:KeygenExe @('-l', '-f', $Script:Paths.Pub)).Out
    [pscustomobject]@{
        Line        = $line
        Type        = $parts[0]
        Blob        = $parts[1]
        Label       = "$([regex]::Match($info, '\((\w+)\)\s*$').Groups[1].Value)-$([regex]::Match($info, '^(\d+)').Groups[1].Value)"
        Fingerprint = Get-SshFingerprint $parts[1]
        Comment     = if ($parts.Count -gt 2) { $parts[2] } else { '' }
    }
}

function New-ManagerKey {
    foreach ($f in @($Script:Paths.Key, $Script:Paths.Pub, $Script:Paths.Pass)) { if (Test-Path -LiteralPath $f) { Remove-Item -LiteralPath $f -Force } }

    # 1) 256-bit random passphrase -> DPAPI (CurrentUser). No managed string is created.
    $rnd = [byte[]]::new(32)
    $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
    $chars = [char[]]::new(44)
    $plain = $null
    try {
        $rng.GetBytes($rnd)
        [void][Convert]::ToBase64CharArray($rnd, 0, 32, $chars, 0)
        $plain = [Text.Encoding]::ASCII.GetBytes($chars)
        [IO.File]::WriteAllBytes($Script:Paths.Pass, [Security.Cryptography.ProtectedData]::Protect($plain, $null, 'CurrentUser'))
        Set-OwnerOnlyAcl $Script:Paths.Pass
    }
    finally {
        [Array]::Clear($rnd, 0, $rnd.Length); [Array]::Clear($chars, 0, $chars.Length)
        if ($plain) { [Array]::Clear($plain, 0, $plain.Length) }
        $rng.Dispose()
    }

    # 2) ssh-keygen pulls the passphrase through the askpass helper (never via -N on the command line).
    $comment = "sophos-ssh-manager@$($env:COMPUTERNAME) $(Get-Date -Format yyyy-MM-dd)"
    $kgArgs = @('-q') + $Script:KeySpec.Args + @('-a', [string]$Script:KdfRounds, '-C', $comment, '-f', $Script:Paths.Key)
    $r = Invoke-Native $Script:KeygenExe $kgArgs (Get-AskpassEnv) 60000
    if ($r.Exit -ne 0 -or -not (Test-Path -LiteralPath $Script:Paths.Key)) { throw "Key creation failed: $($r.Err.Trim()). Check that the data folder is writable, then start again." }

    # 3) Prove the key on disk is encrypted; never keep an unencrypted key.
    if (-not (Test-KeyProtected $Script:Paths.Key)) {
        Remove-Item -LiteralPath $Script:Paths.Key, $Script:Paths.Pub -Force -ErrorAction SilentlyContinue
        throw 'New key was not encrypted as expected and was deleted. Start again; if it repeats, reinstall the Windows OpenSSH Client.'
    }
    Set-OwnerOnlyAcl $Script:Paths.Key
    Set-OwnerOnlyAcl $Script:Paths.Pub
    $Script:KeyInfo = Get-PublicKeyInfo
}

function Test-KeyHealth {
    # Startup self-test: key encrypted, DPAPI unlock works, private matches public.
    $recover = "If you did not change it: delete the folder $(Split-Path $Script:Paths.Key), start the tool again to create a new key, then put the new public key on every firewall."
    if (-not (Test-KeyProtected $Script:Paths.Key)) { throw "Private key $($Script:Paths.Key) is not encrypted (tampered?). Refusing to run. $recover" }
    $r = Invoke-Native $Script:KeygenExe @('-y', '-f', $Script:Paths.Key) (Get-AskpassEnv) 30000
    if ($r.Exit -ne 0) { throw "Cannot unlock the private key - it belongs to another Windows user or PC. Log on as that user, or delete the folder $(Split-Path $Script:Paths.Key) and start again (new key on every firewall). ssh-keygen: $($r.Err.Trim())" }
    $Script:KeyInfo = Get-PublicKeyInfo
    if (($r.Out.Trim() -split '\s+')[1] -ne $Script:KeyInfo.Blob) { throw "Public key file does not match the private key (tampered?). Refusing to run. $recover" }
}

# --- Firewall store and pinned host keys ---
function Test-UserInput { param([string]$User) $User -match '^[A-Za-z0-9_][A-Za-z0-9._-]{0,31}\z' }

function Test-HostInput {
    # Strict allow-list: IPv4, IPv6 (no scope id) or DNS name. Blocks option injection ("-oProxyCommand=...").
    param([string]$HostName)
    if ([string]::IsNullOrWhiteSpace($HostName) -or $HostName.StartsWith('-')) { return $false }
    $ip = $null
    # \z, not $: $ also matches before a trailing newline.
    # Leading zeros refused: Windows reads "010.0.0.1" as octal, i.e. 8.0.0.1.
    if ($HostName -match '^\d{1,3}(\.\d{1,3}){3}\z') { return ($HostName -notmatch '(^|\.)0\d' -and [Net.IPAddress]::TryParse($HostName, [ref]$ip)) }
    if ($HostName -match ':') { return ($HostName -match '^[0-9a-fA-F:.]+\z' -and [Net.IPAddress]::TryParse($HostName, [ref]$ip)) }
    if ($HostName -match '^[\d.]+\z') { return $false }   # reject "10.1" style shorthand
    $HostName -match '^(?=.{1,253}\z)[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*\.?\z'
}

function Test-NewHostInput {
    # Stricter than Test-HostInput, for new entries only: an existing firewalls.json entry must keep loading.
    # Refuses addresses that are not one firewall (0.0.0.0 and :: reach the local machine on some systems)
    # and names the resolver reads as IPv4 (inet_aton: 0x7f000001 = 127.0.0.1), which skip the octal rule.
    param([string]$HostName)
    if (-not (Test-HostInput $HostName)) { return $false }
    if ($HostName -match ':' -or $HostName -match '^\d{1,3}(\.\d{1,3}){3}\z') {
        $ip = [Net.IPAddress]::Parse($HostName)
        if ($ip.IsIPv4MappedToIPv6) { $ip = $ip.MapToIPv4() }
        if ($ip.AddressFamily -eq [Net.Sockets.AddressFamily]::InterNetworkV6) { return -not ($ip.Equals([Net.IPAddress]::IPv6Any) -or $ip.IsIPv6Multicast) }
        $b = $ip.GetAddressBytes()
        return -not ($ip.Equals([Net.IPAddress]::Any) -or $ip.Equals([Net.IPAddress]::Broadcast) -or ($b[0] -ge 224 -and $b[0] -le 239))
    }
    @($HostName.TrimEnd('.').Split('.') | Where-Object { $_ -notmatch '^(0[xX][0-9a-fA-F]*|[0-9]+)\z' }).Count -gt 0
}

function Get-CanonicalHost { param([string]$HostName)
    # One spelling per IPv6 address (2001:0db8:0::1 = 2001:db8::1), so the duplicate check and known_hosts agree.
    # Only for hosts Test-HostInput accepts: TryParse also takes forms the allow-list refuses.
    $h = $HostName.ToLowerInvariant().TrimEnd('.')
    $ip = $null
    if ($h -match ':' -and (Test-HostInput $h) -and [Net.IPAddress]::TryParse($h, [ref]$ip) -and $ip.AddressFamily -eq [Net.Sockets.AddressFamily]::InterNetworkV6) { $h = $ip.ToString() }
    $h
}

function Split-HostPort { param([string]$Text)
    # Returns host (Get-CanonicalHost) and port.
    $t = $Text.Trim()
    $h, $p = if ($t -match '^\[([0-9a-fA-F:.]+)\](?::(\d{1,5}))?\z' -or $t -match '^([^:]+):(\d{1,5})\z') { $Matches[1], $(if ($Matches[2]) { [int]$Matches[2] } else { 22 }) } else { $t, 22 }
    (Get-CanonicalHost $h), $p
}

function Get-Firewalls {
    if (-not (Test-Path -LiteralPath $Script:Paths.Firewalls)) { return @() }
    $raw = [IO.File]::ReadAllText($Script:Paths.Firewalls)
    if ([string]::IsNullOrWhiteSpace($raw)) { return @() }
    $list = @(ConvertFrom-Json $raw | ForEach-Object { $_ })   # PS 5.1 emits a JSON array as one object; unroll it
    foreach ($fw in $list) {                                     # optional fields may be missing (hand-edited file)
        foreach ($f in @('HaRole', 'HaNode', 'HaSeen')) { if (-not $fw.PSObject.Properties[$f]) { $fw | Add-Member -NotePropertyName $f -NotePropertyValue $null } }
        if (-not $fw.PSObject.Properties['HostKeys'] -or $null -eq $fw.HostKeys) { $fw | Add-Member -NotePropertyName HostKeys -NotePropertyValue @() -Force }
        # Re-validate on load: a hand-edited host with a newline would write extra known_hosts lines.
        # Throw instead of skipping, because the next save would silently delete the entry.
        $port = 0
        $ok = (Test-HostInput ([string]$fw.Host)) -and (Test-UserInput ([string]$fw.User)) -and
            [int]::TryParse([string]$fw.Port, [ref]$port) -and $port -ge 1 -and $port -le 65535 -and ([string]$fw.Id -match $Script:GuidRx)
        if (-not $ok) { throw "$($Script:Paths.Firewalls): entry '$([string]$fw.Name -replace '[^\w .\-()]', '')' has an invalid Host, User, Port or Id. Fix or remove it in that file." }
        if ($fw.HaNode -and [string]$fw.HaNode -notmatch '^[\w.\-]{1,32}\z') { $fw.HaNode = $null }
    }
    $list
}

function Save-Firewalls { param([object[]]$List)
    Write-Utf8File $Script:Paths.Firewalls $(if ($List.Count -eq 0) { '[]' } else { ConvertTo-Json -InputObject @($List) -Depth 5 })
}

function Save-FirewallObject { param($Fw) Save-Firewalls @(Get-Firewalls | ForEach-Object { if ($_.Id -eq $Fw.Id) { $Fw } else { $_ } }) }

function Get-KnownHostsPattern { param($Fw) if ([int]$Fw.Port -eq 22) { $Fw.Host } else { "[$($Fw.Host)]:$($Fw.Port)" } }

function Add-KnownHosts { param($Fw, [object[]]$Keys)
    $pattern = Get-KnownHostsPattern $Fw
    [IO.File]::AppendAllText($Script:Paths.KnownHosts, (($Keys | ForEach-Object { "$pattern $($_.Type) $($_.Blob)`n" }) -join ''), [Text.Encoding]::ASCII)
}

function Remove-KnownHosts { param($Fw)
    $pattern = Get-KnownHostsPattern $Fw
    $keep = @([IO.File]::ReadAllLines($Script:Paths.KnownHosts) | Where-Object { $_ -and (($_ -split '\s+')[0] -ne $pattern) })
    Write-Utf8File $Script:Paths.KnownHosts (($keep | ForEach-Object { "$_`n" }) -join '')
}

function New-PinnedKeyRecords { param([object[]]$Keys, [string]$Note)
    # Leading comma: keep a one-key list an array, so firewalls.json always stores HostKeys as a JSON array.
    , @($Keys | ForEach-Object { [pscustomobject]@{ Type = $_.Type; Fingerprint = $_.Fingerprint; Added = (Get-Date).ToString('s'); Note = $Note } })
}

function Test-FingerprintOutOfBand {
    # Optional check against a fingerprint read on the device itself (local console / other trusted path).
    # Keys read here come over the same network path an attacker would sit on. $false only on mismatch.
    # A malformed entry is a typo, not a MITM sign: it is asked again instead of raising the mismatch alarm.
    param([object[]]$Keys)
    $norm = { 'SHA256:' + ($args[0] -replace '^(?i)SHA256:', '').TrimEnd('=') }
    $fp = Read-Valid '  Fingerprint from the firewall (SHA256:...). Enter = skip (normal when adding over your LAN)' { (& $norm $args[0]) -cmatch '^SHA256:[A-Za-z0-9+/]{43}\z' } `
        'Not a SHA256 fingerprint (43 base64 characters after SHA256:). Try again or Enter to skip.'
    if (-not $fp) { return $true }
    $fp = & $norm $fp
    if (@($Keys | Where-Object { $_.Fingerprint -ceq $fp }).Count) { Write-Host '  Fingerprint matches.' -ForegroundColor Green; return $true }
    Write-Host '  Fingerprint does NOT match any presented key - possible man-in-the-middle. Not pinned.' -ForegroundColor Red
    $false
}

# --- HA info ---
function Test-HaPair { param($Fw)
    # "Standalone" alone is no proof of a cluster (a single box can report it too).
    [bool]($Fw.HaNode -or ($Fw.HaRole -and $Fw.HaRole -ne 'Standalone'))
}

function Format-Ha { param($Fw, [string]$State)
    if (-not $Fw.HaRole) { return '-' }
    $s = if ($State -and $State -ne 'Active') { $State } else { $Fw.HaRole }   # e.g. "Node2 Standalone"
    if ($Fw.HaNode) { "$($Fw.HaNode) $s" } else { $s }
}

function Resolve-CheckResult {
    # A changed host key on a known HA pair can be a failover to the other node: show WARN
    # with guidance instead of a red alarm, but never call it safe and never auto-trust.
    param([hashtable]$Res, $Fw)
    if ($Res.Ssh -ne 'KEY-CHG!' -or -not (Test-HaPair $Fw)) { return }
    $Res.Status = 'WARN'; $Res.Ssh = 'HA-Key?'
    $last = if ($Fw.HaNode) { "$($Fw.HaNode) / $($Fw.HaRole)" } else { $Fw.HaRole }
    $Res.Reason = "Host key differs - HA cluster (last seen $last): failover to the other node, or a man-in-the-middle. Check, then press [T]."
}

function Update-StandaloneWindow {
    # HA cluster running Standalone (peer missing): rescan every HaRescanSeconds and give it
    # HaGiveUpSeconds to re-form; then flag WARN and fall back to the normal interval.
    # Returns the seconds until the next full check. Mutates $Row (window) and $Res (status/reason).
    param($Row, [hashtable]$Res, [double]$Now)
    $loggedIn = @('Shell OK', 'Login OK') -contains $Res.Ssh
    if (-not ($loggedIn -and ($Res.HaState -eq 'Standalone' -or $Res.HaRole -eq 'Standalone'))) {
        if ($loggedIn -and $null -ne $Row.StandaloneSince) {
            Add-DashboardEvent "$($Row.Fw.Name): OK - HA peer back after $([int](($Now - $Row.StandaloneSince) / 60))m (cluster re-formed)."
            $Row.StandaloneSince = $null
        }
        return $SshIntervalSeconds
    }
    if ($null -eq $Row.StandaloneSince) { $Row.StandaloneSince = $Now }
    $age = $Now - $Row.StandaloneSince
    $ageM = [int][Math]::Floor($age / 60); $limM = [int]($HaGiveUpSeconds / 60)
    if ($age -lt $HaGiveUpSeconds) {
        $note = "HA peer missing - waiting up to ${limM}m for it to rejoin (${ageM}m so far)"
        $Res.Reason = if ($Res.Reason) { "$note; $($Res.Reason)" } else { $note }
        return $HaRescanSeconds
    }
    if ($Res.Status -ne 'FAIL') { $Res.Status = 'WARN' }
    $Res.Reason = "HA cluster Standalone for ${ageM}m - peer did not rejoin within ${limM}m, no redundancy. Check System services > High availability. $($Res.Reason)".TrimEnd()
    $SshIntervalSeconds
}

function Update-HaInfo {
    # Store HA role / node seen at login. A different node name on the same address = HA failover happened.
    param($Fw, [hashtable]$Res)
    $role = $Res.HaRole; $node = $Res.HaNode
    if (($Fw.HaRole -eq $role -or -not $role) -and ($Fw.HaNode -eq $node -or -not $node)) { return }
    if ($node -and $Fw.HaNode -and $Fw.HaNode -ne $node) {
        Add-DashboardEvent "$($Fw.Name): HA failover - now answered by $node (was $($Fw.HaNode))."
    }
    if ($role) { $Fw.HaRole = $role }
    if ($node) { $Fw.HaNode = $node }
    $Fw.HaSeen = (Get-Date).ToString('s')
    # Runs inside the dashboard loop: a locked or hand-broken firewalls.json must not end monitoring.
    try { Save-FirewallObject $Fw } catch { Add-DashboardEvent "$($Fw.Name): HA info not saved - $($_.Exception.Message)" }
}

# --- SSH command lines (one hardened base for every ssh call) ---
function Get-BaseSshArgs {
    param([string]$User, [int]$Port, [string]$KnownHostsFile, [string]$StrictMode)
    $a = @(
        '-F', 'none',                                   # ignore any user/system ssh_config
        # -o, not -l / -p: scp reads -l as bandwidth limit and wants -P for the port.
        '-o', "User=$User", '-o', "Port=$Port",
        '-o', 'IdentitiesOnly=yes', '-o', 'IdentityAgent=none', '-o', 'AddKeysToAgent=no',
        '-o', 'PasswordAuthentication=no', '-o', 'KbdInteractiveAuthentication=no',
        '-o', 'HostbasedAuthentication=no', '-o', 'GSSAPIAuthentication=no',
        # Quoted, forward slashes: ssh config syntax, paths may contain spaces.
        '-o', "StrictHostKeyChecking=$StrictMode", '-o', "UserKnownHostsFile=`"$($KnownHostsFile.Replace('\', '/'))`"",
        '-o', 'GlobalKnownHostsFile=none', '-o', 'CheckHostIP=no', '-o', 'UpdateHostKeys=no',
        '-o', 'VerifyHostKeyDNS=no', '-o', 'HashKnownHosts=no',
        '-o', 'ForwardAgent=no', '-o', 'ForwardX11=no', '-o', 'ClearAllForwardings=yes', '-o', 'Tunnel=no',
        '-o', 'PermitLocalCommand=no', '-o', 'ControlMaster=no', '-o', 'ControlPath=none',
        '-o', 'ProxyCommand=none', '-o', 'ProxyJump=none',
        '-o', "ConnectTimeout=$TimeoutSeconds", '-o', 'ConnectionAttempts=1',
        '-o', 'ServerAliveInterval=5', '-o', 'ServerAliveCountMax=3', '-o', 'LogLevel=ERROR'
    )
    foreach ($k in $Script:Algo.Keys) { $a += '-o', "$k=$($Script:Algo[$k])" }
    $a
}

function Get-KeyLoginArgs { param($Fw)
    (Get-BaseSshArgs $Fw.User ([int]$Fw.Port) $Script:Paths.KnownHosts 'yes') + @(
        '-i', $Script:Paths.Key,
        '-o', 'BatchMode=no',                           # must be 'no' so askpass may unlock the key
        '-o', 'PubkeyAuthentication=yes', '-o', 'PreferredAuthentications=publickey',
        '-o', "PubkeyAcceptedAlgorithms=$Script:PubkeySigAlgs"
    )
}

function Get-SshArgLine { param($Fw)
    Join-ArgLine ((Get-KeyLoginArgs $Fw) + @('-o', 'RequestTTY=force', '-o', 'EscapeChar=none', '--', $Fw.Host))
}

function Get-ScpDownloadArgLine {
    # SFTP mode (scp default since OpenSSH 9.0): the remote path is never parsed by a shell on the firewall.
    # -S: scp would otherwise start whichever ssh.exe it finds. No -q: it would also hide ssh's errors.
    param($Fw, [string]$RemotePath, [string]$LocalPath)
    $h = if ([string]$Fw.Host -match ':') { "[$($Fw.Host)]" } else { [string]$Fw.Host }
    Join-ArgLine ((Get-KeyLoginArgs $Fw) + @('-S', $Script:SshExe, '--', "${h}:$RemotePath", $LocalPath))
}

function Get-HostKeys {
    # Fetch the host key the firewall presents, for TOFU pinning after admin confirmation.
    # Uses ssh itself (same algorithms as the checks) with EVERY auth method disabled, so no
    # credential is offered. The key lands in a scratch known_hosts which is parsed and deleted.
    # (ssh-keyscan is not used: the Windows 9.5 build offers a KEX it cannot complete.)
    param($Fw)
    $scan = Join-Path $Script:Paths.Root 'known_hosts.scan'
    [IO.File]::WriteAllText($scan, '', [Text.Encoding]::ASCII)
    try {
        $a = (Get-BaseSshArgs $Fw.User ([int]$Fw.Port) $scan 'accept-new') + @('-o', 'BatchMode=yes', '-o', 'PubkeyAuthentication=no', '-T', '--', $Fw.Host, 'exit')
        $r = Invoke-Native $Script:SshExe $a @{} (($TimeoutSeconds + 10) * 1000)
        $keys = @(foreach ($line in [IO.File]::ReadAllLines($scan)) {
            if ($line -notmatch '^\S+\s+(\S+)\s+([A-Za-z0-9+/]+={0,2})\s*$') { continue }
            $type = $Matches[1]; $b64 = $Matches[2]
            if ($Script:AllowedHostKeyTypes -notcontains $type) { continue }
            try { $blob = [Convert]::FromBase64String($b64) } catch { continue }
            if ((Read-SshString $blob 0) -cne $type) { continue }   # declared type must match the blob
            [pscustomobject]@{ Type = $type; Blob = $b64; Fingerprint = Get-SshFingerprint $b64 }
        })
        [pscustomobject]@{ Keys = $keys; Error = Get-LastLine $r.Err }
    }
    finally { Remove-Item -LiteralPath $scan -Force -ErrorAction SilentlyContinue }
}

# --- SSH session engine (both workers; New-WorkerPool copies these functions into every runspace) ---
$Script:WorkerFunctions = @('Start-NativeProcess', 'Get-LastLine', 'ConvertTo-Title', 'Read-MenuHeader', 'Open-SshSession', 'Send-SshLine',
    'Read-SshError', 'Wait-SshOutput', 'Enter-SshMenu', 'Enter-AdvancedShell', 'Exit-SshMenus', 'Read-SshExitError', 'Stop-SshSession')

function ConvertTo-Title { param([string]$V) $V.Substring(0, 1).ToUpperInvariant() + $V.Substring(1).ToLowerInvariant() }

function Read-MenuHeader {
    # Device identity from the main menu header (fields absent on some firmware). Sets only what matches.
    param([string]$Txt, [hashtable]$Into)
    $rx = @{
        HaNode   = 'HA node name\s*:\s*([\w.\-]{1,32})\s*$'
        HaState  = 'Current status\s*:\s*\w+\s*\((\w+)\)'
        Firmware = 'Sophos Firmware Version\s*:?\s*(SFOS [\w.\- ]{1,40}?)\s*$'
        Model    = 'Model(?:\s*:\s*|\s+)([\w\-]{1,32})\s*$'
        Serial   = 'Serial(?:\s*(?:Number|No\.?))?(?:\s*:\s*|\s+)([A-Za-z0-9\-]{4,40})\s*$'
        Hostname = 'Host\s*name(?:\s*:\s*|\s+)([\w.\-]{1,64})\s*$'
    }
    foreach ($k in $rx.Keys) { $m = [regex]::Match($Txt, "(?im)^\s*$($rx[$k])"); if ($m.Success) { $Into[$k] = $m.Groups[1].Value.Trim() } }
    if ($Into['HaState']) { $Into.HaState = ConvertTo-Title $Into.HaState }
}

function Open-SshSession {
    # $Live (optional, synchronized) mirrors the output for the add-on's live table.
    param([string]$SshExe, [string]$ArgLine, [hashtable]$SshEnv, [hashtable]$Pids, [int]$MaxText = 65536, [hashtable]$Live = $null)
    $p = Start-NativeProcess $SshExe $ArgLine $SshEnv
    $Pids[$p.Id] = $true
    $p.StandardInput.AutoFlush = $true
    $esc = [string][char]27
    @{ P = $p; Pids = $Pids; Live = $Live; MaxText = $MaxText; Text = ''; Pos = 0; Eof = $false; Cut = $false; LastRx = [DateTime]::UtcNow
        Dec = [Text.Encoding]::UTF8.GetDecoder(); Buf = [byte[]]::new(4096); Chars = [char[]]::new(8192); Task = $null
        Err = [Text.StringBuilder]::new(); ErrBuf = [char[]]::new(4096); ErrTask = $null; ErrEof = $false
        MenuRx = 'Select Menu Number\s*\[\s*\d+\s*-\s*\d+\s*\]\s*:'
        # ANSI sequences and every other control char except TAB/LF (incl. C1): firewall output must not drive
        # this console (OSC 52 would write the clipboard). Stripping ESC itself also covers chunk-split sequences.
        Ansi = [regex]($esc + '\[[0-9;?]*[ -/]*[@-~]|' + $esc + '[()][0-9A-Za-z]|' + $esc + '[=>]|[\x00-\x08\x0B-\x1F\x7F-\x9F]') }
}

function Send-SshLine { param($S, [string]$Line) $S.P.StandardInput.Write("$Line`r") }

function Read-SshError {
    # stderr is capped at 64 KB (a hostile server can send stderr data); past the cap ssh blocks on its full pipe and the step times out.
    param($S, [int]$WaitMs = 0)
    $until = [DateTime]::UtcNow.AddMilliseconds($WaitMs)
    while (-not $S.ErrEof -and $S.Err.Length -lt 65536) {
        if ($null -eq $S.ErrTask) { $S.ErrTask = $S.P.StandardError.ReadAsync($S.ErrBuf, 0, $S.ErrBuf.Length) }
        if (-not $S.ErrTask.Wait([int][Math]::Max(0, ($until - [DateTime]::UtcNow).TotalMilliseconds))) { return }
        $n = $S.ErrTask.Result; $S.ErrTask = $null
        if ($n -le 0) { $S.ErrEof = $true } else { [void]$S.Err.Append($S.ErrBuf, 0, $n) }
    }
}

function Wait-SshOutput {
    # Reads output until $Pattern matches after the last match, EOF, or timeout. Returns the match or $null.
    param($S, [string]$Pattern, [int]$Ms)
    $until = [DateTime]::UtcNow.AddMilliseconds($Ms)
    while ($true) {
        Read-SshError $S
        $m = [regex]::Match($S.Text.Substring($S.Pos), $Pattern)
        if ($m.Success) { $S.Pos += $m.Index + $m.Length; return $m }
        $left = ($until - [DateTime]::UtcNow).TotalMilliseconds
        if ($S.Eof -or $left -le 0) { return $null }
        if ($null -eq $S.Task) { $S.Task = $S.P.StandardOutput.BaseStream.ReadAsync($S.Buf, 0, $S.Buf.Length) }
        if (-not $S.Task.Wait([int][Math]::Min($left, 250))) { continue }
        $n = $S.Task.Result; $S.Task = $null
        if ($n -le 0) { $S.Eof = $true; continue }
        $c = $S.Dec.GetChars($S.Buf, 0, $n, $S.Chars, 0)
        $S.Text += $S.Ansi.Replace([string]::new($S.Chars, 0, $c), '')
        $S.LastRx = [DateTime]::UtcNow
        if ($null -ne $S.Live -and -not $S.Live.Frozen) { $S.Live.Text = $S.Text }
        if ($S.Text.Length -gt $S.MaxText) { $S.Eof = $true; $S.Cut = $true }   # flood protection
    }
}

function Enter-SshMenu {
    # Login -> Sophos main menu (tolerates a "press Enter" banner). Returns the menu text, $null if not reached.
    param($S, [int]$Ms)
    for ($i = 0; $i -lt 3; $i++) {
        $hit = Wait-SshOutput $S "($($S.MenuRx))|(?i)(press\s+\S*\s*enter)" ($Ms * 2)
        if (-not $hit) { break }
        if ($hit.Groups[1].Success) { return $S.Text.Substring(0, $S.Pos) }
        Send-SshLine $S ''
    }
    $null
}

function Enter-AdvancedShell {
    # Menu numbers are parsed, never guessed: on a changed menu a guess could land on factory reset & co.
    param($S, [string]$MainTxt, [int]$Ms)
    $dm = [regex]::Matches($MainTxt, '(\d+)\.\s*Device Management')
    if (-not $dm.Count) { return $false }
    $mark = $S.Pos
    Send-SshLine $S $dm[$dm.Count - 1].Groups[1].Value
    if (-not (Wait-SshOutput $S $S.MenuRx $Ms)) { return $false }
    $as = [regex]::Match($S.Text.Substring($mark, $S.Pos - $mark), '(\d+)\.\s*Advanced Shell')
    if (-not $as.Success) { return $false }
    Send-SshLine $S $as.Groups[1].Value
    [bool](Wait-SshOutput $S '[#$]\s*$' $Ms)
}

function Exit-SshMenus {
    # Leave cleanly: 'exit' leaves the shell / console, each '0' goes one menu level up (the last one quits).
    param($S, [int]$MenuLevels)
    try {
        Send-SshLine $S 'exit'
        for ($i = 0; $i -lt $MenuLevels; $i++) { [void](Wait-SshOutput $S $S.MenuRx 2000); Send-SshLine $S '0' }
        [void]$S.P.WaitForExit(2000)
    } catch {}
}

function Read-SshExitError { param($S)
    if (-not $S.P.HasExited) { try { $S.P.Kill() } catch {} }
    Read-SshError $S 2000
    $S.Err.ToString()
}

function Stop-SshSession { param($S)
    if (-not $S.P.HasExited) { try { $S.P.Kill() } catch {} }
    [void]$S.Pids.Remove($S.P.Id)
    $S.P.Dispose()
}

# --- Check worker (runs inside a runspace) ---
$Script:CheckScript = {
    param([string]$HostName, [int]$Port, [string]$Mode, [string]$SshExe, [string]$SshArgLine,
        [hashtable]$SshEnv, [int]$TimeoutSec, [hashtable]$Pids)
    Set-StrictMode -Version 2.0
    $ErrorActionPreference = 'Stop'
    $r = @{ Status = 'FAIL'; Ssh = '-'; Reason = ''; Uptime = ''; LatencyMs = $null
        HaRole = $null; HaNode = $null; HaState = $null; Firmware = $null; Model = $null }

    # HA role. Seeing it means the device is HA-aware: after a failover the other node
    # answers with ITS host key, so a key change is expected there and not an attack.
    # Sources (SFOS 23 verified):
    #   main menu header:  "HA node name: Node1" / "Current status: Primary (Active) from ..."
    #   advanced shell:    "fw01_SFOS 23.0.0 GA-Build371 HA-Primary#"
    function Get-HaRole([string]$txt) {
        $role = '(Primary|Auxiliary|Standalone|Fault\w*)\b'
        $m = [regex]::Match($txt, "(?im)^\s*Current status:\s*$role")
        if (-not $m.Success) { $m = [regex]::Match((Get-LastLine $txt), "(?i)\b$role\s*[#$>]?\s*$") }
        if (-not $m.Success) { $m = [regex]::Match($txt, "(?i)\bHA[\s_-]*(?:Mode|Status|Role)?[\s:_-]*$role") }
        if ($m.Success) { ConvertTo-Title $m.Groups[1].Value }
    }

    function Get-SshFailure([string]$err, [int]$port) {
        $keyChanged = 'HOST KEY CHANGED - possible man-in-the-middle, or firewall replaced/reset. Press [T] to review; do not accept without checking.'
        switch -Regex ($err) {
            'REMOTE HOST IDENTIFICATION HAS CHANGED|host key for .* has changed'
                { return 'KEY-CHG!', $keyChanged }
            'No \S+ host key is known|host key is not known'
                { return 'Unpinned', 'Host key not pinned yet. Press [T] to review and pin it.' }
            'Host key verification failed'
                { return 'KEY-CHG!', $keyChanged }
            'Permission denied \(publickey'
                { return 'Denied', "Key login denied - public key missing under 'Public key authentication for admin', auth not enabled, or wrong user." }
            'Too many authentication failures'
                { return 'Denied', 'Too many authentication failures - the firewall may block this IP for a while (Administration > Admin and user settings > Login security).' }
            'incorrect passphrase|invalid format|Load key .*: '
                { return 'LocalKey', 'Local private key could not be unlocked - run as the Windows user that created it.' }
            'UNPROTECTED PRIVATE KEY FILE|bad permissions'
                { return 'LocalKey', 'Local private key file permissions too open - restart the tool to repair them.' }
            'no matching (key exchange|host key type|cipher|MAC)'
                { return 'NoCipher', "No common SSH $($Matches[1]) - firewall firmware too old for modern SSH. Update the firmware." }
            'kex_exchange_identification|Connection closed by|Connection reset'
                { return 'Closed', 'SSH closed by firewall before login - IP blocked after failed logins (Login security), too many sessions, or source IP not allowed.' }
            'Connection timed out|Operation timed out'
                { return '-', "SSH timed out on TCP/$port although the port answered - firewall busy or SSH dropped on the way. Retry with [R]." }
            'Connection refused'
                { return '-', "TCP/$port refused - SSH not enabled on this interface/zone (Device access), or wrong port." }
            'Could not resolve hostname'
                { return '-', 'DNS lookup failed during SSH login (worked a moment before) - DNS server unstable? Retry with [R].' }
        }
        $line = Get-LastLine $err
        'Error', $(if ($line) { $line } else { 'SSH session ended unexpectedly (no error text).' })
    }

    # Internal (non-WAN) address? Then "unreachable" most often means the VPN is down.
    function Test-InternalIp([Net.IPAddress]$a) {
        if ($a.IsIPv4MappedToIPv6) { $a = $a.MapToIPv4() }
        $b = $a.GetAddressBytes()
        if ($a.AddressFamily -eq 'InterNetwork') {
            return ($b[0] -eq 10 -or ($b[0] -eq 172 -and $b[1] -ge 16 -and $b[1] -le 31) -or ($b[0] -eq 192 -and $b[1] -eq 168) -or
                ($b[0] -eq 100 -and $b[1] -ge 64 -and $b[1] -le 127) -or ($b[0] -eq 169 -and $b[1] -eq 254))
        }
        (($b[0] -band 0xFE) -eq 0xFC -or ($b[0] -eq 0xFE -and ($b[1] -band 0xC0) -eq 0x80))   # fc00::/7 ULA, fe80::/10
    }

    # ---- 1. DNS
    $ip = $null
    if ([Net.IPAddress]::TryParse($HostName, [ref]$ip)) { $addrs = @($ip) }
    else {
        try {
            $t = [Net.Dns]::GetHostAddressesAsync($HostName)
            if (-not $t.Wait($TimeoutSec * 1000)) { throw 'timeout' }
            $addrs = @($t.Result | Where-Object { $_.AddressFamily -in 'InterNetwork', 'InterNetworkV6' })
        } catch { $addrs = @() }
        if ($addrs.Count -eq 0) {
            $r.Reason = if ($HostName -notmatch '\.' -or $HostName -match '(?i)\.(local|lan|intern|internal|corp|home\.arpa|localdomain)$') {
                "DNS lookup failed for internal name '$HostName' - VPN disabled / internal DNS not reachable?"
            } else { "DNS lookup failed for '$HostName' - check FQDN / DNS server." }
            return $r
        }
    }
    $addrs = @($addrs | Select-Object -First 2)

    # ---- 2. TCP connect (no data sent)
    $noAnswer = "No answer on TCP/$Port - firewall offline, wrong IP/route, or SSH not allowed (Device access / Local service ACL exception)."
    $tcpReason = $null
    foreach ($a in $addrs) {
        $c = [Net.Sockets.TcpClient]::new($a.AddressFamily)
        $sw = [Diagnostics.Stopwatch]::StartNew()
        try {
            if ($c.ConnectAsync($a, $Port).Wait($TimeoutSec * 1000)) { $r.LatencyMs = [int]$sw.ElapsedMilliseconds; $tcpReason = $null; break }
            $tcpReason = $noAnswer
        }
        catch {
            $se = $_.Exception
            while ($se -and -not ($se -is [Net.Sockets.SocketException])) { $se = $se.InnerException }
            $code = if ($se) { [string]$se.SocketErrorCode } else { '' }
            $tcpReason = switch ($code) {
                'ConnectionRefused'  { "TCP/$Port refused - SSH not enabled on this interface/zone (Device access), or wrong port." }
                'HostUnreachable'    { 'Host unreachable - routing, VPN or a firewall rule between this PC and the firewall.' }
                'NetworkUnreachable' { 'Network unreachable - this PC has no route to it (VPN off?).' }
                'TimedOut'           { $noAnswer }
                default              { "TCP/$Port connect failed: $code" }
            }
        }
        finally { $c.Dispose() }
    }
    if ($tcpReason) {
        if ($tcpReason -notmatch 'refused' -and @($addrs | Where-Object { Test-InternalIp $_ }).Count) {
            $tcpReason = "Private address not reachable (VPN/tunnel down?) - " + ($tcpReason -replace '^[^-]+-\s*', '')
        }
        $r.Reason = $tcpReason; return $r
    }
    if ($Mode -eq 'probe') { $r.Status = 'UP'; return $r }

    # ---- 3. SSH key login, Sophos console menu, Advanced Shell, uptime
    $ms = $TimeoutSec * 1000
    $s = Open-SshSession $SshExe $SshArgLine $SshEnv $Pids
    try {
        $mainTxt = Enter-SshMenu $s $ms
        if ($null -eq $mainTxt) {
            if ($s.P.WaitForExit(3000) -or $s.Eof) { $r.Ssh, $r.Reason = Get-SshFailure (Read-SshExitError $s) $Port; return $r }
            $r.Status = 'WARN'; $r.Ssh = 'Login OK'
            $r.Reason = 'Logged in, but the Sophos main menu did not appear - user is not admin, or a firmware update changed the menu.'
            return $r
        }
        $r.Ssh = 'Login OK'
        $r.HaRole = Get-HaRole $mainTxt
        Read-MenuHeader $mainTxt $r
        if (-not (Enter-AdvancedShell $s $mainTxt $ms)) {
            $r.Status = 'WARN'; $r.Reason = 'Key login OK, but Advanced Shell not reached - user is not admin, or a firmware update changed the menu.'
            return $r
        }
        $r.Ssh = 'Shell OK'
        if (-not $r.HaRole) { $r.HaRole = Get-HaRole $s.Text.Substring(0, $s.Pos) }
        Send-SshLine $s 'uptime'
        $u = Wait-SshOutput $s '(?m)^[^\n]*\bup\b[^\n]*load averages?:\s*[\d.]+,?\s*[\d.]+,?\s*[\d.]+' $ms
        if ($u) {
            $line = $u.Value.Trim() -replace '\s+', ' '
            $um = [regex]::Match($line, '\bup\s+(.+?),\s*(?:\d+\s+users?,\s*)?load averages?:\s*(.+)$')
            $r.Uptime = if ($um.Success) { "up $($um.Groups[1].Value) | load $($um.Groups[2].Value -replace ',', '')" } else { $line }
            $r.Status = 'OK'
        }
        else { $r.Status = 'WARN'; $r.Reason = "Advanced Shell OK, but 'uptime' output not recognized (tool issue, the firewall is fine)." }
        Exit-SshMenus $s 2
        return $r
    }
    finally { Stop-SshSession $s }
}

# --- Job scheduling ---
$Script:State = @{}       # Id -> row state
$Script:Pids = [hashtable]::Synchronized(@{})
# Strict mode: a crashed check must still carry every field the scheduler reads.
$Script:CheckCrash = @{ Status = 'FAIL'; Ssh = 'Error'; Reason = ''; Uptime = ''; LatencyMs = $null
    HaRole = $null; HaNode = $null; HaState = $null; Firmware = $null; Model = $null }

# Worker scripts become functions in every runspace (the add-on adds its own). Passing the script text
# with AddScript on each start cost ~35 ms of the caller's time per check: ~0.5 s per dashboard round.
$Script:WorkerScripts = [ordered]@{ 'Invoke-CheckWorker' = $Script:CheckScript }

function New-WorkerPool {
    $iss = [Management.Automation.Runspaces.InitialSessionState]::CreateDefault()
    foreach ($n in $Script:WorkerFunctions) {
        $iss.Commands.Add([Management.Automation.Runspaces.SessionStateFunctionEntry]::new($n, (Get-Command $n -CommandType Function).Definition))
    }
    foreach ($n in $Script:WorkerScripts.Keys) {
        $iss.Commands.Add([Management.Automation.Runspaces.SessionStateFunctionEntry]::new($n, $Script:WorkerScripts[$n].ToString()))
    }
    $iss.Commands.Add([Management.Automation.Runspaces.SessionStateFunctionEntry]::new('Invoke-Worker',
        'param($Flag, [string]$Name, [hashtable]$Params) $Flag.Started = $true; & $Name @Params'))
    $pool = [RunspaceFactory]::CreateRunspacePool($iss)
    [void]$pool.SetMaxRunspaces($MaxParallel)
    $pool.Open()
    $pool
}

function Start-Worker { param($Pool, [string]$Worker, [hashtable]$Params)
    # $Worker: a name from $Script:WorkerScripts. Flag.Started turns true once a runspace picks the job up:
    # a job queued behind MaxParallel reports Running too. One wrapper call, because a second statement
    # (AddStatement) in a pool job never completes in PS 5.1.
    $flag = [hashtable]::Synchronized(@{ Started = $false })
    $ps = [PowerShell]::Create()
    $ps.RunspacePool = $Pool
    [void]$ps.AddCommand('Invoke-Worker').AddParameters(@{ Flag = $flag; Name = $Worker; Params = $Params })
    @{ PS = $ps; Handle = $ps.BeginInvoke(); Flag = $flag }
}

function Receive-Worker {
    # Result hashtable of a finished worker; a crash (or no result) becomes a copy of $OnCrash with the reason.
    param($Job, [hashtable]$OnCrash)
    try {
        $out = @($Job.PS.EndInvoke($Job.Handle))
        if ($out.Count) { return $out[-1].PSObject.BaseObject }
        $why = 'no result'
    }
    catch { $why = $_.Exception.Message }
    finally { $Job.PS.Dispose() }
    $res = $OnCrash.Clone(); $res.Reason = "Worker crashed: $why. Press [R] to retry; report it on GitHub if it repeats."; $res
}

function Get-CheckParams { param($Fw, [string]$Mode)
    @{ HostName = $Fw.Host; Port = [int]$Fw.Port; Mode = $Mode; SshExe = $Script:SshExe; SshArgLine = (Get-SshArgLine $Fw)
        SshEnv = (Get-AskpassEnv); TimeoutSec = $TimeoutSeconds; Pids = $Script:Pids }
}

function Invoke-Check { param($Fw, [string]$Mode) $p = Get-CheckParams $Fw $Mode; & $Script:CheckScript @p }

function New-RowState { param($Fw)
    # Next*, Last* and StandaloneSince are Get-SteadySeconds values.
    $now = Get-SteadySeconds
    @{ Fw = $Fw; Status = 'PENDING'; Ssh = '...'; Reason = 'Waiting for first check'; Uptime = ''; LatencyMs = $null; Firmware = $null; Model = $null
        HaState = $null; StandaloneSince = $null; LastSsh = $null; LastCheck = $null; LastOk = $null
        NextProbe = $now; NextSsh = $now; NetDown = $false; Job = $null; Index = 0 }
}

function Sync-State {
    $fws = @(Get-Firewalls)
    $ids = @($fws | ForEach-Object { $_.Id })
    foreach ($id in @($Script:State.Keys)) { if ($ids -notcontains $id) { $Script:State.Remove($id) } }
    foreach ($fw in $fws) { if ($Script:State.ContainsKey($fw.Id)) { $Script:State[$fw.Id].Fw = $fw } else { $Script:State[$fw.Id] = New-RowState $fw } }
}

function Start-Check { param($Row, [string]$Mode)
    $Row.Job = Start-Worker $Script:Pool 'Invoke-CheckWorker' (Get-CheckParams $Row.Fw $Mode)
    $Row.Job.Mode = $Mode
}

function Update-Checks {
    # Collects finished checks, starts due ones. Returns $true when a row changed.
    $now = Get-SteadySeconds
    $changed = $false
    # At most 2x MaxParallel in flight: the pool runs MaxParallel at once anyway (the rest keeps it fed),
    # and queuing every due firewall in one pass froze the screen for ~1 s at 200 firewalls.
    $slots = 2 * $MaxParallel - @($Script:State.Values | Where-Object { $_.Job -and -not $_.Job.Handle.IsCompleted }).Count
    foreach ($row in $Script:State.Values) {
        $job = $row.Job
        if ($job -and $job.Handle.IsCompleted) {
            $row.Job = $null; $changed = $true
            $res = Receive-Worker $job $Script:CheckCrash
            $row.LastCheck = $now
            $row.NextProbe = $now + $ProbeIntervalSeconds
            if ($job.Mode -eq 'probe') {
                if ($res.Status -ne 'UP') { $row.NetDown = $true; $row.Status = 'FAIL'; $row.Ssh = '-'; $row.Reason = $res.Reason; $row.LatencyMs = $null }
                else {
                    $row.LatencyMs = $res.LatencyMs
                    if ($row.NetDown) { $row.NetDown = $false; $row.NextSsh = $now }   # recovered -> verify login now
                }
            }
            else {
                Update-HaInfo $row.Fw $res
                if ($res.Firmware) { $row.Firmware = $res.Firmware; $row.Model = $res.Model }
                Resolve-CheckResult $res $row.Fw
                $row.HaState = $res.HaState
                $row.NextSsh = $now + (Update-StandaloneWindow $row $res $now)
                $row.Status = $res.Status; $row.Ssh = $res.Ssh; $row.Reason = $res.Reason; $row.LatencyMs = $res.LatencyMs
                if ($res.Uptime) { $row.Uptime = $res.Uptime }
                $row.LastSsh = $now; $row.NetDown = ($res.Status -eq 'FAIL' -and $res.Ssh -eq '-')
                if ($res.Status -eq 'OK') { $row.LastOk = $now }
            }
        }
        elseif ($job -and $job.Mode -eq 'full' -and $job.Flag.Started -and $row.Ssh -ne 'checking') {
            $row.Ssh = 'checking'; $changed = $true   # queued rows keep their last state until a worker is free
        }
        if (-not $row.Job -and $slots -gt 0) {
            $mode = if ($now -ge $row.NextSsh -and -not $row.NetDown) { 'full' } elseif ($now -ge $row.NextProbe) { 'probe' }
            if ($mode) { Start-Check $row $mode; $slots-- }
        }
    }
    $changed
}

function Stop-AllChecks {
    foreach ($row in $Script:State.Values) { if ($row.Job) { try { $row.Job.PS.Stop(); $row.Job.PS.Dispose() } catch {}; $row.Job = $null } }
    foreach ($id in @($Script:Pids.Keys)) {
        try { $proc = Get-Process -Id $id -ErrorAction Stop; if (@($Script:SshExe, $Script:ScpExe) -contains $proc.Path) { $proc.Kill() } } catch {}
    }
}

function Stop-OrphanSsh {
    # A window closed with X ends PowerShell without running its finally blocks, and Windows keeps the
    # child ssh.exe alive, so the session stays open on the firewall. At startup, end every ssh.exe that
    # uses this tool's key and whose parent is gone (or is a newer process that reused its PID).
    # scp.exe too: a fleet download keeps writing to the transfer folder after its window is gone.
    # No job object: that needs Add-Type/csc at every start.
    try {
        $n = 0
        foreach ($p in @(Get-CimInstance Win32_Process -Filter "Name = 'ssh.exe' OR Name = 'scp.exe'" -ErrorAction Stop)) {
            if (@($Script:SshExe, $Script:ScpExe) -notcontains $p.ExecutablePath -or
                ([string]$p.CommandLine).IndexOf($Script:Paths.Key, [StringComparison]::OrdinalIgnoreCase) -lt 0) { continue }
            $parent = Get-CimInstance Win32_Process -Filter "ProcessId = $([int]$p.ParentProcessId)" -ErrorAction SilentlyContinue
            if ($parent -and $parent.CreationDate -le $p.CreationDate) { continue }
            try { Stop-Process -Id $p.ProcessId -Force -ErrorAction Stop; $n++ } catch {}
        }
        if ($n) { $Script:Notices.Add("Ended $n leftover SSH session(s) from a window closed with X. Next time quit with Q, or S in the fleet command.") }
    } catch {}
}

# --- Dashboard rendering ---
function Format-Interval { param([int]$Seconds)
    if ($Seconds % 3600 -eq 0) { "$($Seconds / 3600)h" } elseif ($Seconds % 60 -eq 0) { "$($Seconds / 60)m" } else { "${Seconds}s" }
}

function Format-Age { param($When)
    if ($null -eq $When) { return 'never' }
    $s = [int]((Get-SteadySeconds) - $When)
    if ($s -lt 120) { "${s}s ago" } elseif ($s -lt 7200) { "$([int]($s / 60))m ago" } else { "$([int]($s / 3600))h ago" }
}

function Fit { param([string]$Text, [int]$Width)
    if ($Width -le 0) { return '' }
    if ($Text.Length -gt $Width) { return $Text.Substring(0, [Math]::Max(0, $Width - 1)) + '~' }
    $Text.PadRight($Width)
}

function Get-DashboardColumns {
    # NAME and HOST:PORT get 30 each, enough for most FQDNs. With both at 30, a 120-column window has no room
    # for DETAIL and the rows would wrap: there, first give back what no entry uses, then cut HOST:PORT before NAME.
    param([int]$Width, [object[]]$Firewalls)
    # '#' grows with the row count: a 3-digit number in a width of 3 runs into STATE ("200OK").
    $cw = [ordered]@{ '#' = [Math]::Max(3, ([string]$Firewalls.Count).Length + 1); STATE = 8; NAME = 30; 'HOST:PORT' = 30; SSH = 9; HA = 15; LAT = 7; CHECKED = 9 }
    $used = @{ NAME = 0; 'HOST:PORT' = 0 }
    foreach ($fw in $Firewalls) {
        $used.NAME = [Math]::Max($used.NAME, ([string]$fw.Name).Length + 1)
        $used['HOST:PORT'] = [Math]::Max($used['HOST:PORT'], (Format-HostPort $fw).Length + 1)
    }
    $short = $Script:MinDetailWidth + 1 + ($cw.Values | Measure-Object -Sum).Sum - $Width
    foreach ($floor in @(@{ NAME = [Math]::Max(18, $used.NAME); 'HOST:PORT' = [Math]::Max(18, $used['HOST:PORT']) }, @{ NAME = 18; 'HOST:PORT' = 18 })) {
        foreach ($k in 'HOST:PORT', 'NAME') {
            $cut = [Math]::Max(0, [Math]::Min($short, $cw[$k] - $floor[$k]))
            $cw[$k] -= $cut; $short -= $cut
        }
    }
    $cw
}

$Script:MinDetailWidth = 20
$Script:LastLines = 0
$Script:LastWidth = 0
$Script:Page = 0
$Script:PageCount = 1
function Show-Dashboard {
    $w = Get-ConsoleWidth
    $hgt = [Math]::Max(12, [Console]::WindowHeight - 1)
    if ($w -ne $Script:LastWidth) { Clear-Host; $Script:LastWidth = $w; $Script:LastLines = 0 }
    [Console]::SetCursorPosition(0, 0)

    $rank = @{ FAIL = 0; WARN = 1; PENDING = 2; OK = 3 }
    $rows = @($Script:State.Values | Sort-Object @{ e = { $rank[$_.Status] } }, @{ e = { $_.Fw.Name } })
    $cnt = @{ FAIL = 0; WARN = 0; PENDING = 0; OK = 0 }
    foreach ($r in $rows) { $cnt[$r.Status]++ }
    # Each line: list of (text, color) segments.
    $lines = [System.Collections.Generic.List[object]]::new()
    $add = { param([string]$t, [string]$c = 'Gray') $lines.Add(@(, @((Fit $t $w), $c))) }

    & $add " $Script:AppName $Script:AppVersion   $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')   Firewalls: $($rows.Count)   FAIL $($cnt.FAIL)  WARN $($cnt.WARN)  OK $($cnt.OK)" 'Cyan'
    & $add " Key: $($Script:KeyInfo.Label) $($Script:KeyInfo.Fingerprint)   Checks: TCP every $(Format-Interval $ProbeIntervalSeconds), SSH login every $(Format-Interval $SshIntervalSeconds)   OpenSSH $Script:SshVersion" 'DarkGray'
    & $add ('-' * $w) 'DarkGray'

    $cw = Get-DashboardColumns $w @($rows | ForEach-Object { $_.Fw })
    $detailW = [Math]::Max(10, $w - 1 - ($cw.Values | Measure-Object -Sum).Sum)
    & $add (' ' + (($cw.Keys | ForEach-Object { Fit $_ $cw[$_] }) -join '') + 'DETAIL / UPTIME') 'White'

    $flash = if ($Script:Flash -and (Get-SteadySeconds) -lt $Script:Flash.Until) { $Script:Flash.Text }
    $maxRows = [Math]::Max(1, $hgt - 7 - $Script:Notices.Count - $Script:Events.Count - [int][bool]$flash)
    # Numbers run over all pages, so [D] and [T] can pick a firewall that is not on the current page.
    for ($i = 0; $i -lt $rows.Count; $i++) { $rows[$i].Index = $i + 1 }
    $Script:PageCount = [int][Math]::Max(1, [Math]::Ceiling($rows.Count / $maxRows))
    $Script:Page = [Math]::Max(0, [Math]::Min($Script:Page, $Script:PageCount - 1))
    $first = $Script:Page * $maxRows
    foreach ($r in @($rows | Select-Object -Skip $first -First $maxRows)) {
        $i = $r.Index
        $color = Get-StatusColor $r.Status
        $lat = if ($null -ne $r.LatencyMs) { "$($r.LatencyMs)ms" } else { '-' }
        $detail = if ($r.Status -eq 'OK') { (@($r.Reason, $r.Uptime, $r.Firmware, "login $(Format-Age $r.LastSsh)") | Where-Object { $_ }) -join ' | ' }
            elseif ($r.Status -eq 'FAIL' -and $r.LastOk) { "$($r.Reason) (last OK $(Format-Age $r.LastOk))" } else { $r.Reason }
        # Note: ',' binds tighter than '+', so concatenations are wrapped in parentheses.
        $lines.Add(@(
            @((' ' + (Fit ([string]$i) $cw['#'])), 'Gray'),
            @((Fit $r.Status $cw.STATE), $color),
            @(((Fit $r.Fw.Name $cw.NAME) + (Fit (Format-HostPort $r.Fw) $cw['HOST:PORT'])), 'Gray'),
            @((Fit $r.Ssh $cw.SSH), $color),
            @((Fit (Format-Ha $r.Fw $r.HaState) $cw.HA), $(if ($null -ne $r.StandaloneSince) { 'Yellow' } else { 'Cyan' })),
            @(((Fit $lat $cw.LAT) + (Fit (Format-Age $r.LastCheck) $cw.CHECKED)), 'Gray'),
            @((Fit $detail $detailW), $(if ($r.Status -eq 'OK') { 'Gray' } else { $color }))
        ))
    }
    if ($rows.Count -eq 0) { & $add '   No firewalls yet. Press [A] to add one, [H] for the setup guide.' 'Yellow' }
    if ($Script:PageCount -gt 1) {
        $last = [Math]::Min($rows.Count, $first + $maxRows)
        & $add "   Page $($Script:Page + 1)/$($Script:PageCount)  (rows $($first + 1)-$last of $($rows.Count))   [PgDn] next  [PgUp] previous  [Home] first" 'Cyan'
    }

    & $add ('-' * $w) 'DarkGray'
    & $add ' [A] Add  [D] Remove  [R] Recheck all  [T] Trust host key  [K] Public key  [H] Guide  [X] Fleet cmd (exp.)  [Q] Quit' 'Cyan'
    if ($flash) { & $add " ! $flash" 'Green' }
    foreach ($n in @($Script:Notices) + @($Script:Events)) { & $add " ! $n" 'Yellow' }

    foreach ($l in $lines) { foreach ($s in $l) { Write-Host $s[0] -ForegroundColor $s[1] -NoNewline }; Write-Host '' }
    for ($k = $lines.Count; $k -lt $Script:LastLines; $k++) { Write-Host (' ' * $w) }
    $Script:LastLines = $lines.Count
}

# --- Interactive screens ---
function Show-PublicKey {
    Write-Title 'Public key for your firewalls'
    Write-Lines White 'Paste this ONE line into each firewall:', 'Administration > Device access > Public key authentication for admin > Authorized keys', ''
    Write-Host $Script:KeyInfo.Line -ForegroundColor Green
    Write-Lines Gray '', "Type        : $($Script:KeyInfo.Label)", "Fingerprint : $($Script:KeyInfo.Fingerprint)", "Comment     : $($Script:KeyInfo.Comment)", ''
    Write-Lines DarkGray 'This is the PUBLIC half only. The private key never leaves this machine and is',
        'stored encrypted (AES-256/bcrypt, passphrase sealed with Windows DPAPI).', ''
    if (Read-YesNo '  Copy public key to clipboard?' $true) { Set-Clipboard -Value $Script:KeyInfo.Line; Write-Host '  Copied.' -ForegroundColor Green }
    Wait-Enter
}

function Show-FirewallGuide {
    Write-Title 'Step 2 of 3: Prepare each firewall'
    Write-Lines White 'Do this in the web admin of every firewall (as the default "admin"):', ''
    Write-Lines Cyan 'A) Add the public key'
    Write-Lines Gray @(
        '   Administration > Device access > Public key authentication for admin'
        '   - Turn on "Enable authentication"'
        '   - Paste the key line under "Authorized keys", click +, then Apply'
        '')
    Write-Lines Cyan 'B) Allow SSH only from this PC'
    Write-Lines Gray @(
        '   Administration > Device access > Local service ACL exception rule > Add'
        '   - Rule name        : e.g. SSH-Manager'
        '   - Source zone      : zone this PC connects from (WAN, LAN or VPN)'
        '   - Source network   : IP host of this PC (FQDN/DDNS host if the IP changes)'
        '   - Destination host : firewall interface IP you connect to'
        '   - Services         : SSH          Action: Accept'
        '   This only adds access for this PC. It cannot lock you out.')
    Write-Lines Yellow '   Do NOT tick SSH for the whole WAN zone in the Device access matrix.', ''
    Write-Lines Gray 'Many firewalls: Sophos Central firewall groups can roll out key and rule.',
        'HA cluster: add the cluster address once. After a failover press [T] once.', ''
    Write-Lines DarkGray 'On the firewall the tool only logs in, runs "uptime" in the Advanced Shell',
        'and exits - unless you start the fleet command [X] yourself.', ''
    Wait-Enter
}

function Start-Onboarding {
    Write-Title 'How it works'
    Write-Lines Gray @(
        'This tool MONITORS your Sophos Firewalls over SSH. It never changes anything.'
        'For every firewall it checks:'
        '  1. Reachable on TCP/22?               (no login)'
        '  2. Host key same as the pinned one?   (detects man-in-the-middle)'
        '  3. Key login as admin works?          (public key on the firewall?)'
        '  4. Advanced Shell + uptime works?     (console really usable?)'
        'Problems are shown on top, with the most likely reason.'
        "Each full check is a normal admin login and shows in the firewall's admin log."
        ''
        'Your key is encrypted. Only this Windows user on this PC can use it.'
        "Details: SECURITY.md.   Data folder: $($Script:Paths.Root)"
        '')
    Wait-Enter

    if (-not (Test-KeyPresent)) {
        Write-Title 'Step 1 of 3: Generate the SSH key'
        Write-Lines White "Key: $($Script:KeySpec.Label), encrypted, unlocked only by this Windows user (DPAPI).", ''
        Wait-Enter 'Press Enter to generate the key'
        Write-Host '  Generating key ...' -ForegroundColor DarkGray
        New-ManagerKey
        $prot = Get-PrivateKeyProtection $Script:Paths.Key
        Write-Host "  Key created. Encryption verified ($($prot.Cipher), $($prot.Kdf)).`n" -ForegroundColor Green
        Wait-Enter
    }
    Show-PublicKey
    Show-FirewallGuide

    Write-Title 'Step 3 of 3: Add firewalls'
    Write-Lines Gray 'Add each firewall by internal IP, external IP or FQDN.',
        'Tip: add it the first time over your LAN, so nobody in between can fake it.', ''
    if (Read-YesNo '  Add a firewall now?' $true) { Add-FirewallInteractive }
}

function Write-HostKeys { param([object[]]$Keys, [string[]]$PinnedFps = $null)
    foreach ($k in $Keys) {
        if ($null -eq $PinnedFps) { Write-Host ("    {0,-22} {1}" -f $k.Type, $k.Fingerprint) -ForegroundColor White; continue }
        $new = $PinnedFps -notcontains $k.Fingerprint
        Write-Host ("    {0,-22} {1}  [{2}]" -f $k.Type, $k.Fingerprint, $(if ($new) { 'NEW' } else { 'already pinned' })) -ForegroundColor $(if ($new) { 'Yellow' } else { 'Green' })
    }
}

function Add-FirewallInteractive {
    Write-Title 'Add firewall'
    $in = Read-Valid '  IP or FQDN (optional :port, IPv6 as [addr]:port)' { $h, $p = Split-HostPort $args[0]; (Test-NewHostInput $h) -and $p -ge 1 -and $p -le 65535 } `
        'Invalid host or port. Allowed: IPv4, IPv6, DNS name; not 0.0.0.0, ::, broadcast, multicast or a name made only of numbers/hex. Try again or Enter to cancel.'
    if (-not $in) { return }
    $hostName, $port = Split-HostPort $in
    $fws = @(Get-Firewalls)
    # Canonical on both sides: entries saved before Get-CanonicalHost may hold another IPv6 spelling.
    $dup = @($fws | Where-Object { (Get-CanonicalHost ([string]$_.Host)) -eq $hostName -and [int]$_.Port -eq $port })
    if ($dup.Count) { Write-Host "  This firewall is already in the list as '$($dup[0].Name)'." -ForegroundColor Yellow; Wait-Enter; return }
    # Default only: IPv6 colons are dropped here, typed names are never altered silently.
    $defName = ($hostName -replace '[^\w .\-()]', '').Trim()
    $name = Read-Valid "  Display name [$hostName]" { $args[0] -notmatch '[^\w .\-()]' -and $args[0].Length -le 40 } `
        'Invalid name. Allowed: letters, digits, space . - _ ( ), max 40 characters.' $defName.Substring(0, [Math]::Min(40, $defName.Length))
    # Fixed: Sophos accepts "Public key authentication for admin" only for the default admin.
    $fw = [pscustomobject]@{ Id = [guid]::NewGuid().ToString(); Name = $name; Host = $hostName; Port = $port; User = 'admin'
        Added = (Get-Date).ToString('s'); HaRole = $null; HaNode = $null; HaSeen = $null; HostKeys = @() }

    Write-Host "`n  Checking connection ..." -ForegroundColor DarkGray
    $probe = Invoke-Check $fw 'probe'
    if ($probe.Status -ne 'UP') {
        Write-Host "  Not reachable: $($probe.Reason)" -ForegroundColor Red
        # DNS and routing failures are not an ACL problem: no ACL hint there.
        if ($probe.Reason -match '^(No answer|TCP/\d+ refused|Private address)') {
            Write-Lines Yellow 'The firewall must answer on SSH before its host key can be pinned. Check Device access /', 'Local service ACL exception (guide: [H]), then add it again.'
        }
        Wait-Enter; return
    }
    Write-Host "  TCP/$port reachable ($($probe.LatencyMs) ms)." -ForegroundColor Green

    $scan = Get-HostKeys $fw
    $keys = $scan.Keys
    if ($keys.Count -eq 0) {
        Write-Host '  Port is open, but no SSH host key could be read - not an SSH server, or the firewall closed the connection before SSH started (check the Local service ACL exception rule).' -ForegroundColor Red
        if ($scan.Error) { Write-Host "  ssh: $($scan.Error)" -ForegroundColor DarkGray }
        Wait-Enter; return
    }

    Write-Lines Yellow '', 'HOST KEY NOT YET TRUSTED (expected on first contact)',
        'This is the SSH equivalent of the expected certificate warning: there is nothing',
        'to compare against yet. The firewall presented these host keys:', ''
    Write-HostKeys $keys
    Write-Host ''
    $fps = @($keys | ForEach-Object { $_.Fingerprint })
    $same = @($fws | Where-Object { @($_.HostKeys | Where-Object { $fps -contains $_.Fingerprint }).Count })
    if ($same.Count) { Write-Host "  Matches already trusted firewall '$($same[0].Name)' ($($same[0].Host)) - same device, different address." -ForegroundColor Green }
    Write-Lines DarkGray 'Only accept if you trust the network path, or verified the fingerprint another way.',
        'After pinning, any change of this key is reported as HOST KEY CHANGED and refused.', ''
    if (-not (Test-FingerprintOutOfBand $keys)) { Wait-Enter; return }
    if (-not (Read-YesNo "  Trust and pin this host key for $hostName`?" $false)) { Write-Host '  Not added.'; Wait-Enter; return }

    $fw.HostKeys = New-PinnedKeyRecords $keys 'initial'
    Remove-KnownHosts $fw
    Add-KnownHosts $fw $keys
    Save-Firewalls ($fws + $fw)
    Write-Host '  Added and host key pinned.' -ForegroundColor Green

    Write-Host '  Testing key login + Advanced Shell ...' -ForegroundColor DarkGray
    $res = Invoke-Check $fw 'full'
    $color = Get-StatusColor $res.Status
    Write-Lines $color (@("Result: $($res.Status) / $($res.Ssh)", $res.Uptime, $res.Reason) | Where-Object { $_ })
    if ($res.Ssh -eq 'Denied') { Write-Host '  -> Add the public key on the firewall ([K] shows it). The dashboard will turn green once it works.' -ForegroundColor Yellow }
    if ($res.HaRole -or $res.HaNode) {
        Update-HaInfo $fw $res
        Write-Lines Cyan '', "HA cluster detected: $(Format-Ha $fw)$(if ($res.HaState) { " ($($res.HaState))" }).",
            'After a failover press [T] once to trust the second node.'
    }
    Wait-Enter
}

function Select-DashboardRow {
    # Lists every row by its dashboard number, all pages ($Format writes one), and asks for a number. $null = cancelled.
    param([string]$Title, [string]$Verb, [scriptblock]$Format)
    $rows = @($Script:State.Values | Where-Object { $_.Index -gt 0 } | Sort-Object { $_.Index })
    if ($rows.Count -eq 0) { return }
    Write-Title $Title
    foreach ($r in $rows) { & $Format $r }
    Write-Host ''
    $n = Read-Choice "  Number to $Verb (Enter = cancel)" @($rows | ForEach-Object { [string]$_.Index }) 'Enter a listed number, or Enter to cancel.'
    $rows | Where-Object { [string]$_.Index -eq $n } | Select-Object -First 1
}

function Approve-HostKeyInteractive {
    # Review a changed/unknown host key and pin it - never automatic, always admin decision.
    $row = Select-DashboardRow 'Review changed host key' 'review' {
        param($r)
        $flag = switch ($r.Ssh) { 'Unpinned' { '<- not pinned' } { $_ -in 'KEY-CHG!', 'HA-Key?' } { '<- host key changed' } default { '' } }
        Write-Host ("   {0,3}  {1,-20} {2,-24} HA: {3,-15} keys pinned: {4}  {5}" -f $r.Index, $r.Fw.Name, (Format-HostPort $r.Fw), (Format-Ha $r.Fw), @($r.Fw.HostKeys).Count, $flag) -ForegroundColor $(if ($flag) { 'Yellow' } else { 'Gray' })
    }
    if (-not $row) { return }
    $fw = $row.Fw

    Write-Host '  Reading the host key the firewall presents now ...' -ForegroundColor DarkGray
    $scan = Get-HostKeys $fw
    $keys = $scan.Keys
    if ($keys.Count -eq 0) { Write-Host "  Could not read a host key - firewall offline or SSH not allowed from this PC. $($scan.Error)" -ForegroundColor Red; Wait-Enter; return }

    $pinned = @($fw.HostKeys)
    $pinnedFps = @($pinned | ForEach-Object { $_.Fingerprint })
    Write-Host "`n  Pinned (trusted) host keys:" -ForegroundColor White
    foreach ($k in $pinned) {
        $note = if ($k.PSObject.Properties['Note'] -and $k.Note) { "  ($($k.Note), $($k.Added))" } else { '' }
        Write-Host ("    {0,-22} {1}{2}" -f $k.Type, $k.Fingerprint, $note)
    }
    Write-Host '  Presented now:' -ForegroundColor White
    Write-HostKeys $keys $pinnedFps
    $new = @($keys | Where-Object { $pinnedFps -notcontains $_.Fingerprint })
    if ($new.Count -eq 0) { Write-Host "`n  The presented key is already trusted. Nothing to do." -ForegroundColor Green; $row.NextSsh = Get-SteadySeconds; Wait-Enter; return }

    Write-Host ''
    $haPair = Test-HaPair $fw
    if ($haPair) {
        Write-Lines Cyan "This firewall was an HA cluster before (last: $(Format-Ha $fw), $($fw.HaSeen)).", 'After a failover the other node answers with its own host key.'
        Write-Lines Yellow 'A man-in-the-middle looks the same from here. Confirm the failover first:', 'web admin > System services > High availability (or Sophos Central).'
        Write-Lines Cyan 'If it really happened: [1] keeps the old key and adds this one.'
    }
    else {
        Write-Lines Red @(
            'WARNING: no HA cluster was ever seen on this firewall.'
            'An unexpected host key change can mean a man-in-the-middle attack. Legit causes:'
            'firmware re-install, factory reset, device replacement (RMA), or an HA pair not yet'
            'detected. Check on the firewall itself (or ask its admin) BEFORE accepting.')
    }
    Write-Lines Gray '', ' [1] Add as additional trusted key (HA pair: both nodes trusted)', ' [2] Replace all pinned keys (device replaced / reset)', ' [Enter] Cancel - keep refusing the new key (choose this if unsure)'
    $c = Read-Choice '  Choice' @('1', '2') 'Enter 1 or 2, or Enter to cancel.'
    if (-not $c) { return }
    if (-not (Test-FingerprintOutOfBand $new)) { Wait-Enter; return }
    if (-not (Read-YesNo "  Confirm: trust the NEW host key for '$($fw.Name)'?" $false)) { return }

    if ($c -eq '1') {
        Add-KnownHosts $fw $new
        $fw.HostKeys = $pinned + (New-PinnedKeyRecords $new $(if ($haPair) { 'HA node' } else { 'admin approved' }))
    }
    else {
        Remove-KnownHosts $fw
        Add-KnownHosts $fw $keys
        $fw.HostKeys = New-PinnedKeyRecords $keys 'replaced'
    }
    Save-FirewallObject $fw
    $row.NextSsh = Get-SteadySeconds; $row.NetDown = $false
    Write-Host "  Pinned. '$($fw.Name)' now trusts $(@($fw.HostKeys).Count) host key(s). Rechecking." -ForegroundColor Green
    Wait-Enter
}

function Remove-FirewallInteractive {
    $row = Select-DashboardRow 'Remove firewall' 'remove' { param($r) Write-Host ("   {0,3}  {1,-20} {2}" -f $r.Index, $r.Fw.Name, (Format-HostPort $r.Fw)) }
    if (-not $row -or -not (Read-YesNo "  Remove '$($row.Fw.Name)' and its pinned host key?" $false)) { return }
    Save-Firewalls @(Get-Firewalls | Where-Object { $_.Id -ne $row.Fw.Id })
    Remove-KnownHosts $row.Fw
    Write-Host '  Removed. If the firewall is no longer used, also delete the public key and ACL rule on it.' -ForegroundColor Green
    Wait-Enter
}

function Get-ExecBlockReason {
    # Fleet commands only go to firewalls whose last full check reached the Advanced Shell.
    # $R: dashboard row or check result. Returns $null when eligible, else why not.
    param([hashtable]$R)
    if ($R.Ssh -eq 'Shell OK' -and $R.Status -ne 'FAIL') { return $null }
    if ($R.Ssh -eq 'checking') { return 'check running - try again in a few seconds' }
    if ($R.Status -eq 'PENDING') { return 'not checked yet' }
    if ($R.Reason) { $R.Reason } else { 'Advanced Shell not reached' }
}

function Read-FleetSelection {
    # Items: @{ Fw; Blocked }. Blocked items are listed but cannot be selected.
    # Accepts "all" (all selectable) or numbers/ranges "1,3,5-7".
    param([object[]]$Items)
    $list = @($Items | Where-Object { -not $_.Blocked } | Sort-Object { $_.Fw.Name })
    $blocked = @($Items | Where-Object { $_.Blocked } | Sort-Object { $_.Fw.Name })
    for ($i = 0; $i -lt $list.Count; $i++) { Write-Host ("   {0,3}  {1,-20} {2}" -f ($i + 1), $list[$i].Fw.Name, (Format-HostPort $list[$i].Fw)) -ForegroundColor Green }
    if ($blocked.Count) {
        Write-Host "`n  Blocked - offline or error, not selectable ($($blocked.Count)):" -ForegroundColor Red
        foreach ($it in $blocked) { Write-Host ("     -  {0,-20} {1}  {2}" -f $it.Fw.Name, (Format-HostPort $it.Fw), $it.Blocked) -ForegroundColor DarkGray }
    }
    Write-Host ''
    if ($list.Count -eq 0) { Write-Host '  No firewall is eligible (all offline or with errors). Fix them on the dashboard first.' -ForegroundColor Yellow; return @() }
    while ($true) {
        $sel = ([string](Read-Host '  Select firewalls: all | 1,3,5-7 (Enter = cancel)')).Trim().ToLowerInvariant()
        if (-not $sel) { return @() }
        if ($sel -eq 'all') { return @($list | ForEach-Object { $_.Fw }) }
        $picked = @{}; $err = $null
        foreach ($part in @($sel -split '[,\s]+' | Where-Object { $_ })) {
            if ($part -notmatch '^(\d{1,6})(?:-(\d{1,6}))?$') { $err = "Invalid selection: $part"; break }
            $a = [int]$Matches[1]; $b = if ($Matches[2]) { [int]$Matches[2] } else { $a }
            if ($a -gt $b) { $a, $b = $b, $a }
            if ($a -lt 1 -or $b -gt $list.Count) { $err = "Out of range: $part (1-$($list.Count))"; break }
            $a..$b | ForEach-Object { $picked[$_] = $true }
        }
        if (-not $err) { return @($picked.Keys | Sort-Object | ForEach-Object { $list[$_ - 1].Fw }) }
        Write-Host "  $err. Try again or Enter to cancel." -ForegroundColor Yellow
    }
}

function Start-FleetExecInteractive {
    # EXPERIMENTAL. The dashboard itself stays monitor-only: commands run in a separate
    # window (SophosFleetExec.ps1), only after the admin selects targets and types RUN there.
    Write-Title 'Fleet command (EXPERIMENTAL)'
    $exec = Join-Path $PSScriptRoot 'SophosFleetExec.ps1'
    if (-not (Test-Path -LiteralPath $exec -PathType Leaf)) { Write-Host "  Not found: $exec. The fleet command needs SophosFleetExec.ps1 next to this script." -ForegroundColor Red; Wait-Enter; return }
    Write-Lines Yellow 'EXPERIMENTAL: opens a new window that runs ONE command of your choice on the',
        'selected firewalls. Commands run as admin and CAN change firewalls.', ''
    $items = @($Script:State.Values | ForEach-Object { @{ Fw = $_.Fw; Blocked = (Get-ExecBlockReason $_) } })
    if ($items.Count -eq 0) { Write-Host '  No firewalls yet. Press [A] on the dashboard to add one.'; Wait-Enter; return }
    $sel = @(Read-FleetSelection $items)
    if ($sel.Count -eq 0) { Write-Host '  Nothing selected - no window opened.'; Wait-Enter; return }
    $dry = Read-YesNo '  Open in dry-run mode first (no SSH session, nothing executed)?' $true
    # Same execution policy as this process: never loosen it for the child.
    $a = @('-NoLogo', '-NoProfile', '-ExecutionPolicy', [string](Get-ExecutionPolicy), '-File', $exec,
        '-DataPath', $Script:Paths.Root, '-MaxParallel', [string]$MaxParallel, '-TimeoutSeconds', [string]$TimeoutSeconds,
        '-FirewallIds', (@($sel | ForEach-Object { $_.Id }) -join ','))
    if ($dry) { $a += '-DryRun' }
    Start-Process -FilePath $Script:PsExe -ArgumentList (Join-ArgLine $a)
    Write-Host "  Opened in a new window for $($sel.Count) firewall(s)$(if ($dry) { ' - DRY-RUN mode' }). Switch to the new window." -ForegroundColor Green
    Wait-Enter
}

function Invoke-Screen { param([scriptblock]$Action)
    [Console]::CursorVisible = $true
    [Console]::TreatControlCAsInput = $false
    try { & $Action } catch { Write-Lines Red "Error: $($_.Exception.Message)", 'Nothing was changed on any firewall.'; Wait-Enter }
    finally {
        [Console]::TreatControlCAsInput = $true
        [Console]::CursorVisible = $false
        Clear-Host; $Script:LastLines = 0
        Sync-State
    }
}

# --- Session start (dashboard, fleet command, scheduled job) ---
function Lock-Dashboard {
    # One dashboard per data folder: a second one doubles every firewall login and races on firewalls.json.
    $sha = [Security.Cryptography.SHA256]::Create()
    try { $tag = -join @($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($Script:Paths.Root.ToLowerInvariant())) | Select-Object -First 8 | ForEach-Object { $_.ToString('x2') }) }
    finally { $sha.Dispose() }
    $Script:Mutex = [Threading.Mutex]::new($false, "Local\SophosSshManager-$tag")
    try { $owned = $Script:Mutex.WaitOne(0) } catch [Threading.AbandonedMutexException] { $owned = $true }   # previous window closed with X
    if (-not $owned) { throw 'The dashboard already runs for this data folder in another window. Use that window.' }
}

function Initialize-Session {
    # -Exclusive: dashboard only (single instance per data folder).
    param([switch]$Exclusive)
    Test-Prerequisites
    if ($Exclusive) { Lock-Dashboard }
    try { if ($risk = Get-ScriptWriteRisk) { $Script:Notices.Add($risk) } } catch {}   # e.g. network share without ACL access
    Initialize-DataDir
    Stop-OrphanSsh
    Get-SupportedAlgorithms
}

function Assert-ManagerKey { param([string]$Missing)
    if (-not (Test-KeyPresent)) { throw $Missing }
    Write-Host '  Verifying key ...' -ForegroundColor DarkGray
    Test-KeyHealth
}

# --- Main ---
# SophosFleetExec.ps1 dot-sources this file for its helpers: stop before the dashboard.
if ($MyInvocation.InvocationName -eq '.') { return }
Initialize-Session -Exclusive

# A non-RSA key (e.g. ECDSA placed by hand) cannot log in to Sophos Firewall: offer an RSA replacement.
if ((Test-KeyPresent) -and ($oldType = (Get-PublicKeyInfo).Type) -ne $Script:KeySpec.PubType) {
    Write-Host "`n  The existing key is '$oldType'. Sophos Firewall needs an RSA key; the new key must then be added to every firewall." -ForegroundColor Yellow
    if (-not (Read-YesNo '  Replace it with a new RSA 4096 key now (the old key is deleted)?' $true)) { throw 'An RSA key is required. Nothing changed.' }
    New-ManagerKey
    Write-Host '  New RSA key created. Add the new public key to every firewall and remove the old one.' -ForegroundColor Green
    Show-PublicKey
}
if (-not (Test-KeyPresent)) { Start-Onboarding }
Assert-ManagerKey 'No key available. Run the tool again to start onboarding.'

$Script:Pool = New-WorkerPool
Sync-State

$oldTitle = $Host.UI.RawUI.WindowTitle
try {
    $Host.UI.RawUI.WindowTitle = $Script:AppName
    [Console]::TreatControlCAsInput = $true
    [Console]::CursorVisible = $false
    Clear-Host
    $lastDraw = [double]::NegativeInfinity
    while ($true) {
        if ((Update-Checks) -or (Get-SteadySeconds) - $lastDraw -ge 1) { Show-Dashboard; $lastDraw = Get-SteadySeconds }
        while ([Console]::KeyAvailable) {
            $k = [Console]::ReadKey($true)
            if ($k.Key -eq 'C' -and ($k.Modifiers -band [ConsoleModifiers]::Control)) { return }
            switch ($k.Key) {
                'Q' { return }
                'A' { Invoke-Screen { Add-FirewallInteractive } }
                'D' { Invoke-Screen { Remove-FirewallInteractive } }
                'K' { Invoke-Screen { Show-PublicKey } }
                'T' { Invoke-Screen { Approve-HostKeyInteractive } }
                'H' { Invoke-Screen { Start-Onboarding } }
                'X' { Invoke-Screen { Start-FleetExecInteractive } }
                { $_ -in 'PageDown', 'RightArrow' } { $Script:Page = [Math]::Min($Script:Page + 1, $Script:PageCount - 1) }
                { $_ -in 'PageUp', 'LeftArrow' } { $Script:Page = [Math]::Max($Script:Page - 1, 0) }
                'Home' { $Script:Page = 0 }
                'R' {
                    foreach ($r in $Script:State.Values) { $r.NextSsh = Get-SteadySeconds; $r.NetDown = $false }
                    $Script:Flash = @{ Text = "Recheck started for $($Script:State.Count) firewall(s)."; Until = (Get-SteadySeconds) + 5 }
                }
            }
            $lastDraw = [double]::NegativeInfinity
        }
        Start-Sleep -Milliseconds 100
    }
}
finally {
    Stop-AllChecks
    $Script:Pool.Close(); $Script:Pool.Dispose()
    try { $Script:Mutex.ReleaseMutex() } catch {}; $Script:Mutex.Dispose()
    [Console]::TreatControlCAsInput = $false
    [Console]::CursorVisible = $true
    $Host.UI.RawUI.WindowTitle = $oldTitle
    Clear-Host
    Write-Host "$Script:AppName stopped."
}
