# Security

## Reporting a vulnerability

Do not open a public issue for security problems. Report them privately through GitHub: [Security > Report a vulnerability](https://github.com/sophos/Sophos-Firewall-SSH-Manager-Powershell/security/advisories/new). Include the script version (`$Script:AppVersion`), Windows and OpenSSH versions, and steps to reproduce.

You get a first answer within 7 days. Only the latest version on the default branch gets fixes.

Never attach real logs, `firewalls.json`, `known_hosts` or key files to issues or reports. They contain IP addresses, hostnames, serial numbers and user names.

## Security model

- **Key:** RSA 4096, SHA-2 signatures only (`rsa-sha2-512/256`), never SHA-1 `ssh-rsa`.
- **At rest:** the OpenSSH key is encrypted (AES-256-CTR, bcrypt KDF) with a random 256-bit passphrase. The passphrase exists only as a [DPAPI](https://learn.microsoft.com/dotnet/standard/security/how-to-use-data-protection) CurrentUser blob, never on a command line, in an environment variable or in clear text. A copy of the data folder is useless on another account or PC.
- **Startup checks:** key encrypted, DPAPI unlock works, private and public key match, otherwise the tool refuses to run. The data folder ACL is current user only, no inheritance; wider permissions are repaired with a warning; links and junctions inside are refused. If accounts other than you, SYSTEM, Administrators or TrustedInstaller can change the scripts or their folder, both tools warn and the add-on refuses to schedule jobs. One dashboard per data folder.
- **SSH:** OpenSSH by absolute path, `-F none`; no agent, forwarding, X11, tunnels, `ProxyCommand` or `LocalCommand`; publickey only; `StrictHostKeyChecking=yes`; modern KEX, ciphers and MACs only, PQ hybrid (mlkem/sntrup) when supported.
- **Host keys:** pinned in the tool's own `known_hosts`, never trusted automatically. First contact needs your approval (default No) and optionally a fingerprint read on the device. See [Host keys and HA](README.md#host-keys-and-ha).
- **Input and output:** host allow-list (IPv4, IPv6, DNS name) blocks option injection. A new firewall is also refused on `0.0.0.0`, `::`, broadcast, multicast and names the resolver would read as an IPv4 address (`0x7f000001`). Output is capped (64 KB per dashboard session, 1 MB per fleet command firewall), ANSI escapes and control characters are stripped. Menu numbers are read from the menu text, never guessed: an unknown menu is a WARN (dashboard) or FAILED (fleet command) and nothing more is sent.
- **Monitor-only dashboard:** `SophosSshManager.ps1` sends only menu navigation and `uptime`. Only the fleet command add-on sends user commands, and only after `RUN`.

Fleet command add-on (`SophosFleetExec.ps1`):

- Uses the dashboard's key, DPAPI unlock, pinned host keys and ssh options, loaded from `SophosSshManager.ps1`. It never pins or trusts a host key itself.
- Its window gets the same PowerShell execution policy as the dashboard, never a looser one. A scheduled task passes no policy and uses your own.
- Log folder and job files are owner-only, checked like the data folder.
- File download (`[4]`): only a plain file name in `/log` (allow-list, no paths, wildcards or shell characters, because the name goes into an Advanced Shell line). The Advanced Shell copies the file to `/tmp/ssm-xfer-<random>` (created with umask 077, then mode 640, group 0; refused if it would leave less than 512 MB free in `/tmp` or less than 20% of the firewall's memory available, because `/tmp` is in RAM), `scp.exe` fetches that copy by absolute path in SFTP mode, with the same hardened options and `-S` pointing to the absolute `ssh.exe`, and the copy is deleted again on every path. The download folder is owner-only like the logs; files arrive as `.part` and never overwrite an earlier download.
- A scheduled job file is validated again before it runs (mode, firewall Ids, ASCII command, critical confirmation, exact type of every field). It runs only from status Pending and only inside its time window, so a cancelled, finished or hand-started job sends nothing.

**Protects against:** stolen data folder or backups, other Windows users, MITM after first contact, a planted `ssh.exe` in `PATH`, a hostile `ssh_config`.

**Does not protect against:** malware running as the same Windows user. Run the tool under a dedicated non-admin local account and keep the scripts in a folder only you can write: whoever can edit the `.ps1` files runs code as you. On suspected compromise, [rotate the key](README.md#key-rotation).

## Known limitations

Accepted by design, not vulnerabilities:

- **Same-user malware.** The DPAPI blob has no extra entropy, so any process running as the same Windows user can decrypt it.
- **First contact is trust-on-first-use** unless you paste a fingerprint read on the device itself. A mismatch refuses to pin.
- **Window closed with `X`.** Windows does not end child processes, so running `ssh.exe` sessions stay logged in until the next start of the dashboard or the add-on ends them (or the firewall's idle timeout). Fleet command runs in progress at that moment get no log entry. A job object would avoid this, but needs compiled code at every start, which the tool avoids on purpose.
- **Critical-command check is an accident guard, not a boundary.** Device Console mode only flags reboot and shutdown, and the Advanced Shell rules do not catch every destructive command (for example `sed -i`, `tee` or `cp` into `/conf`, or a command hidden in a script, a variable or encoded text).
- **Add-on logs are unredacted.** They contain commands and firewall output.
- **The `/log` rule for downloads is the add-on's, not the firewall's.** The root shell can read any file, and SFOS serves any file the `admin` user can read over SCP/SFTP. This is no extra exposure: the same user reaches a root shell anyway.
- **A download leaves a temporary copy in `/tmp` for its duration.** It is readable by group 0 only, also while it is being copied. `/tmp` on SFOS is in RAM, so the copy uses firewall memory until it is deleted; it is refused if it would leave less than 20% of the memory available. If the clean-up fails (session and new login both lost), the result names the file to delete by hand.

## Scope

In scope: anything that weakens the security model above, for example:

- host key checks that can be bypassed or downgraded
- the private key, passphrase or DPAPI blob readable by other users
- the dashboard sending commands that change a firewall
- command injection through firewall names, hosts or firewall output

Out of scope: vulnerabilities in Sophos Firewall, Windows or OpenSSH themselves.
