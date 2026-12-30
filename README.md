Monitor-only PowerShell dashboard for Sophos Firewalls. One live row per firewall: reachability (DNS, TCP/22), SSH state (pinned host key, key login, Advanced Shell) and `uptime`. Problems sort to the top with their likely cause.

The dashboard never changes a firewall. A full check is: key login as `admin`, *Device Management > Advanced Shell*, `uptime`, exit. Only the optional [fleet command add-on](README-FleetExec.md) sends commands or downloads log files from `/log`.

## Requirements

- Windows PowerShell 5.1. No modules, installer, services or admin rights.
- Windows OpenSSH client 8.4 or later in `C:\Windows\System32\OpenSSH` (Windows 11 ships 9.5). Windows 10's OpenSSH 7.7 is too old (no `SSH_ASKPASS_REQUIRE`).

Tested with SFOS 23.0 (standalone virtual appliance and XGS HA cluster), Windows 11, OpenSSH 9.5p2, and up to 300 firewalls ([scale test](docs/scale.md)).

> **macOS and Linux:** this PowerShell edition runs on Windows only. For macOS and Linux, use the Python edition: [Sophos Firewall SSH Manager (Python)](https://github.com/sophos/Sophos-Firewall-SSH-Manager-Python).

## Installation

Clone the repository or extract the ZIP from the latest release into a fixed folder only you can write (e.g. `%USERPROFILE%\Tools\SophosSshManager`). Not directly under `C:\` (such as `C:\Tools`): those folders inherit write access for all users, and the tool warns about it. Keep `SophosSshManager.ps1` and `SophosFleetExec.ps1` together. [Unblock](https://learn.microsoft.com/powershell/module/microsoft.powershell.utility/unblock-file) the downloaded scripts once, or the `RemoteSigned` policy refuses to run them:

```powershell
Get-ChildItem *.ps1 | Unblock-File
```

## First start

```powershell
.\SophosSshManager.ps1
```

Onboarding creates an RSA 4096 key, copies the public key to the clipboard, shows the firewall setup steps and adds your firewalls (IP or FQDN). `H` shows the setup steps again.

On each firewall ([Sophos docs: Device access](https://docs.sophos.com/nsg/sophos-firewall/23.0/help/en-us/webhelp/onlinehelp/AdministratorHelp/Administration/DeviceAccess/index.html)):

1. *Administration > Device access > Public key authentication for admin*: enable, paste the key under *Authorized keys*, **+**, *Apply* (default admin only).
2. *Local service ACL exception rule > Add*: source zone (WAN/LAN/VPN), source network = this host (FQDN/DDNS if dynamic), destination = firewall interface IP, service SSH, accept. Do not open SSH for the whole WAN zone.

Many firewalls: use Sophos Central firewall groups. The XML API cannot deploy public key auth.

## Dashboard

| Key | Action |
|---|---|
| `A` / `D` | Add / remove firewall |
| `R` | Recheck all |
| `PgDn` / `PgUp` (or arrows), `Home` | Next / previous / first page. Problems always sort to page 1; numbers run over all pages |
| `T` | Review and pin a changed host key (e.g. HA failover) |
| `K` | Show / copy public key |
| `H` | Setup guide |
| `X` | [Fleet command add-on](README-FleetExec.md) (experimental) |
| `Q` / `Ctrl+C` | Quit and close all SSH sessions. Closing the window with `X` leaves running sessions open until the next start ends them |

**Schedule:** one full check per firewall at start, on `R` and every 2 h. An offline firewall is probed (DNS + TCP, no login) every 2 h; when it answers, a full check follows at once. OK rows show e.g. `up 14 days, 19:29 | load 0.37 0.41 0.46 | SFOS 23.0.0 GA-Build371 | login 35m ago`.

| Parameter | Default | Meaning |
|---|---|---|
| `-DataPath` | `%LOCALAPPDATA%\SophosSshManager` | key, known_hosts, firewall list |
| `-ProbeIntervalSeconds` | 7200 | DNS + TCP probe, no login (a full check includes it) |
| `-SshIntervalSeconds` | 7200 | full check (logged admin login on the firewall) |
| `-HaRescanSeconds` | 180 | full check interval while an HA cluster runs Standalone |
| `-HaGiveUpSeconds` | 900 | wait for the HA peer to rejoin, then flag Standalone WARN |
| `-MaxParallel` | 8 | parallel checks = SSH sessions at once |
| `-TimeoutSeconds` | 10 | per network step |

### Status reasons

| SSH column | Likely cause |
|---|---|
| `-` DNS failed | wrong FQDN or DNS unreachable; for internal names (`.local`, `.lan`, `.corp`, ...): VPN off? |
| `-` Private address not reachable | private/ULA/link-local target times out: VPN or tunnel down, offline, route or ACL |
| `-` No answer on TCP/22 | offline, wrong IP/route, or Device access / ACL drops SSH |
| `-` TCP refused | SSH not enabled on this interface/zone (Device access), or wrong port |
| `Closed` | IP blocked after failed logins (Login security), too many sessions, or source IP not in ACL exception |
| `KEY-CHG!` (FAIL) | key changed, no HA: possible MITM or device replaced/reset. Verify, `T` |
| `HA-Key?` (WARN) | key changed on HA: likely failover. `T`, add key |
| `Unpinned` | no pinned key for this firewall. `T` |
| `Denied` | key not authorized, feature off, wrong user, or firmware accepts only SHA-1 RSA (refused on purpose) |
| `LocalKey` | local key unlock failed: other Windows user or permissions |
| `NoCipher` | no common algorithms (very old firmware) |
| `Login OK` (WARN) | login works, menu/Advanced Shell not reached |
| `Shell OK` (WARN) + HA Standalone | HA peer did not rejoin within 15 min: no redundancy |
| `Shell OK` (OK) | all good, uptime shown |

## Host keys and HA

Adding a firewall reads its host key without sending any credential and asks you to approve the fingerprint. You can paste a fingerprint read on the device itself (Enter skips it, normal over a trusted LAN); a mismatch is refused. The key is then pinned in the tool's own `known_hosts`, and any later change is refused. Add firewalls over a trusted path (e.g. LAN IP); the key is the same on all interfaces.

Each HA node has its own host key, so a failover changes the key. The HA role is read after each login and shown in the `HA` column (`-` = standalone).

- Key change on a known HA pair: yellow `HA-Key?`. Otherwise: red `KEY-CHG!`. Both can be a MITM: from the network, a failover and an attacker look the same.
- `T` shows pinned and presented keys: `[1]` adds the key (HA), `[2]` replaces all (replaced or reset device). Nothing is trusted automatically. Confirm the failover in *System services > High availability* first.
- Standalone (peer missing): the row stays OK and is rechecked every 3 min. If the peer is not back after 15 min, the row turns yellow WARN `HA cluster Standalone ... no redundancy` until the cluster re-forms.

## Data folder

| File in `-DataPath` | Content |
|---|---|
| `key\id_sshmgr` / `.pub` | encrypted private key / public key |
| `key\passphrase.dpapi` | DPAPI-sealed passphrase |
| `known_hosts` | pinned host keys (several per HA pair) |
| `firewalls.json` | firewall list, fingerprints, last HA role (no secrets) |
| `askpass.cmd` | generated passphrase helper (reads the DPAPI blob) |

### Key rotation

Quit, delete the `key` folder, restart (onboarding creates a new key), then replace the public key on every firewall. A non-RSA key found in the `key` folder is offered for replacement at start.

## Security

The private key is encrypted and its passphrase is sealed with Windows DPAPI for your user; the data folder is owner-only; every SSH call uses hardened options and pinned host keys. Run the tool under a dedicated non-admin account: it does not protect against malware running as the same Windows user. Details, known limitations and private reporting: [SECURITY.md](SECURITY.md).

## License and disclaimer

[MIT](LICENSE). Provided "as is", without warranty. Use on production firewalls at your own risk.

Copyright 2026 Sophos Ltd. Developed by LucarToni.

## Support and Contribution
This project is an open-source tool developed by an engineer within Sophos (LucarToni), who also maintains the project.
The tool is provided to help the Sophos Firewall community and is not part of an officially supported Sophos product.
For questions, issues, feature requests, or contributions, please open a GitHub issue. Do not contact Sophos Support regarding this tool.
"Sophos" and "Sophos Firewall" are trademarks of Sophos Ltd. and are used solely to describe compatibility.
