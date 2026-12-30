# Changelog

Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). Versioning: [Semantic Versioning](https://semver.org/). Both scripts share one version (`$Script:AppVersion` in `SophosSshManager.ps1`, `$addOnVersion` in `SophosFleetExec.ps1`) and ship as one release. Every release has a git tag `v<version>` on its last commit.

## [Unreleased]

### Changed

- README: note that macOS and Linux are supported by the [Python edition](https://github.com/sophos/Sophos-Firewall-SSH-Manager-Python).

## [1.1.0] - 2026-12-18

### Changed

- Dashboard: the `NAME` and `HOST:PORT` columns are 30 characters wide (before: 18 and 26), so most FQDNs fit. In a window too narrow for that (below about 132 columns), width that no entry uses goes to `DETAIL / UPTIME` first, then `HOST:PORT` is shortened before `NAME`.
- Fleet command: when no critical rule matches, the prompt before `RUN` and the dry run say what the check cannot see (commands hidden in a script, a variable or encoded text).

### Fixed

- Scheduled jobs: a job file with a wrong Id, mode, command, firewall Id or status is refused as invalid again. The check ran, but its result was overwritten by the type check after it, so an edited or damaged job file could run, for example with a command that is not plain ASCII and so can slip past the critical-command check. The jobs folder is readable and writable only for you, so this needed a change made under your own account.
- Download: the size check before the copy to `/tmp` asks the file system (`stat`) instead of reading the whole file with `wc -c`. Refusing a 3.7 GB log over `-MaxDownloadMB` took 19 s on an SFOS 23 HA pair, and the firewall read 3.7 GB from disk for it. Without a usable `stat` the size comes from `wc -c` as before.
- Dashboard: check times and ages ("CHECKED", "last OK", "login ... ago", the HA Standalone wait) no longer follow the Windows clock. A clock set back (time sync, restored VM snapshot, end of daylight saving time) held every check for that long; a clock set forward showed wrong ages. Checks that fall due while the PC sleeps still run right after wake-up.

## [1.0.0] - 2026-12-08

First release.

### Added

- `SophosSshManager.ps1`: monitor-only dashboard for Sophos Firewalls. One live row per firewall with DNS, TCP/22, pinned host key, key login, Advanced Shell and `uptime`; problems sort to the top with their likely cause. Paging for large fleets (tested with 300 firewalls).
- Onboarding: RSA 4096 key with a DPAPI-sealed passphrase, owner-only data folder, setup guide for the firewall side.
- Host key pinning in the tool's own `known_hosts`: fingerprint approval when a firewall is added, no automatic trust, review of changed keys with `T`.
- HA support: HA role per firewall, separate handling of key changes on HA pairs, Standalone warning when the peer does not rejoin.
- Schedule: full check at start, on `R` and every 2 h; offline firewalls are probed without login and checked as soon as they answer.
- `SophosFleetExec.ps1` (experimental add-on, `X` in the dashboard): runs one command on selected firewalls (Advanced Shell or Device Console) after you type `RUN`, or downloads one log file from `/log` of each. Live result table, stop and force-stop, per-firewall timeout, dry run, scheduled one-shot runs via Windows Task Scheduler, confirmation for critical commands, optional auto-yes for `y/n` questions, and one log file per firewall.

[Unreleased]: https://github.com/sophos/Sophos-Firewall-SSH-Manager-Powershell/compare/v1.1.0...HEAD
[1.1.0]: https://github.com/sophos/Sophos-Firewall-SSH-Manager-Powershell/compare/v1.0.0...v1.1.0
[1.0.0]: https://github.com/sophos/Sophos-Firewall-SSH-Manager-Powershell/releases/tag/v1.0.0
