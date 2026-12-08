# Changelog

Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). Versioning: [Semantic Versioning](https://semver.org/). Both scripts share one version (`$Script:AppVersion` in `SophosSshManager.ps1`, `$addOnVersion` in `SophosFleetExec.ps1`) and ship as one release. Every release has a git tag `v<version>` on its last commit.

## [Unreleased]

## [1.0.0] - 2026-12-08

First release.

### Added

- `SophosSshManager.ps1`: monitor-only dashboard for Sophos Firewalls. One live row per firewall with DNS, TCP/22, pinned host key, key login, Advanced Shell and `uptime`; problems sort to the top with their likely cause. Paging for large fleets (tested with 300 firewalls).
- Onboarding: RSA 4096 key with a DPAPI-sealed passphrase, owner-only data folder, setup guide for the firewall side.
- Host key pinning in the tool's own `known_hosts`: fingerprint approval when a firewall is added, no automatic trust, review of changed keys with `T`.
- HA support: HA role per firewall, separate handling of key changes on HA pairs, Standalone warning when the peer does not rejoin.
- Schedule: full check at start, on `R` and every 2 h; offline firewalls are probed without login and checked as soon as they answer.
- `SophosFleetExec.ps1` (experimental add-on, `X` in the dashboard): runs one command on selected firewalls (Advanced Shell or Device Console) after you type `RUN`, or downloads one log file from `/log` of each. Live result table, stop and force-stop, per-firewall timeout, dry run, scheduled one-shot runs via Windows Task Scheduler, confirmation for critical commands, optional auto-yes for `y/n` questions, and one log file per firewall.

[Unreleased]: https://github.com/sophos/Sophos-Firewall-SSH-Manager-Powershell/compare/v1.0.0...HEAD
[1.0.0]: https://github.com/sophos/Sophos-Firewall-SSH-Manager-Powershell/releases/tag/v1.0.0
