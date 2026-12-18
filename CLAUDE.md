# SSH Manager for Sophos Firewall

PowerShell 5.1 tool: `SophosSshManager.ps1` (~1600 lines, the main tool). Optional experimental add-on `SophosFleetExec.ps1` (~1400 lines, docs `README-FleetExec.md`; scheduled runs = one-shot Windows Task Scheduler task per job that restarts the add-on minimized with `-RunJob <id>`; never add `-WindowStyle Hidden` or `-ExecutionPolicy` to it (EDR triggers)). User docs: `README.md`, security model and limitations in `SECURITY.md`, test results in `docs/scale.md`. Read them only when user-facing behavior matters.

## Navigating the script (do not read it whole)

Sections start with `# --- <name> ---`. Run `grep -n "^# --- \|^function " SophosSshManager.ps1`, then Read with offset/limit.

- Constants and paths: algorithm lists, `$Script:Paths`, askpass helper
- Generic helpers: arg quoting, `Invoke-Native`
- Prerequisites, data folder, ACL
- Key management: `New-ManagerKey`, `Test-KeyHealth`
- Firewall store and pinned host keys: `firewalls.json`, `known_hosts`, HA info, host input validation
- SSH command lines: `Get-BaseSshArgs` (hardened options for every ssh call), `Get-HostKeys`
- SSH session engine: `Open-SshSession`, `Wait-SshOutput` (expect), menu navigation, clean exit. Shared by both workers; `New-WorkerPool` copies the functions in `$Script:WorkerFunctions` and the worker scripts in `$Script:WorkerScripts` (started by name) into every runspace, so a new engine function must be added there
- Check worker: runspace scriptblock; DNS, TCP, then the engine: login, console menu, Advanced Shell, uptime
- Job scheduling, Dashboard rendering, Interactive screens
- Session start: `Initialize-Session` / `Assert-ManagerKey`, shared by the dashboard Main, the fleet command and scheduled jobs
- Main

## Rules

- Dashboard is monitor-only: `SophosSshManager.ps1` never sends commands that change a firewall.
- `SophosFleetExec.ps1` (experimental fleet command tool, opened with `[X]`) is the only place that sends user commands, and only after the user types `RUN`. It dot-sources the manager for every helper (the manager's Main is skipped when dot-sourced). Never copy ssh options into it.
- Keep the file ASCII (PS 5.1 reads BOM-less files as ANSI).
- Call OpenSSH by absolute path only; every ssh call goes through `Get-BaseSshArgs`.
- Never weaken: host allow-list, `StrictHostKeyChecking=yes`, DPAPI passphrase, owner-only ACL, no automatic host key trust.
- Keep comments to "why" only; no section essays.

## Versioning

Semantic Versioning, one version for both scripts: `$Script:AppVersion` in `SophosSshManager.ps1` and `$addOnVersion` in `SophosFleetExec.ps1` must match (the add-on refuses to start otherwise; `tests/Repo.Tests.ps1` checks them against the newest `CHANGELOG.md` release).

- Every commit that changes a shipped file (`*.ps1`, `README*.md`, `SECURITY.md`, `docs/`) bumps the version in that same commit. Never leave such a change unversioned under `[Unreleased]`.
- Major: anything that breaks an existing setup (renamed or removed script, parameter, file, data or log format the user relies on; scheduled jobs that stop working). Minor: new feature or visible behavior change. Patch: fix, wording, docs, refactor without behavior change.
- Same commit: both version constants, a new `## [x.y.z] - YYYY-MM-DD` section in `CHANGELOG.md` (Added / Changed / Fixed / Breaking, user's view, upgrade steps for Breaking), and the compare link at the bottom.
- After the commit: annotated tag `git tag -a vx.y.z -m "x.y.z"`; push it with main (`git push origin main vx.y.z`). Never move or delete a pushed tag.
- After the push: GitHub release page with the new changelog section as notes plus a "Full diff" compare link to the previous tag: `gh release create vx.y.z --verify-tag --title "vx.y.z" --notes-file <notes.md> --latest`. Write the notes file to the scratchpad, not the repo.
- Changes to repo tooling only (`tests/`, `.github/`, `CLAUDE.md`, analyzer settings) need no bump: list them under `[Unreleased]`, they ship with the next release.

## Checks

Pester 5+ and PSScriptAnalyzer (`Install-Module Pester, PSScriptAnalyzer -Scope CurrentUser -SkipPublisherCheck`; Windows ships Pester 3.4). Run `Invoke-Pester .\tests` from the repo root: unit tests for the pure helpers of both scripts (dot-sourced, data and logs go to `$TestDrive`), ASCII check, and the analyzer with `PSScriptAnalyzerSettings.psd1`. All must pass before a commit. A new pure helper gets a test. CI (`.github/workflows/tests.yml`) runs the same suite on Windows PowerShell 5.1 with pinned module versions; bump them there and locally together.
