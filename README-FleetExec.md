# Fleet Exec for Sophos Firewall (add-on, experimental)

> **EXPERIMENTAL - execution at your own risk.** Commands run as `admin` and can change configuration or reboot the firewall immediately. There is no undo. Tested against one real firewall with read-only commands only ([scale test](docs/scale.md)). Start with one firewall and a read-only command (`date`, `uptime`).

Optional add-on for the [SSH Manager for Sophos Firewall](README.md). It runs one command on a selected set of firewalls (Advanced Shell or Device Console), or [downloads one log file](#download-file) from `/log` of each, shows a live result table and appends every run to one log file per firewall. The SSH Manager itself stays monitor-only; the add-on sends commands and starts downloads only after you type `RUN`.

It needs `SophosFleetExec.ps1` next to `SophosSshManager.ps1` and a set-up SSH Manager (key created, firewalls added, host keys pinned). It has no onboarding of its own.

## Usage

1. In the SSH Manager dashboard press `X`.
2. Select firewalls: `all`, or numbers and ranges such as `1,3,5-7`. Only firewalls whose last check reached the Advanced Shell are selectable; the others are listed as blocked, with the reason.
3. Choose [dry-run session](#dry-run) (default **Yes**) or normal. A new PowerShell window opens.
4. A normal session first runs a fresh pre-check (the dashboard's full check; dashboard state can be up to 2 h old). Firewalls that fail it are dropped as `BLOCKED`.
5. Choose `[1] Advanced Shell` or `[2] Device Console` (`[3]` lists [scheduled jobs](#scheduled-run), `[4]` [downloads a file](#download-file)).
6. Type the command (one line, see [command rules](#command-rules)).
7. Choose [auto-yes](#confirmation-prompts) for this run (default **No**).
8. Choose when: Enter = now, or [`today HH:mm` / `tomorrow HH:mm`](#scheduled-run).
9. Type `RUN` to execute (or schedule), or `DRY` to preview. A [critical command](#critical-commands) also needs `CONFIRM <number of firewalls>`.
10. Watch the [live table](#live-table). Afterwards each firewall's full response and log file are printed. Run the next command or press Enter to quit.

Standalone start, selecting from all firewalls (the pre-check still blocks offline and failing ones):

```powershell
.\SophosFleetExec.ps1
.\SophosFleetExec.ps1 -DryRun
```

## Live table

```
 #   NAME                HOST:PORT               RUN      TIME    RESPONSE
 1   fw-berlin           10.0.0.1                OK       0.7s    Sat Nov 21 10:00:00 CET 2026
 2   fw-hamburg          10.0.0.2                running  2.1s    (latest output line)
 3   fw-munich           10.0.0.3                FAILED   5.0s    asks for input, not answered: Are you sure (y/n)?
```

`RUN` goes through `queued`, `connect`, `login`, `menu`, `running` (and `stopping`) and ends as one of:

| Result | RUN | RESPONSE |
|---|---|---|
| Prompt came back with output | OK | first output line, `(+N lines)` if more |
| Prompt came back, no output | OK | `(no response)` |
| Firewall closed the session (e.g. `reboot`) | OK | `(no response - session closed by firewall, e.g. reboot)` |
| Advanced Shell exit code not 0 | FAILED | `rc=N: first output line` |
| Unanswered question | FAILED | `asks for input, not answered: <question>` |
| Stopped with `S` / `Esc` / `Ctrl+C` | STOPPED | `stopped: last output line` (e.g. ping statistics) |
| Stop pressed while still queued or logging in | NOT RUN | `Not run: ... Nothing sent.` |
| No prompt within `-CommandTimeoutSeconds`, Ctrl+C ended the command | TIMEOUT | `timeout: last output line` |
| Same, but exit code not 0 or the command ignored Ctrl+C | FAILED | `timeout: last output line` |
| Login, menu or shell not reached | FAILED | reason |

If the table does not fit the window, a fixed-height view shows a count line, all running firewalls with their latest output and the most recently finished ones. The full table is printed when the run ends. Scheduled runs print one line per finished firewall.

At most `-MaxParallel` firewalls (default 8) run at once, so run time is about `targets / 8 x time per firewall`. Measured times: [scale test](docs/scale.md).

## Stopping a running command

`S`, `Esc` or `Ctrl+C` stops all firewalls. The add-on keeps running, and every result is logged.

- **Running commands** get a Ctrl+C on the firewall, as if typed in the shell: `ping` and `top` print their summary and exit, output and exit code are kept. If a command ignores it, a second Ctrl+C follows; if the prompt is not back within 10 s, the session is closed.
- **Queued or still logging in:** nothing is sent, they never start and show `NOT RUN`. A stop ends the whole run: with 25 targets and `-MaxParallel 8`, a `ping` stopped after 10 s ran on 8 firewalls and 17 are `NOT RUN`.
- **Press again** (at least 1 s later) to force-stop: all SSH sessions are dropped at once. Partial output is still logged. The command may run on the firewall until it notices the closed session.
- **Same run time on every firewall** (e.g. `ping` for 10 s each): do not press stop. Start the add-on with `-CommandTimeoutSeconds 10`; every firewall gets its own 10 s and ends as `TIMEOUT` with its output. The timeout uses the same Ctrl+C path.

Closing the window with its `X` button cannot be caught: firewalls still running get no log entry, and their SSH sessions stay open until the add-on or the SSH Manager starts again. Use `S` first.

## Dry run

`DRY` at the `RUN` prompt shows what the run would do without opening an SSH session: mode, exact text sent (including the exit-code end marker), auto-yes state, critical warning, timeout, targets with log file names, and firewalls blocked by the pre-check. Then `RUN` executes, `DRY` shows it again, anything else cancels.

A **dry-run session** (`y` at the dry-run question after `X`, or `-DryRun`) is dry for the whole window: no SSH session at all, not even the pre-check, and no `RUN` prompt. To execute, close it and press `X` again. Dry runs write only a `DRY RUN ... nothing sent` entry to `fleet-runs.log`.

## Scheduled run

Run the command later, on this PC's clock. Only two forms (24-hour clock), at least 2 minutes ahead and not inside a daylight saving clock change. No other dates, no repeats.

```
today 19:30
tomorrow 02:00
```

Each job is a one-shot [Windows Task Scheduler](https://learn.microsoft.com/windows/win32/taskschd/task-scheduler-start-page) task `SophosSshManager-Exec-<id>`. At the time it starts `SophosFleetExec.ps1 -RunJob <id>` in a minimized window, runs the job, exits and removes the task. The add-on window is free at once: run more commands, schedule more jobs or close everything.

At the scheduled time the job:

1. Runs a fresh pre-check; failing firewalls are skipped, as are firewalls removed from the SSH Manager since scheduling.
2. Checks the [critical rules](#critical-commands) again. A match not confirmed with `CONFIRM <n>` when scheduling stops the job.
3. Runs the command with the auto-yes choice made when scheduling. Nobody can answer prompts.
4. Writes the usual [logs](#logs), tagged `SCHEDULED`.

Requirements and limits:

- The PC is on and **you are logged on** (a locked screen is fine). The DPAPI key unlock needs your logon session, so no password is stored for the task.
- The task wakes the PC from sleep if wake timers are allowed in the power plan (often off on battery).
- A start more than **15 minutes late** (PC off, asleep, logged off) is skipped, never run later: a 02:00 reboot must not run at 08:00.
- Started by hand in Task Scheduler more than 2 minutes early: nothing is sent, the job keeps its time.
- Your own [execution policy](https://learn.microsoft.com/powershell/module/microsoft.powershell.core/about/about_execution_policies) must allow both scripts: the task passes no `-ExecutionPolicy`. `RemoteSigned` works once the files are unblocked; `Restricted`, or a downloaded unsigned file, is refused when you enter the time. Fix:

  ```powershell
  Unblock-File .\SophosSshManager.ps1, .\SophosFleetExec.ps1
  Set-ExecutionPolicy -Scope CurrentUser RemoteSigned
  ```

- Group Policy can block scheduled tasks; then scheduling fails with that message and nothing is scheduled.
- Moving or deleting the scripts breaks pending jobs.

`[3] Scheduled jobs` lists pending jobs and the last 10 finished ones, and cancels a pending job (not in its last minute or while running):

| Status | Meaning |
|---|---|
| Pending | waiting for its time |
| Running | running now |
| Done | ran; result `Done: OK n FAILED n` |
| Missed | not started in time; nothing sent |
| Cancelled | cancelled with `[3]`; nothing sent |
| Error | stopped before sending (e.g. key unlock, no target passed the pre-check); reason shown |
| Interrupted | stopped while running (shutdown, logoff, 4 h limit); check the logs |

Job files: `<data folder>\jobs\<id>.json`, owner-only and re-checked before each run (also the type of every field: a job file with `"AnswerYes": "false"` is refused, not run). Finished jobs are deleted after 30 days; logs stay.

### Security tools (EDR)

Creating a scheduled task is a known persistence technique ([MITRE ATT&CK T1053.005](https://attack.mitre.org/techniques/T1053/005/)), so endpoint security may alert on it. The add-on avoids the usual triggers: minimized instead of hidden window, no `-ExecutionPolicy Bypass`, a clear task name and description, a one-shot trigger, and the task is removed after the job. To go further:

- Keep the scripts in a fixed folder only you can write, such as `%USERPROFILE%\Tools\SophosSshManager`, not `Downloads` or `Temp` (the add-on warns about these). Scheduling is refused while other accounts can change the scripts.
- Sign both scripts with your code-signing certificate, so the security tool can allow them by signer (and `AllSigned` works).
- Tell your security team the task name `SophosSshManager-Exec-*` and the command line, or ask for an exclusion.

## Download file

`[4] Download file` copies one log file from `/log` of every target to this PC, e.g. `access_server.log` or a rotated `access_server.log-20261127_021126.gz`.

1. Type the file name (a leading `/log/` is accepted and dropped).
2. Type `RUN` to download, or `DRY` to see where each file would be saved.

Each firewall gets its own folder:

```
transfer\fw-berlin\access_server.log
transfer\fw-hamburg\access_server.log
transfer\fw-hamburg\access_server-20261127-153553.log   <- second download, the first is kept
```

How it works: SCP/SFTP on SFOS runs as the Unix user `admin`, which cannot read `/log` (it is root-only). So per firewall the add-on:

1. Logs in to the Advanced Shell (root) and copies the file to `/tmp/ssm-xfer-<random>` (readable by `admin` only, mode 640).
2. Downloads that copy with `scp` in SFTP mode, over the same key, pinned host key and ssh options as every other session.
3. Deletes the copy, also after an error or a stop (with a new login if the first session is gone). If that fails, the result says so with the `rm` command to run.

Rules and limits:

- Only `/log`, only a file name: letters, digits, `.`, `_`, `-`, max 128 characters. No subfolders, no wildcards, no Windows device names (`CON`, `NUL`, ...).
- On the firewall only the temporary copy in `/tmp` is written and deleted. The log file itself is not touched.
- `/tmp` needs free space for one copy per download. The copy is refused if it would leave less than 512 MB free, so the firewall's own services keep room in `/tmp`.
- `/tmp` on SFOS is in RAM, so the copy uses firewall memory while the download runs. It is also refused if it would leave less than 20% of the firewall's memory available.
- An existing local file is never overwritten: the new one gets the run's time stamp before the extension.
- The file arrives as `<name>.part` and is renamed only when complete. Any failure, timeout or stop deletes the partial file.
- Limits per firewall: `-MaxDownloadMB` (default 2048, checked before copying) and `-TransferTimeoutSeconds` (default 600, for the copy and for the download each).
- `S`, `Esc` or `Ctrl+C` aborts all downloads; firewalls not started yet are `NOT RUN`.
- Not schedulable.

| Result | RUN | RESPONSE |
|---|---|---|
| Downloaded | OK | `saved <file> (size, SHA-256 ...)` |
| No such file | FAILED | `File not found on the firewall: /log/<name>` |
| Too big | FAILED | `File larger than ... - nothing copied.` |
| Copy or download too slow | FAILED | `... did not finish within ...` / `Not complete within ...` |
| `/tmp` too full | FAILED | `Not enough free space in /tmp on the firewall (the copy must leave 512 MB free) - nothing copied.` |
| Too little memory | FAILED | `Not enough free memory on the firewall (/tmp is in RAM; the copy must leave 20% of its memory available) - nothing copied.` |
| Copy failed | FAILED | `Copy to /tmp failed on the firewall (disk full?)` |
| Login, menu or host key problem | FAILED | reason / scp's error line |

The firewall log gets the full local path, size and SHA-256 of each file. The `transfer` folder (change with `-TransferPath`) is owner-only like the [logs](#logs) and never cleaned up automatically. Downloads can hold configs, captures or keys: keep it private.

## Critical commands

An accident guard, e.g. against a reboot of the entire fleet. If the command matches a rule, a red **CRITICAL COMMAND** box follows `RUN` (matched rule, number of firewalls, auto-yes state) and asks for a second, case-sensitive confirmation:

```
Type CONFIRM 12 to run it anyway (anything else = cancel)
```

Rules (case-insensitive, anywhere in the line, so `date; reboot` is caught):

- **Both modes:** reboot, shutdown, power off (`reboot`, `halt`, `system reboot`, `restart`, ...).
- **Advanced Shell only:** runlevel and `systemctl` state changes, SysRq, stopping or restarting services, `opcode`, `kill`/`killall`/`pkill`, deleting files, disk and filesystem writes, writes to `/dev`, `/etc` or `/boot`, moving or truncating system files, recursive `chmod`/`chown`, fork bombs, packet filter changes (not `iptables -L`), interface down and route or address changes, account and password changes, crontab changes (not `crontab -l`), package installs and removals.

False positives (e.g. `cat reboot.log`) only cost the extra confirmation. A disguised command is not detected, for example one hidden in a script, in a variable or in encoded text (`echo ... | base64 -d | sh`): this is not a security boundary. The prompt before `RUN` says so when no rule matched. Rules: `$Script:CriticalRules` in `SophosFleetExec.ps1`.

## Confirmation prompts

A question is detected when the last output line ends with `(y/n)`, `[y/n]`, `y/n`, `(yes/no)`, `[yes/no]`, `?` or `password:` and the firewall stays silent for 3 s.

**Auto-yes off (default):** questions are never answered. The session is closed, nothing is confirmed, RUN = FAILED.

**Auto-yes on** (asked per run):

| Question | Answer |
|---|---|
| explicit `y/n` choice, e.g. `Continue (y/n)?` | `y` |
| explicit `yes/no` choice, e.g. `Apply changes (yes/no)?` | `yes` |
| `password:`, open question without a choice, or a 4th question on one firewall | not answered: FAILED |

> **Warning:** auto-yes confirms every such question on **all selected firewalls at once**, including reboot, factory reset or configuration changes. Test the command on one firewall first.

Answers are shown under the response, as `[auto-yes xN]` in the RESPONSE column and in the logs.

## Command rules

- One line, max 1000 characters, printable ASCII only. Umlauts, smart quotes and Word dashes are rejected: the console would turn an en dash into `-` on the way out, past the critical check.
- `RUN`, `DRY` and `CONFIRM <n>` are case-sensitive.
- Menu entries are found by their text, never guessed. Not found = error for that firewall, nothing sent.
- Advanced Shell: the exit code comes from an end marker appended to your command (`<command> ; echo SSM_END_... rc=$?`). A command that would keep the marker from running is refused when typed: a shell comment (`uptime # note`), an unclosed quote, a trailing `|`, `||` or `&&` (with `&&` the marker would run only if the command succeeds), or a trailing backslash. Trailing `;` are dropped, except an escaped one, so `find ... -exec ... \;` works.
- Commands that never end (`ping`, `top`, `tail -f`) run until you press `S` or the timeout ends them. Full-screen programs (`top`, `vi`, `less`) give unreadable output: use `top -b -n 1` instead.
- Device Console: `--More--` pages are skipped automatically.
- Output is capped at 1 MB per firewall. ANSI escapes and control characters are stripped.

## Logs

Folder: `logs` next to the scripts (change with `-LogPath`). Only your Windows user can read it: wider permissions are restricted with a notice; if that fails, or the folder is a link/junction, the add-on refuses to run. Logs are never deleted automatically and contain firewall output, so keep them private.

| File | Content |
|---|---|
| `logs\<name>_<host>[_port].log` | one file per firewall; every run appends one entry |
| `logs\fleet-runs.log` | run index: user, version, command, blocked firewalls, RUN state per firewall |

Entry in a firewall log (hostname, model and firmware come from the console menu header; no extra command is sent):

```
==== 2026-11-21 10:48:20 | Advanced Shell > date | RUN: OK | 0.6s
Firewall : fw-berlin (10.0.0.1) | Hostname fw-berlin.example | Model XGS2100 | Firmware SFOS 23.0.0 GA-Build371
User     : DOMAIN\user on PC01 | v1.0.0 | EXPERIMENTAL - execution at own risk
Auto-yes : off
Response : Sat Nov 21 10:00:00 CET 2026
--- output ---
Sat Nov 21 10:00:00 CET 2026
--------------
```

A scheduled run ends the first line with `| SCHEDULED` and adds a line such as `Schedule : job 547da77c for Sun 2026-11-22 10:07, set 2026-11-22 10:04:40 by DOMAIN\user on PC01`. Its `fleet-runs.log` entry is tagged `SCHEDULED (...)`. Find them with `Select-String -Path logs\*.log -Pattern SCHEDULED`.

## Parameters

| Parameter | Default | Meaning |
|---|---|---|
| `-DataPath` | `%LOCALAPPDATA%\SophosSshManager` | SSH Manager data folder (set by `X`) |
| `-FirewallIds` | empty | selection passed by `X`; empty = select in the add-on |
| `-LogPath` | `logs` next to the scripts | log folder |
| `-MaxParallel` | 8 | parallel SSH sessions (set by `X`) |
| `-TimeoutSeconds` | 10 | network / menu step (set by `X`) |
| `-CommandTimeoutSeconds` | 60 | maximum run time of the command per firewall |
| `-TransferPath` | `transfer` next to the scripts | download folder, one subfolder per firewall |
| `-TransferTimeoutSeconds` | 600 | maximum time of one download per firewall |
| `-MaxDownloadMB` | 2048 | largest file a download accepts per firewall |
| `-DryRun` | off | dry-run session (set by `X`) |
| `-RunJob` | empty | runs one scheduled job unattended (set by the scheduled task only) |

## Security

The add-on reuses the SSH Manager's key, DPAPI unlock, pinned host keys and hardened ssh options, and never trusts a host key itself. Its window never gets a looser execution policy than the dashboard. Details and known limitations: [SECURITY.md](SECURITY.md).
