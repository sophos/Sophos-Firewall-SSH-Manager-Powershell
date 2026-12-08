# Scale test

Test setup: 1 to 300 entries of one real firewall (SFOS 23.0, default settings), Windows 11, OpenSSH 9.5p2, default `-MaxParallel 8`. All 8 parallel sessions went to that one firewall, which handled 8 parallel admin logins without problems. Values above 8 were not tested.

## Dashboard (`SophosSshManager.ps1`)

Every check was OK: no failed logins, closed connections or timeouts in more than 2,500 logins, and the dashboard stayed responsive.

| Firewalls | 25 | 50 | 100 | 200 | 300 |
|---|---|---|---|---|---|
| Full check round (start or `R`) | 11 s | 20 s | 36 s | 65 s | 101 s |

- Round time grows linearly, about 0.33 s per firewall.
- At most `-MaxParallel` checks run at once. The other firewalls keep their last state until a slot is free; only running checks show `checking`. Each firewall entry gets one session at a time.
- Memory: 130 to 200 MB at any of these sizes.
- Each login briefly starts `powershell.exe` (about 0.5 s, 70 MB) to unlock the key with DPAPI, so up to 8 at once. This is on purpose: no long-running process or local service holds the passphrase.
- `CHECKED` is the age of each row's own result, so right after a round the ages spread over the round time (0 to about 100 s at 300 firewalls).

## Fleet command (`SophosFleetExec.ps1`)

Run time is about `targets / MaxParallel x time per firewall`. A normal session's pre-check is a full dashboard check and adds about the same again for short commands.

| Command | 25 | 100 | 200 | Per firewall |
|---|---|---|---|---|
| `date` | 10 s, 25 OK | 36 s, 100 OK | 66 s, 200 OK | about 2.5 s |
| `ping 8.8.8.8` with `-CommandTimeoutSeconds 10` | 49 s | 2.7 min | 5.1 min | about 12 s |

Every ping ended at its timeout with its statistics (`TIMEOUT`). One of the 200 got no replies (exit code 1) and counts as `FAILED`. Pre-check times were the same as the `date` times.
