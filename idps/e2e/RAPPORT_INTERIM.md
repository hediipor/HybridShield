# HybridShield: interim end-to-end test report (2026-12-21/22)

Status: **interim, for discussion**. Decisions and further tests are pending. Nothing here is final report text yet.

## 1. Setup and method
- srv-cible 192.168.122.50 (Suricata 7.0.10 IDS, responder, ML sensor `--idle 5`), Kali 192.168.122.10, host 192.168.122.1 whitelisted. Tests driven from the host by `idps/e2e/run.sh`; summaries by `summarize.py`.
- Each run: stop sensor and Suricata, flush blacklist, `offences.json` = `{}`, empty `responder.jsonl` and `eve.json`, start only what the mode needs (`both` / `ml` = Suricata stopped / `suri` = sensor stopped), 15 s wait, attack, stop early once Kali is in the blacklist, 20 s tail.
- Delay = first block timestamp minus the first attack SYN seen by `tcpdump` on srv-cible (same clock). CPU/RAM from `top` (1 s samples, first sample dropped), whole run including the 20 s tail.
- Thresholds during all attack runs: ML 0.9 for PortScan and BruteForceSSH, 3 flows in 10 s / 120 s, alert floor 0.7.

## 2. Results (3 runs each, mean (min-max), seconds; false blocks = blocks of any IP other than Kali)

| Scenario | Suricata only | ML only | Both (first to block) |
|---|---|---|---|
| `nmap -sS -p-` | 0.1 (0.1-0.1) | 5.8 (5.7-5.9) | 0.1 (0.1-0.2), Suricata |
| `hydra -t 4` | 0.4 (0.4-0.4) | 25.7 (25.0-27.1) | 0.4 (0.4-0.4), Suricata |
| `hydra -t 1` (plain) | 55.2 (50.4-58.6) | 63.6 (60.5-66.5) | 58.0 (54.5-62.8), Suricata blocks; ML alerts first (~25 s) |
| `hydra -t 1 -W 1` | 72.5 (68.4-74.5) | 2/3 blocked: 176 and 351 s | 71.8 (66.2-78.6), Suricata |
| `hydra -t 1 -W 2` / `-W 4` | not run | 0/1 each, alerts only (scores 0.83-0.88 / 0.80-0.81) | not run |
| `hydra -t 1 -W 10` | 0/3, no event at all | 0/3, alerts only (0.89-0.91) | 0/3 |
| SYN flood, one source | 0.1 (0.1-0.2) | 0/3 blocked (by design: `skip_spoofable`) | 0.2 (0.1-0.2), Suricata |
| SYN flood `--rand-source` | 0/3 blocked (nftables rate limit only) | 0/3 | 0/3 |
| `nmap -T1` | not run | not run | not run |

False blocks in all attack runs: 0. CPU/RAM (mean CPU / max RAM): Suricata 1-2 % / 0.55 GB on scans and hydra, 10-12 % / 0.6-0.7 GB under floods; sensor 2 % / 0.21 GB on hydra, 7-9 % on a scan, 65-88 % / 0.3 GB under floods (single core saturated).

Normal traffic from Kali (one 15 min session, 132 flows, threshold run at 0.9, sensor with `--scores`): ML blocks 0, ML alerts at or above 0.7: 1 (a DoS-labelled flow at 0.896). p_BruteForceSSH over 12 SSH flows: max 0.571, median 0.293. **Suricata blocked Kali once** (ET 2001219, see finding 5).

## 3. Findings (several are unintended / contradict the design assumptions)

1. **The key demo did not happen.** The design assumption was that Suricata's 5 SYN / 60 s rule misses a slow `hydra -t 1` and the 120 s ML window catches it. Measured: Suricata blocks plain `-t 1` in 3/3 runs at about 55 s, and still blocks `-W 1` (a connection about every 24 s) at about 72 s. I don't know why 5 SYN fit inside the window at that speed; I have not counted the SYN packets (hydra may open extra or retry connections). Open question.
2. **ML confidence falls as the attack slows.** Plain `-t 1`: 1.00; `-W 1`: about 0.93; `-W 2`: 0.83-0.88; `-W 4`: 0.80-0.81; `-W 10`: 0.89-0.91 (not monotonic). At the 0.9 threshold the slow variants are only logged as alerts. So there is no tested speed at which ML blocks and Suricata does not.
3. **ML-only blocking of slow hydra is unreliable.** `-W 1`: 2 of 3 runs blocked, at 176 s and 351 s; the third never reached 3 flows at 0.9 or more inside 120 s. A single earlier probe had blocked at 132 s, which was optimistic. Note also the 120 s window needs 3 flows: at `-W 10` flows are about 80 s apart, so no threshold value could block it.
4. **First to detect is not first to block.** In `both` mode on `hydra -t 1`, ML writes its first alert at about 25 s (3/3) while Suricata blocks at 55-72 s. ML's value in these tests is early warning and a second line when Suricata is off, not blocking what Suricata misses.
5. **Normal use got Kali blocked by Suricata.** ET 2001219 ("Potential SSH Scan", one of the two ET rules the responder blocks on) fired after 5 SSH connections in about 75 s (two scp round trips plus an ssh session) and blocked a legitimate client. The sensor did not. The duration was 3600 s only because I had not reset `offences.json` after the attack tests (protocol error on my side). The expected "0 blocks in normal use" is therefore not met by Suricata. The local rule 1000003 (5 SYN / 60 s) did not fire in this run; the connections were 75 s apart in total.
6. **Journal flooding by the sensor on spoofed floods.** `--rand-source` produces 16 000-24 000 `ml:alert` lines in 30 s in `responder.jsonl` (sensor running). Single-source floods produce about 6. A 30 s attack adds tens of thousands of lines; the anti-spam mute is keyed on (IP, label) and every spoofed source is a different IP, so it never applies (my reading of `Aggregator.detect`; not tested separately). Not yet assessed for disk or dashboard impact.
7. **Sensor saturation under floods** (65-105 % of one core, packet loss expected), already known; ML-only SYN flood detection lags by 6.5-7.9 s and never blocks.
8. **A single alert at 0.896 on a normal flow** (DoS label, a flow to port 22 near the end of the capture). DoS never blocks, so harmless, but it is a normal flow above 0.7 labelled DoS.

## 4. Harness problems found and fixed during the tests
- Polling over new SSH connections from the host tripped Suricata's SSH rule (host is whitelisted, but noise): now one multiplexed connection.
- `pkill` (SIGTERM) left hydra child processes alive, which re-blocked in the next run (3 contaminated runs plus 2 with leftover sensor flows): now `kill -9` with a wait, sensor and Suricata stopped before clearing the journal; the summary flags and excludes any run with an event before its first attack packet. Affected runs were redone.
- `sensor_start` log line had no `source` field and broke the summary: filtered.
- The `-W` variants and the 132 s probe: runs for `hydra_t1_w1_ml` were overwritten by the 3-run series (the 132 s value is no longer on disk).

## 5. Changes made in the repo (not deployed, not committed)
- `ML_THRESHOLDS` BruteForceSSH 0.9 to 0.78, PortScan 0.9 unchanged (`idps/responder/responder.py`), tests and READMEs updated; `test_responder.py` passes. Rationale: normal SSH max 0.73 (93 flows over two campaigns) versus slowest tested attack 0.803, margin 0.05 / 0.02. **You wanted to discuss this: the threshold has not been deployed on srv-cible, and none of the results above used 0.78.**
- New: `idps/e2e/` (`run.sh`, `summarize.py`, `scores_report.py`, this report). `run.sh repeat` (recidive test) exists but was never run.

## 6. Not done yet
- `nmap -T1` (all modes), repeat-offence test with real expiry and log rotation (`./run.sh repeat 1`), normal traffic repeated 3 times with a reset between runs and with ssh typing, a long interactive SSH session and larger scp transfers, `hydra -W 1/2/4` in `suri` and `both` modes, all slow-hydra runs at the new 0.78 threshold.
- The per-run CPU/RAM figures include idle time at both ends of a run; they are comparable between modes, not peak loads.
- The French paragraphs for each scenario are not written; they depend on the decisions below.

## 7. Questions for the discussion
1. Report the key demo as measured (Suricata does catch slow hydra, ML adds early alerts) or define a different scenario where the two guards really differ?
2. Threshold: keep 0.9 and say so, or go to two thresholds (0.78 proposed)? Need more normal SSH data (long sessions, scp bursts) before fixing it.
3. Should ET 2001219 and 2006546 keep blocking, given the false block on ordinary scp use? (or only alert, or a higher threshold)
4. Should the SSH ML window stay at 120 s, given 3 flows are needed and slow attacks produce one flow every 40-80 s?
5. Cap or aggregate the sensor's `alert` lines under spoofed floods?
6. Count SYN packets of `hydra -t 1` to explain finding 1 before writing it up?
