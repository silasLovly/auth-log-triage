# auth-log-triage

A small, dependency-free triage tool for sshd authentication logs. It reads
an `auth.log` / `secure` file and answers the questions you actually ask in
the first five minutes after noticing a scan or brute-force wave against
your own server:

- How much failed / invalid-user / accepted activity is in here?
- Which source IPs and usernames absorbed most of the failures?
- Did anything cross the line from "background noise" into a real
  brute-force burst?
- What should I check next?

## Why

Any internet-facing sshd collects a constant drizzle of failed logins.
Most of it is harmless scanning, but a genuine credential-stuffing burst
against `root` hides in the same log, in the same format. The difference
between "noise" and "incident" is mostly *rate* and *concentration* — and
`grep -c "Failed password"` cannot tell you either. This tool is the
60-second summary I run before deciding whether to dig deeper.

## Requirements

- Python 3.8+ (standard library only — no pip installs, nothing to audit)

## Usage

```sh
# Triage a log file
python3 auth_log_triage.py /var/log/auth.log

# Or pipe one in (rotated/compressed logs work fine this way)
zcat /var/log/auth.log.2.gz | python3 auth_log_triage.py -

# Catch slower scans too: lower the burst threshold
python3 auth_log_triage.py auth.log --threshold 10

# Machine-readable output for scripting
python3 auth_log_triage.py auth.log --format json
```

Options:

| Flag | Default | Meaning |
|---|---|---|
| `--format text\|json` | `text` | Output format |
| `--threshold N` | `20` | Failures inside the burst window that flag a source |
| `--window MINUTES` | `10` | Burst window length |
| `--top N` | `10` | Rows in the top-IP / top-username lists |

## Sample output

Running it against the synthetic log in `samples/auth.log.sample`
(all addresses are RFC 5737 documentation ranges):

```
auth-log-triage summary
=======================
Lines read:      66
Events parsed:   60
Skipped lines:   6 (unrecognised or non-auth lines)

Event counts
  Failed password:        44
    ... for invalid user: 12
  Invalid-user probes:    12
  Accepted:               4

Top source IPs by failures
  203.0.113.66       26
  198.51.100.140     12
  203.0.113.10       3
  198.51.100.23      2
  192.0.2.44         1

Top targeted usernames (failures)
  root               26
  ubuntu             3
  deploy             2
  operator           1
  admin              1
  oracle             1
  test               1
  guest              1
  pi                 1
  postgres           1

Suspected brute-force bursts (>= 20 failures within 10 minutes)
  203.0.113.66: peak 26 failures between Dec 03 07:12:03 and Dec 03 07:18:18; 26 total failures, first seen Dec 03 07:12:03, last seen Dec 03 07:18:18; main target: root

Suggested next checks
  - Rate-limit or temporarily block the burst source(s) at the firewall while you confirm they are not your own automation.
  - 198.51.100.23 shows both failed and accepted events -- often just a mistyped password, but verify the accepted session was yours.
  - Invalid-user probes indicate a username scan: confirm none of the probed names correspond to real accounts on this host.
  - For every account in the top-targeted list, check for an Accepted event from an unfamiliar source IP afterwards.
  - If password authentication is still enabled, moving to key-only auth plus fail2ban/sshguard turns most of this noise into a non-event.
```

Note what the sample demonstrates: the root burst (26 failures in about
6 minutes) is flagged at the default threshold, while the invalid-user
scan (12 attempts spread over ~8 minutes) is *not* — it shows up in the
top lists instead. Re-running with `--threshold 10` flags it too. The
threshold is a tuning knob, not a verdict.

## Design notes

- **Single file, standard library only.** A triage tool you run on a
  possibly-unhappy server should not need a package manager.
- **Bursts are a sliding window, not clock buckets.** For each source IP
  the tool finds the densest `--window`-minute span of failures; a burst
  that straddles an hour boundary is still one burst.
- **Malformed lines are counted, never fatal.** Real logs contain
  truncated lines, other daemons' chatter and the occasional bit of
  corruption. They land in the "skipped" count so you can see how much
  of the file the summary actually covers.
- **Suggestions are generated from findings,** not a fixed boilerplate
  list: a source with both failures and an accepted login gets called
  out by address, because that is the one pattern in a failed-login log
  that can mean an actual compromise.

## Limitations

- **Log formats vary.** The parser targets the traditional syslog sshd
  format used by Debian/Ubuntu `auth.log` and RHEL `secure`. It does not
  parse systemd journal exports, `sshd` debug output, or PAM
  `authentication failure;` lines from other services, and custom
  `LogLevel` / syslog facilities can change line shapes.
- **Syslog timestamps have no year.** Events are placed in a reference
  year purely so windows can be compared; a log spanning New Year is
  handled by a day-rollover correction, but the printed timestamps are
  only as precise as what the log itself recorded.
- **No GeoIP, no reputation lookups, no network calls at all.** Deciding
  *whose* address a burst came from is deliberately out of scope.
- **This is not an IDS.** It does not watch the log live, block anything,
  or alert. A determined attacker spreading attempts across many source
  IPs, or staying under the threshold, will not be flagged — pair it
  with fail2ban/sshguard and key-only authentication for actual defence.
- **Counts are per log file.** A burst split across a rotation boundary
  needs both files (concatenate them, or pipe them in order).

## License

MIT — see `LICENSE`.

## Author

Silas Sinclair, independent security researcher — [dawnaria.com](https://dawnaria.com)
