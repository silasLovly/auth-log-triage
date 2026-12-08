#!/usr/bin/env python3
"""
auth-log-triage -- quick triage summary for sshd authentication logs.

Reads an sshd auth log (Debian/Ubuntu ``auth.log`` or RHEL ``secure``
format) and prints a compact summary aimed at the first five minutes
after you notice a scan or brute-force wave against your own server:

  * how many failed / invalid-user / accepted events there were,
  * which source IPs and usernames absorbed most of the failures,
  * burst detection: sources that produced at least ``--threshold``
    failures inside a ``--window``-minute window (brute-force suspects),
  * a short list of suggested follow-up checks.

Standard library only. Lines that do not parse are counted and skipped,
never fatal.

Usage:
    python3 auth_log_triage.py /var/log/auth.log
    zcat /var/log/auth.log.2.gz | python3 auth_log_triage.py -
    python3 auth_log_triage.py auth.log --threshold 50 --format json
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections import Counter, defaultdict
from datetime import datetime, timedelta

# ---------------------------------------------------------------------------
# Parsing
#
# Traditional syslog timestamps carry no year ("Dec  3 07:12:03"), so events
# are placed in a fixed reference year and only ever compared with each
# other. A small rollover correction keeps a log that spans midnight (or
# New Year) ordered correctly for the burst window math.
# ---------------------------------------------------------------------------

MONTHS = {
    "Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4, "May": 5, "Jun": 6,
    "Jul": 7, "Aug": 8, "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12,
}
REFERENCE_YEAR = 2000  # leap year, so Feb 29 logs still parse

SYSLOG_RE = re.compile(
    r"^(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+"
    r"(?P<hms>\d{2}:\d{2}:\d{2})\s+\S+\s+sshd\[\d+\]:\s+(?P<msg>.*)$"
)
FAILED_RE = re.compile(
    r"^Failed \w+ for (?:(?P<invalid>invalid user) )?(?P<user>\S+) "
    r"from (?P<ip>\S+) port \d+"
)
ACCEPTED_RE = re.compile(
    r"^Accepted \w+ for (?P<user>\S+) from (?P<ip>\S+) port \d+"
)
INVALID_USER_RE = re.compile(
    r"^Invalid user (?P<user>\S+) from (?P<ip>\S+)(?: port \d+)?"
)


class Event:
    """One recognised authentication event."""

    __slots__ = ("when", "stamp", "kind", "user", "ip", "invalid_user")

    def __init__(self, when, stamp, kind, user, ip, invalid_user=False):
        self.when = when          # datetime, for window arithmetic
        self.stamp = stamp        # original "Dec  3 07:12:03" text
        self.kind = kind          # "failed" | "accepted" | "invalid_probe"
        self.user = user
        self.ip = ip
        self.invalid_user = invalid_user  # failed attempt on a non-existent user


def parse_line(line, day_offset, prev_when):
    """Parse one log line.

    Returns (event_or_None, day_offset, prev_when). ``event`` is None for
    any line that is not a recognised sshd auth event; the caller counts
    those as skipped. ``day_offset``/``prev_when`` carry the midnight
    rollover correction between calls.
    """
    match = SYSLOG_RE.match(line)
    if not match:
        return None, day_offset, prev_when
    try:
        hour, minute, second = (int(p) for p in match.group("hms").split(":"))
        when = datetime(
            REFERENCE_YEAR, MONTHS[match.group("month")], int(match.group("day")),
            hour, minute, second,
        ) + day_offset
    except (KeyError, ValueError):
        return None, day_offset, prev_when

    # If time appears to jump backwards by more than half a day, the log
    # has crossed midnight (or New Year): shift everything a day forward.
    if prev_when is not None and when < prev_when - timedelta(hours=12):
        day_offset += timedelta(days=1)
        when += timedelta(days=1)
    prev_when = when

    stamp = line[:15].strip()
    msg = match.group("msg")

    failed = FAILED_RE.match(msg)
    if failed:
        return (
            Event(when, stamp, "failed", failed.group("user"),
                  failed.group("ip"), invalid_user=bool(failed.group("invalid"))),
            day_offset, prev_when,
        )
    accepted = ACCEPTED_RE.match(msg)
    if accepted:
        return (
            Event(when, stamp, "accepted", accepted.group("user"),
                  accepted.group("ip")),
            day_offset, prev_when,
        )
    invalid = INVALID_USER_RE.match(msg)
    if invalid:
        return (
            Event(when, stamp, "invalid_probe", invalid.group("user"),
                  invalid.group("ip"), invalid_user=True),
            day_offset, prev_when,
        )
    return None, day_offset, prev_when


def parse_stream(stream):
    """Read a whole stream; return (events, lines_read, skipped_lines)."""
    events = []
    lines_read = 0
    skipped = 0
    day_offset = timedelta(0)
    prev_when = None
    for raw in stream:
        line = raw.rstrip("\n")
        if not line.strip():
            continue  # blank lines are not data, and not "malformed" either
        lines_read += 1
        event, day_offset, prev_when = parse_line(line, day_offset, prev_when)
        if event is None:
            skipped += 1
        else:
            events.append(event)
    return events, lines_read, skipped


# ---------------------------------------------------------------------------
# Analysis
# ---------------------------------------------------------------------------

def find_bursts(failures_by_ip, threshold, window_minutes):
    """Sliding-window burst detection over each source IP's failure times.

    A burst is the densest ``window_minutes``-wide window of failures from
    one IP; it is reported when that peak reaches ``threshold``.
    """
    window = timedelta(minutes=window_minutes)
    bursts = []
    for ip, stamps in failures_by_ip.items():
        stamps = sorted(stamps)
        best_count, best_start, best_end = 0, None, None
        left = 0
        for right, ts in enumerate(stamps):
            while ts - stamps[left] > window:
                left += 1
            if right - left + 1 > best_count:
                best_count = right - left + 1
                best_start, best_end = stamps[left], ts
        if best_count >= threshold:
            bursts.append({
                "ip": ip,
                "peak_failures": best_count,
                "window_start": best_start,
                "window_end": best_end,
                "total_failures": len(stamps),
            })
    bursts.sort(key=lambda b: b["peak_failures"], reverse=True)
    return bursts


def summarise(events, lines_read, skipped, threshold, window_minutes, top_n):
    """Build the summary dict shared by the text and JSON renderers."""
    failed = [e for e in events if e.kind == "failed"]
    accepted = [e for e in events if e.kind == "accepted"]
    probes = [e for e in events if e.kind == "invalid_probe"]

    failures_by_ip = defaultdict(list)
    for e in failed:
        failures_by_ip[e.ip].append(e.when)
    bursts = find_bursts(failures_by_ip, threshold, window_minutes)

    # Main target of each burst source (the account it hit most).
    for burst in bursts:
        targets = Counter(e.user for e in failed if e.ip == burst["ip"])
        burst["main_target"] = targets.most_common(1)[0][0] if targets else "-"
        burst["first_seen"] = min(failures_by_ip[burst["ip"]])
        burst["last_seen"] = max(failures_by_ip[burst["ip"]])

    failed_ips = {e.ip for e in failed}
    accepted_ips = {e.ip for e in accepted}
    both = sorted(failed_ips & accepted_ips)

    summary = {
        "lines_read": lines_read,
        "events_parsed": len(events),
        "skipped_lines": skipped,
        "counts": {
            "failed_password": len(failed),
            "failed_invalid_user": sum(1 for e in failed if e.invalid_user),
            "invalid_user_probes": len(probes),
            "accepted": len(accepted),
        },
        "top_failure_ips": Counter(e.ip for e in failed).most_common(top_n),
        "top_targeted_usernames": Counter(e.user for e in failed).most_common(top_n),
        "bursts": bursts,
        "sources_with_failures_and_accepted": both,
        "burst_threshold": threshold,
        "burst_window_minutes": window_minutes,
    }
    summary["suggested_next_checks"] = suggest_checks(summary)
    return summary


def suggest_checks(summary):
    """A short, honest follow-up list, tailored to what was actually found."""
    checks = []
    if summary["bursts"]:
        checks.append(
            "Rate-limit or temporarily block the burst source(s) at the "
            "firewall while you confirm they are not your own automation."
        )
    for ip in summary["sources_with_failures_and_accepted"]:
        checks.append(
            f"{ip} shows both failed and accepted events -- often just a "
            "mistyped password, but verify the accepted session was yours."
        )
    if summary["counts"]["invalid_user_probes"]:
        checks.append(
            "Invalid-user probes indicate a username scan: confirm none of "
            "the probed names correspond to real accounts on this host."
        )
    if summary["counts"]["failed_password"]:
        checks.append(
            "For every account in the top-targeted list, check for an "
            "Accepted event from an unfamiliar source IP afterwards."
        )
    checks.append(
        "If password authentication is still enabled, moving to key-only "
        "auth plus fail2ban/sshguard turns most of this noise into a "
        "non-event."
    )
    return checks


# ---------------------------------------------------------------------------
# Rendering
# ---------------------------------------------------------------------------

def fmt_stamp(when):
    return when.strftime("%b %d %H:%M:%S")


def render_text(s):
    out = []
    out.append("auth-log-triage summary")
    out.append("=======================")
    out.append(f"Lines read:      {s['lines_read']}")
    out.append(f"Events parsed:   {s['events_parsed']}")
    out.append(f"Skipped lines:   {s['skipped_lines']} "
               "(unrecognised or non-auth lines)")
    out.append("")
    out.append("Event counts")
    out.append(f"  Failed password:        {s['counts']['failed_password']}")
    out.append(f"    ... for invalid user: {s['counts']['failed_invalid_user']}")
    out.append(f"  Invalid-user probes:    {s['counts']['invalid_user_probes']}")
    out.append(f"  Accepted:               {s['counts']['accepted']}")
    out.append("")
    out.append("Top source IPs by failures")
    for ip, count in s["top_failure_ips"]:
        out.append(f"  {ip:<18} {count}")
    out.append("")
    out.append("Top targeted usernames (failures)")
    for user, count in s["top_targeted_usernames"]:
        out.append(f"  {user:<18} {count}")
    out.append("")
    out.append(f"Suspected brute-force bursts "
               f"(>= {s['burst_threshold']} failures within "
               f"{s['burst_window_minutes']} minutes)")
    if s["bursts"]:
        for b in s["bursts"]:
            out.append(
                f"  {b['ip']}: peak {b['peak_failures']} failures between "
                f"{fmt_stamp(b['window_start'])} and {fmt_stamp(b['window_end'])}; "
                f"{b['total_failures']} total failures, "
                f"first seen {fmt_stamp(b['first_seen'])}, "
                f"last seen {fmt_stamp(b['last_seen'])}; "
                f"main target: {b['main_target']}"
            )
    else:
        out.append("  none detected at this threshold")
    out.append("")
    out.append("Suggested next checks")
    for check in s["suggested_next_checks"]:
        out.append(f"  - {check}")
    return "\n".join(out) + "\n"


def render_json(s):
    data = dict(s)
    data["top_failure_ips"] = [
        {"ip": ip, "failures": n} for ip, n in s["top_failure_ips"]
    ]
    data["top_targeted_usernames"] = [
        {"user": user, "failures": n} for user, n in s["top_targeted_usernames"]
    ]
    data["bursts"] = [
        {
            "ip": b["ip"],
            "peak_failures": b["peak_failures"],
            "window_start": fmt_stamp(b["window_start"]),
            "window_end": fmt_stamp(b["window_end"]),
            "first_seen": fmt_stamp(b["first_seen"]),
            "last_seen": fmt_stamp(b["last_seen"]),
            "total_failures": b["total_failures"],
            "main_target": b["main_target"],
        }
        for b in s["bursts"]
    ]
    return json.dumps(data, indent=2) + "\n"


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Summarise an sshd auth log for quick triage."
    )
    parser.add_argument(
        "logfile", nargs="?", default="-",
        help="path to the auth log (default: '-' = read stdin)",
    )
    parser.add_argument(
        "--format", choices=("text", "json"), default="text",
        help="output format (default: text)",
    )
    parser.add_argument(
        "--threshold", type=int, default=20,
        help="failures within the burst window that flag a source "
             "as a brute-force suspect (default: 20)",
    )
    parser.add_argument(
        "--window", type=int, default=10,
        help="burst window length in minutes (default: 10)",
    )
    parser.add_argument(
        "--top", type=int, default=10,
        help="rows to show in the top-IP / top-username lists (default: 10)",
    )
    args = parser.parse_args(argv)

    if args.logfile == "-":
        events, lines_read, skipped = parse_stream(sys.stdin)
    else:
        try:
            stream = open(args.logfile, "r", encoding="utf-8", errors="replace")
        except OSError as exc:
            print(f"auth-log-triage: cannot open {args.logfile}: {exc}",
                  file=sys.stderr)
            return 2
        with stream:
            events, lines_read, skipped = parse_stream(stream)

    summary = summarise(events, lines_read, skipped,
                        args.threshold, args.window, args.top)
    if args.format == "json":
        sys.stdout.write(render_json(summary))
    else:
        sys.stdout.write(render_text(summary))
    return 0


if __name__ == "__main__":
    sys.exit(main())
