"""auth.log ingestion.

Parses classic rsyslog-style SSH lines, e.g.:
    Nov 29 11:40:55 victim sshd[1234]: Failed password for labuser \
        from 192.168.56.10 port 54321 ssh2
    Nov 29 11:41:01 victim sshd[1234]: Accepted password for labuser \
        from 192.168.56.10 port 54330 ssh2

Classic syslog timestamps have no year, so one is supplied by the caller
(defaults to the current UTC year) -- pass --year explicitly on the CLI if
the log is from a previous year.
"""

from __future__ import annotations

import re
from datetime import datetime, timezone
from pathlib import Path

from pyhunter.events import Event

_SYSLOG_TS = r"(?P<mon>\w{3})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})"

_FAILED_RE = re.compile(
    _SYSLOG_TS
    + r".*sshd\[\d+\]:\s+Failed password for (?:invalid user )?(?P<user>\S+)"
    r" from (?P<ip>[0-9a-fA-F:.]+) port (?P<port>\d+)"
)
_ACCEPTED_RE = re.compile(
    _SYSLOG_TS
    + r".*sshd\[\d+\]:\s+Accepted password for (?P<user>\S+)"
    r" from (?P<ip>[0-9a-fA-F:.]+) port (?P<port>\d+)"
)

_MONTHS = {
    m: i
    for i, m in enumerate(
        "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split(), start=1
    )
}


def _parse_ts(match: re.Match, year: int) -> datetime:
    mon = _MONTHS[match.group("mon")]
    day = int(match.group("day"))
    hh, mm, ss = (int(x) for x in match.group("time").split(":"))
    return datetime(year, mon, day, hh, mm, ss, tzinfo=timezone.utc)


def read_authlog(path: str | Path, year: int | None = None) -> list[Event]:
    if year is None:
        year = datetime.now(timezone.utc).year

    events: list[Event] = []
    text = Path(path).read_text(errors="replace")

    for line in text.splitlines():
        m = _FAILED_RE.search(line)
        if m:
            events.append(
                Event(
                    ts=_parse_ts(m, year),
                    event_type="auth_failure",
                    src_ip=m.group("ip"),
                    dst_ip=None,
                    extra={"user": m.group("user"), "port": int(m.group("port"))},
                    raw=line.strip(),
                )
            )
            continue

        m = _ACCEPTED_RE.search(line)
        if m:
            events.append(
                Event(
                    ts=_parse_ts(m, year),
                    event_type="auth_success",
                    src_ip=m.group("ip"),
                    dst_ip=None,
                    extra={"user": m.group("user"), "port": int(m.group("port"))},
                    raw=line.strip(),
                )
            )

    return events
