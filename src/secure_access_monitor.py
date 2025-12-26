
import json
import sys
from dataclasses import dataclass
from datetime import datetime, timedelta, time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import yaml

# Requires: pywin32
import win32evtlog


# Windows Security Event IDs
EVENT_LOGON_SUCCESS = 4624
EVENT_LOGON_FAILED = 4625
EVENT_LOGOFF = 4634

SECURITY_LOG_NAME = "Security"


@dataclass
class Policy:
    timezone: str
    allowed_users: List[str]
    allowed_hosts: List[str]
    allowed_start: time
    allowed_end: time
    rules_alert_on: List[str]
    failed_count: int
    failed_window_minutes: int
    log_level: str


def _parse_hhmm(value: str) -> time:
    hh, mm = value.split(":")
    return time(int(hh), int(mm))


def load_policy(path: Path) -> Policy:
    data = yaml.safe_load(path.read_text(encoding="utf-8"))

    tz = data.get("monitoring", {}).get("timezone", "Europe/London")

    allowed_users = [u.strip().upper() for u in (data.get("allowed_users") or [])]
    allowed_hosts = [h.strip().upper() for h in (data.get("allowed_hosts") or [])]

    allowed_hours = data.get("allowed_hours", {}) or {}
    start_s = allowed_hours.get("start", "07:00")
    end_s = allowed_hours.get("end", "18:00")

    rules = data.get("rules", {}).get("alert_on", []) or []

    thresholds = data.get("thresholds", {}).get("failed_logins", {}) or {}
    failed_count = int(thresholds.get("count", 5))
    failed_window = int(thresholds.get("window_minutes", 10))

    log_level = data.get("logging", {}).get("level", "INFO").upper()

    return Policy(
        timezone=tz,
        allowed_users=allowed_users,
        allowed_hosts=allowed_hosts,
        allowed_start=_parse_hhmm(start_s),
        allowed_end=_parse_hhmm(end_s),
        rules_alert_on=[r.strip() for r in rules],
        failed_count=failed_count,
        failed_window_minutes=failed_window,
        log_level=log_level,
    )


def write_jsonl(path: Path, obj: Dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as f:
        f.write(json.dumps(obj, ensure_ascii=False) + "\n")


def within_allowed_hours(local_dt: datetime, policy: Policy) -> bool:
    t = local_dt.time()
    return policy.allowed_start <= t <= policy.allowed_end


def read_security_events_since(since: datetime, max_events: int = 5000) -> List[Tuple[int, datetime, List[str]]]:
    """
    Reads Windows Security event log newest->oldest and stops when older than 'since'.
    Returns list of (event_id, time_generated, inserts).
    """
    handle = win32evtlog.OpenEventLog(None, SECURITY_LOG_NAME)
    flags = win32evtlog.EVENTLOG_BACKWARDS_READ | win32evtlog.EVENTLOG_SEQUENTIAL_READ

    results: List[Tuple[int, datetime, List[str]]] = []
    count = 0

    while True:
        records = win32evtlog.ReadEventLog(handle, flags, 0)
        if not records:
            break

        for ev in records:
            count += 1
            if count > max_events:
                win32evtlog.CloseEventLog(handle)
                return results

            event_id = ev.EventID & 0xFFFF
            ts = ev.TimeGenerated

            if ts < since:
                win32evtlog.CloseEventLog(handle)
                return results

            inserts = [s for s in (ev.StringInserts or []) if isinstance(s, str)]
            results.append((event_id, ts, inserts))

    win32evtlog.CloseEventLog(handle)
    return results


def guess_username(inserts: List[str]) -> Optional[str]:
    # Best-effort: first "normal-looking" token
    for s in inserts:
        t = s.strip()
        if not t:
            continue
        u = t.upper()

        # Skip obvious noise
        if u in {"-", "SYSTEM", "ANONYMOUS LOGON"}:
            continue
        if "$" in u:  # machine accounts
            continue

        # DOMAIN\user -> take user
        if "\\" in t:
            parts = t.split("\\", 1)
            if len(parts) == 2 and parts[1]:
                return parts[1]
            continue

        return t
    return None


def guess_host(inserts: List[str]) -> Optional[str]:
    # Hostnames often show up in inserts; we accept something with letters/numbers and '-' and no spaces
    for s in inserts:
        t = s.strip()
        if not t or " " in t:
            continue
        if any(c.isalpha() for c in t) and any(c.isdigit() for c in t):
            return t
        if "-" in t and any(c.isalpha() for c in t):
            return t
    return None


def guess_ip(inserts: List[str]) -> Optional[str]:
    for s in inserts:
        t = s.strip()
        if t.count(".") == 3:
            parts = t.split(".")
            if all(p.isdigit() and 0 <= int(p) <= 255 for p in parts):
                return t
    return None


def alert(alerts_path: Path, kind: str, severity: str, details: Dict[str, Any]) -> None:
    write_jsonl(alerts_path, {
        "ts_utc": datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%SZ"),
        "kind": kind,
        "severity": severity,
        "details": details,
    })


def main() -> int:
    base = Path(__file__).resolve().parents[1]
    policy_path = base / "config" / "policy.yml"

    if not policy_path.exists():
        print(f"[ERROR] Missing policy file: {policy_path}")
        return 2

    policy = load_policy(policy_path)

    # Look back window (MVP)
    since = datetime.now() - timedelta(hours=24)

    events_path = base / "logs" / "access_events.jsonl"
    alerts_path = base / "alerts" / "alerts.jsonl"

    raw = read_security_events_since(since)
    raw.sort(key=lambda x: x[1])  # chronological

    failed_attempts: List[Tuple[datetime, str]] = []
    seen_success: List[Dict[str, Any]] = []

    for event_id, ts, inserts in raw:
        if event_id not in {EVENT_LOGON_SUCCESS, EVENT_LOGON_FAILED, EVENT_LOGOFF}:
            continue

        user = (guess_username(inserts) or "UNKNOWN").upper()
        host = (guess_host(inserts) or "UNKNOWN").upper()
        ip = guess_ip(inserts)

        record = {
            "ts_utc": ts.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "event_id": event_id,
            "username": user,
            "host": host,
            "source_ip": ip,
        }
        write_jsonl(events_path, record)

        # Unknown user / host alerts (only on success)
        if event_id == EVENT_LOGON_SUCCESS:
            seen_success.append(record)

            if "unknown_user" in policy.rules_alert_on and user not in policy.allowed_users:
                alert(alerts_path, "UNKNOWN_USER", "HIGH", record)

            if "unknown_host" in policy.rules_alert_on and host not in policy.allowed_hosts:
                alert(alerts_path, "UNKNOWN_HOST", "MEDIUM", record)

            # After-hours check (using local time of the machine as approximation)
            if "after_hours_access" in policy.rules_alert_on:
                local_dt = ts  # TimeGenerated is local time on Windows
                if not within_allowed_hours(local_dt, policy):
                    alert(alerts_path, "AFTER_HOURS_ACCESS", "MEDIUM", record)

        # Failed login burst detection
        if event_id == EVENT_LOGON_FAILED:
            failed_attempts.append((ts, user))

    # Burst logic: N failures within M minutes for same user
    if "failed_login_burst" in policy.rules_alert_on and failed_attempts:
        window = timedelta(minutes=policy.failed_window_minutes)
        by_user: Dict[str, List[datetime]] = {}
        for ts, user in failed_attempts:
            by_user.setdefault(user, []).append(ts)

        for user, times in by_user.items():
            times.sort()
            for i in range(len(times)):
                j = i
                while j < len(times) and times[j] - times[i] <= window:
                    j += 1
                if (j - i) >= policy.failed_count:
                    alert(alerts_path, "FAILED_LOGIN_BURST", "HIGH", {
                        "username": user,
                        "count": (j - i),
                        "window_minutes": policy.failed_window_minutes,
                        "first_ts_utc": times[i].strftime("%Y-%m-%dT%H:%M:%SZ"),
                        "last_ts_utc": times[j - 1].strftime("%Y-%m-%dT%H:%M:%SZ"),
                    })
                    break

    print("[OK] Sierra-4 ran successfully.")
    print(f"Logs:   {events_path}")
    print(f"Alerts: {alerts_path}")
    print(f"Success events seen: {len(seen_success)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
