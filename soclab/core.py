"""Bounded alert ingestion and deterministic SOC summaries."""
import json
import re
from collections import Counter, defaultdict, deque
from datetime import datetime, timezone
from pathlib import Path

MAX_LINE = 1_000_000
SECRET = re.compile(r"(?i)(\b(?:password|passwd|token|api[_-]?key|authorization|secret)\s*[:=]\s*)(?:Bearer\s+)?[^\s,;]+")
BEARER = re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]+")


def redact(value):
    """Best-effort masking. Review sensitive data before sharing."""
    if value is None:
        return ""
    return BEARER.sub("[REDACTED]", SECRET.sub(r"\1[REDACTED]", str(value)))


def read_jsonl(path):
    """Read newline-delimited objects, rejecting malformed or oversized records."""
    with Path(path).open(encoding="utf-8") as stream:
        line_number = 0
        while True:
            line = stream.readline(MAX_LINE + 1)
            if not line:
                break
            line_number += 1
            if len(line) > MAX_LINE:
                raise ValueError(f"Record {line_number} exceeds size limit")
            if not line.strip():
                continue
            try:
                item = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValueError(f"Invalid JSON on line {line_number}") from exc
            if not isinstance(item, dict):
                raise ValueError(f"Record {line_number} must be an object")
            yield normalize(item)


def mapping(value):
    return value if isinstance(value, dict) else {}


def normalize(item):
    """Accept legacy alert fields and common normalized finding fields."""
    source = mapping(item.get("_source")) or item
    wazuh = mapping(source.get("wazuh"))
    rule = mapping(wazuh.get("rule")) or mapping(source.get("rule"))
    agent = mapping(wazuh.get("agent")) or mapping(source.get("agent"))
    event = mapping(source.get("event"))
    host = mapping(source.get("host"))
    data = mapping(source.get("data"))
    src = mapping(source.get("source"))
    user = mapping(source.get("user"))
    level = rule.get("level", source.get("level", 0))
    levels = {"informational": 0, "low": 4, "medium": 8, "high": 12, "critical": 15}
    level = levels.get(str(level).lower(), level)
    try:
        level = int(level)
    except (ValueError, TypeError):
        level = 0
    return {
        "id": redact(item.get("_id", source.get("id", ""))),
        "index": redact(item.get("_index", "")),
        "timestamp": redact(source.get("@timestamp", source.get("timestamp", ""))),
        "agent": redact(agent.get("name", host.get("name", host.get("hostname", "unknown")))),
        "rule_id": redact(rule.get("id", "")),
        "level": level,
        "description": redact(rule.get("title", rule.get("description", source.get("description", event.get("reason", "Unclassified finding"))))),
        "source_ip": redact(data.get("srcip", src.get("ip", ""))),
        "action": redact(event.get("action", "")),
        "username": redact(user.get("name", data.get("dstuser", ""))),
        "event_id": redact(mapping(wazuh.get("event")).get("id", event.get("id", ""))),
    }


def summarize(alerts):
    return {
        "total": len(alerts),
        "by_level": dict(sorted(Counter(a["level"] for a in alerts).items())),
        "by_agent": dict(Counter(a["agent"] for a in alerts).most_common()),
        "high_priority": sum(a["level"] >= 12 for a in alerts),
    }


def correlate_auth(alerts, threshold=5, window_seconds=600):
    """Flag a success after failures for the same endpoint, source and account."""
    if threshold < 1 or window_seconds < 1:
        raise ValueError("Threshold and window must be positive")
    events = []
    seen = set()
    for alert in alerts:
        if alert.get("action") not in ("authentication-failure", "logged-in"):
            continue
        if (not alert.get("source_ip") or not alert.get("username")
                or alert.get("agent") in ("", "unknown", None)):
            continue
        try:
            stamp = datetime.fromisoformat(alert["timestamp"].replace("Z", "+00:00"))
            if stamp.tzinfo is None:
                continue
        except (KeyError, ValueError, TypeError):
            continue
        event_id = alert.get("event_id") or alert.get("id")
        if not event_id:
            continue
        identity = (alert["agent"], event_id)
        if identity in seen:
            continue
        seen.add(identity)
        events.append((stamp, alert))
    failures = defaultdict(deque)
    matches = []
    for stamp, alert in sorted(events, key=lambda pair: pair[0]):
        key = (alert["agent"], alert["source_ip"], alert["username"])
        queue = failures[key]
        while queue and (stamp - queue[0][0]).total_seconds() > window_seconds:
            queue.popleft()
        if alert["action"] == "authentication-failure":
            queue.append((stamp, alert.get("id", "")))
        else:
            if len(queue) >= threshold and queue[-1][0] < stamp:
                matches.append({"agent": key[0], "source_ip": key[1], "username": key[2],
                                "success_id": alert.get("id", ""),
                                "failure_ids": [entry[1] for entry in queue],
                                "timestamp": alert["timestamp"]})
            queue.clear()
    return matches


def report(alerts):
    """Produce a text report without treating alert text as instructions."""
    lines = ["# SOC investigation report", "", "Generated (UTC) " + datetime.now(timezone.utc).isoformat(),
             "", f"Findings reviewed {len(alerts)}", "", "## Evidence"]
    for a in sorted(alerts, key=lambda x: x["level"], reverse=True):
        lines.append(f"- ID {a['id'] or 'unavailable'} | {a['timestamp']} | {a['agent']} | level {a['level']} | {a['description']}")
    matches = correlate_auth(alerts)
    if matches:
        lines += ["", "## Authentication correlations"]
        for match in matches:
            lines.append(f"- {match['agent']} / {match['source_ip']} / {match['username']}: {len(match['failure_ids'])} failures before success {match['success_id']}")
    lines += ["", "## Assessment", "Findings require analyst validation. Severity alone does not establish compromise.",
              "", "## Next steps", "- Review original evidence and confirm the affected endpoint.",
              "- Correlate relevant authentication and file events before determining impact.",
              "- Record decisions and obtain approval for any remediation."]
    return "\n".join(lines) + "\n"
