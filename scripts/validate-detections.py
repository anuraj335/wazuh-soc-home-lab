#!/usr/bin/env python3
"""Validate the portable rule manifest offline. Never connects or writes."""
import json
from pathlib import Path
import sys
import uuid


def validate(rules):
    if not isinstance(rules, list) or not rules:
        raise ValueError("Expected a nonempty rule list")
    ids, titles = set(), set()
    for rule in rules:
        ident = str(uuid.UUID(rule["sigma_id"]))
        title = rule["metadata"]["title"]
        if ident in ids or not title or title in titles:
            raise ValueError("Duplicate ID or title")
        ids.add(ident)
        titles.add(title)
        if rule["logsource"]["product"] != "home-ssh-auth":
            raise ValueError("Unexpected integration name")
        detection = rule["detection"]
        if detection["condition"] != "selection" or not detection["selection"]:
            raise ValueError("Expected a nonempty selection")
        if detection["selection"].get("wazuh.integration.name") != "system-auth":
            raise ValueError("Expected system-auth events")
    return len(rules)


if __name__ == "__main__":
    path = Path(__file__).resolve().parents[1] / "detections/ssh-rules.json"
    try:
        print(f"Validated {validate(json.loads(path.read_text()))} rules offline.")
    except (ValueError, KeyError, TypeError) as exc:
        sys.exit(f"Invalid manifest: {exc}")
