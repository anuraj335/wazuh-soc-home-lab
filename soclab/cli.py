import argparse
import json
from pathlib import Path

from .core import correlate_auth, read_jsonl, report, summarize
from .indexer import fetch_alerts, fetch_system_events
from .reports import write_private_report


def main():
    parser = argparse.ArgumentParser(description="Read-only SOC analysis")
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--file")
    source.add_argument("--indexer", action="store_true")
    source.add_argument("--system-events", action="store_true")
    source.add_argument("--auth-events", action="store_true")
    parser.add_argument("--limit", type=int, default=200)
    parser.add_argument("--report", type=Path)
    args = parser.parse_args()
    if args.indexer:
        alerts = fetch_alerts(args.limit)
    elif args.system_events or args.auth_events:
        alerts = fetch_system_events(args.limit, auth_only=args.auth_events)
    else:
        alerts = list(read_jsonl(args.file))
    print(json.dumps({**summarize(alerts), "authentication_correlations": correlate_auth(alerts)}, indent=2))
    if args.report:
        write_private_report(args.report, report(alerts))


if __name__ == "__main__":
    main()
