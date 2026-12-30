"""Collect a bounded batch of Wazuh findings into a private local store."""
import argparse

from .indexer import fetch_alerts
from .store import save_findings


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--store", required=True, help="Private SQLite file path")
    parser.add_argument("--limit", type=int, default=200)
    args = parser.parse_args()
    findings = fetch_alerts(args.limit)
    inserted = save_findings(args.store, findings)
    print(f"Retrieved {len(findings)} findings; stored {inserted} new findings.")


if __name__ == "__main__":
    main()
