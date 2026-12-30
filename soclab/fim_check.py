"""Check for an approved lab FIM finding using read-only indexer access."""
import argparse
import re
import time

from .indexer import _search
from .core import report
from .reports import write_private_report


def check(path):
    if not re.fullmatch(r"/var/lib/wazuh-lab/fim/verification-[0-9]+\.txt", path):
        raise ValueError("Expected a lab verification file path")
    return _search(100, index="wazuh-findings-v5-*",
                   query={"term": {"file.path": path}})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("path")
    parser.add_argument("--wait", type=int, default=0, help="Seconds to wait, at most 300")
    parser.add_argument("--report", help="Create a new private Markdown report on success")
    args = parser.parse_args()
    deadline = time.monotonic() + max(0, min(args.wait, 300))
    while True:
        findings = check(args.path)
        if findings:
            print(f"Verified {len(findings)} matching FIM finding(s).")
            if args.report:
                write_private_report(args.report, report(findings))
            return 0
        if time.monotonic() >= deadline:
            print("No matching finding yet. Check the filename, time range and FIM status.")
            return 1
        time.sleep(min(10, max(0, deadline - time.monotonic())))


if __name__ == "__main__":
    raise SystemExit(main())
