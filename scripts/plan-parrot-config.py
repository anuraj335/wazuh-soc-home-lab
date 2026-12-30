#!/usr/bin/env python3
"""Validate a proposed Wazuh agent configuration without writing files."""
import argparse
import re
import xml.etree.ElementTree as ET
from pathlib import Path

FIM = "/var/lib/wazuh-lab/fim"


def configure(text):
    # Wazuh permits several ossec_config blocks. Preserve existing formatting.
    root = ET.fromstring("<root>" + text + "</root>")
    blocks = root.findall("ossec_config")
    if not blocks:
        raise ValueError("No ossec_config block found")
    checks = root.findall(".//syscheck")
    if len(checks) > 1:
        raise ValueError("Multiple syscheck sections need manual review")
    if FIM in text:
        raise ValueError("Lab FIM path already configured; review before reapplying")
    if checks:
        if (checks[0].findtext("disabled") or "").strip() == "yes":
            raise ValueError("Existing FIM is disabled; review before changing it")
        pattern = r"</syscheck\s*>"
        text, count = re.subn(pattern, f'  <directories realtime="yes">{FIM}</directories>\n</syscheck>', text)
        if count != 1:
            raise ValueError("Cannot safely locate syscheck section")
        extra = ""
    else:
        extra = f'<syscheck>\n  <disabled>no</disabled>\n  <directories realtime="yes">{FIM}</directories>\n</syscheck>\n'
    journal = any((node.text or "").strip() == "journald"
                  for node in root.findall(".//localfile/location"))
    if not journal:
        extra += '<localfile>\n  <log_format>journald</log_format>\n  <location>journald</location>\n</localfile>\n'
    responses = root.findall(".//active-response")
    if not responses:
        extra += '<active-response>\n  <disabled>yes</disabled>\n</active-response>\n'
    else:
        if len(responses) != 1 or len(responses[0].findall("disabled")) > 1:
            raise ValueError("Multiple active-response settings need manual review")
        pattern = r"<active-response\s*>(.*?)</active-response\s*>"
        matches = list(re.finditer(pattern, text, re.DOTALL))
        if len(matches) != 1:
            raise ValueError("Cannot safely locate active-response section")
        match = matches[0]
        body = match.group(1)
        if responses[0].find("disabled") is None:
            body = "\n  <disabled>yes</disabled>" + body
        else:
            body, count = re.subn(r"(<disabled\s*>).*?(</disabled\s*>)",
                                  r"\g<1>yes\g<2>", body, flags=re.DOTALL)
            if count != 1:
                raise ValueError("Cannot safely disable active response")
        text = text[:match.start(1)] + body + text[match.end(1):]
    if extra:
        pos = text.rfind("</ossec_config>")
        if pos < 0:
            raise ValueError("Cannot locate closing ossec_config")
        text = text[:pos] + extra + text[pos:]
    ET.fromstring("<root>" + text + "</root>")
    return text


def main():
    parser = argparse.ArgumentParser(description="Preview a proposed agent configuration locally.")
    parser.add_argument("--config", type=Path, required=True, help="Local copy of ossec.conf")
    args = parser.parse_args()
    configure(args.config.read_text())
    print("Proposed FIM, journald and active-response settings validated. No files changed.")
    print("Review the original configuration and apply changes manually after approval.")


if __name__ == "__main__":
    main()
