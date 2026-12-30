# Verified FIM finding

This is a sanitized extract of a real Wazuh finding from the isolated lab.
It is a transcription of the verified finding, not a dashboard screenshot.

| Field | Sanitized value |
| --- | --- |
| Evidence reference | FIM-001 (local pseudonym) |
| Observed in Wazuh | 2026-12-30, 00:03 UTC (minute precision) |
| Endpoint | lab endpoint (name redacted) |
| Action | File created |
| Path | `/var/lib/wazuh-lab/fim/verification-<redacted>.txt` |
| Normalized level | 4 |

The operator created a benign verification file. The agent had been offline
before creation and the finding appeared after the private tunnel was restored.
This verifies delivery of one file-creation finding. It does not establish
coverage for every file change or prove an incident occurred.

The original finding ID, exact filename, endpoint name and subsecond timestamp
remain private. The evidence reference above is a pseudonym.
