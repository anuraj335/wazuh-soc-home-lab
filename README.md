# Wazuh SOC Home Lab

A local security operations lab combining Wazuh 5, a Parrot OS endpoint, a Python analysis pipeline and a Streamlit analyst console. The lab demonstrates how endpoint telemetry becomes searchable findings and an analyst-reviewed investigation report.

**Focus:** defensive monitoring · detection engineering · Python · SIEM operations · local AI

## Architecture

![Lab architecture](docs/images/architecture.svg)

The Wazuh server runs in an Ubuntu VM. Private SSH forwards connect the endpoint and analyst tools to the VM over loopback. The indexer provides the searchable event and finding stores. The optional local Ollama integration explains selected findings with a locally installed model.

## Screenshots

These screenshots show the actual Streamlit application running with **synthetic demonstration records**.

### Analyst overview

![Streamlit overview showing severity distribution and an authentication correlation](docs/images/console-overview.png)

### Investigation workspace

![Streamlit investigation report preview](docs/images/investigation-view.png)

### Sanitized real finding

![Streamlit rendering of a sanitized real Wazuh FIM finding](docs/images/verified-fim-console.png)

This view renders a redacted extract of one verified Wazuh finding in the custom
console. It is not a screenshot of the Wazuh dashboard. See the
[provenance and limitations](examples/verified-fim-evidence.md).


## Workflow

1. **Collect** — The Wazuh agent collects configured system logs and monitors selected file paths.
2. **Process** — Wazuh normalizes events and runs enabled detection rules through its indexer-side detectors.
3. **Review** — Search findings in Wazuh or load bounded, read-only results in the Python console.
4. **Correlate** — Review a lead when five distinct authentication failures precede a success from the same account, source and endpoint within ten minutes.
5. **Investigate** — Select evidence, optionally request a local AI explanation, and export a Markdown report.
6. **Decide** — Validate the original evidence and record an analyst decision. No automatic blocking or remediation is enabled.

```mermaid
flowchart LR
  A[Endpoint logs and file changes] --> B[Wazuh agent]
  B --> C[Private SSH tunnel]
  C --> D[Wazuh manager]
  D --> E[Normalize events]
  E --> F[Event indices]
  F --> G[Scheduled detectors]
  G --> H[Finding indices]
  F --> I[Wazuh dashboard]
  H --> I
  F --> J[Python and Streamlit]
  H --> J
  J --> K[Optional local Ollama]
  J --> L[Markdown report]
```

## Quick start with synthetic data

Requires Python 3.13 or a compatible recent Python version.

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
SOCLAB_PORTFOLIO_DEMO=1 streamlit run dashboard.py --server.address 127.0.0.1 --browser.gatherUsageStats false
```

Open http://127.0.0.1:8501. Select **Investigation** to preview the correlated sequence and download a report. No Wazuh server or AI model is required for the demo.

```bash
python -m soclab.cli --file fixtures/portfolio-demo.jsonl
python -m soclab.cli --file fixtures/portfolio-demo.jsonl --report /tmp/soc-demo-report.md
python -m unittest discover -s tests -v
```

Report files are created with owner-only permissions and must not already exist.

## Live lab

See [deployment and operations](docs/deployment.md) for the VM design, official Wazuh installation references, endpoint configuration, private access and recovery. The tunnel helpers assume a separately provisioned lab VM. Configuration planners and rule validation run offline. System installation and rule promotion require manual review and approval.

For a configured lab, run the private tunnels in separate terminals, then launch the console.

```bash
./scripts/agent-tunnel
./scripts/indexer-tunnel
./scripts/soc-console
```

Set `SOCLAB_VM_USER` and optionally `SOCLAB_VM_SSH_PORT` before starting tunnels. The console uses an owner-only credential file under the ignored `vm/run/` directory, or prompts for a restricted reader. It verifies the indexer TLS certificate. See [deployment notes](docs/deployment.md) for prerequisites. Keep tunnels bound to loopback.

## Project layout

| Path | Purpose |
| --- | --- |
| `dashboard.py` | Streamlit analyst workspace |
| `soclab/` | Indexer client, normalization, correlation, reports, local AI and SQLite storage |
| `detections/` | Wazuh 5 Sigma rules for SSH failure and root login |
| `fixtures/` | Synthetic records for testing and screenshots |
| `scripts/` | Offline planning, private tunnels and verification helpers |
| `tests/` | Unit and Streamlit rendering tests |
| `docs/` | Architecture, deployment, case study and screenshots |
| `examples/` | Synthetic investigation report |

## Verification and scope

- The lab verified a real Parrot file-creation finding and indexed sudo session events.
- SSH rule matching passed synthetic Wazuh Log test cases. Real endpoint SSH findings remain unverified.
- The local AI integration was tested with an installed Ollama model. Explanations require analyst review.
- Vulnerability detection is unconfigured. Parrot is not explicitly listed as a supported Wazuh agent platform.
- The console uses bounded searches. Correlation requires a username and resets failures after a success. Missing usernames are skipped. A shared source IP or an incomplete window can still affect interpretation. Select Authentication events to include outcomes without findings.

## Evidence and résumé

- [Sanitized real FIM finding](examples/verified-fim-evidence.md)
- [Synthetic investigation case study](docs/case-study.md)
- [Résumé entry](docs/resume.md)
- [MIT license](LICENSE)

## Security and privacy

This repository excludes VM disks, keys, credentials, private reports and live logs. Use a dedicated read-only indexer account. Keep credentials outside source control, verify TLS, review exported evidence before sharing and obtain approval before system changes. AI explanations are untrusted and may require further redaction.

## References

- [Wazuh quickstart](https://documentation.wazuh.com/current/quickstart.html)
- [Wazuh FIM configuration](https://documentation.wazuh.com/current/user-manual/capabilities/file-integrity/basic-settings.html)
- [Wazuh detection workflow](https://documentation.wazuh.com/current/user-manual/data-analysis/detection-workflow.html)
- [Wazuh rules](https://documentation.wazuh.com/current/user-manual/data-analysis/rules.html)
