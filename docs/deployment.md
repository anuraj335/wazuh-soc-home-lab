# Deployment and operations

## Scope and requirements

The quick demo in the README needs only Python and Streamlit. A live lab needs a separately provisioned Ubuntu VM, Wazuh 5 and a compatible Linux agent. The reference VM used 4 vCPUs, 8 GiB RAM and a 120 GiB sparse disk. Wazuh's sizing assumes raw event indexing is disabled. Retention and event volume affect actual storage use.

Parrot is not explicitly listed on the Wazuh supported-agent platform list. Review package compatibility before installing on it. Obtain approval before changing any system configuration.

## Reproduce the isolated lab

1. Provision an Ubuntu 24.04 VM with private networking and the resources above. Bind any host SSH forward to loopback. Take a snapshot before installation.
2. Review the [official Wazuh quickstart](https://documentation.wazuh.com/current/quickstart.html) and [installation assistant reference](https://documentation.wazuh.com/current/user-manual/reference/installation-utilities/installation-assistant.html). Verify the release and requirements before proceeding. Download the assistant on the VM and inspect it before approving installation.

   ```bash
   curl -fLO https://packages.wazuh.com/production/5.x/installation-assistant/wazuh-install-5.0.0.sh
   # After review and approval, on the isolated VM only
   sudo bash ./wazuh-install-5.0.0.sh -a -id
   ```

   Store the generated credentials privately. Follow the official guidance for your version and environment. Keep the dashboard, indexer and management API off public interfaces. The reference lab accessed them through loopback SSH forwards.
3. Verify the manager, indexer and dashboard with `systemctl is-active wazuh-manager wazuh-indexer wazuh-dashboard` on the VM. Check the dashboard over a private tunnel and verify TLS.
4. Review [Linux agent installation](https://documentation.wazuh.com/current/installation-guide/wazuh-agent/wazuh-agent-package-linux.html) and [agent requirements](https://documentation.wazuh.com/current/user-manual/agent/agent-enrollment/requirements.html). Simulate package changes first. Configure journald and a dedicated FIM directory using the [FIM guide](https://documentation.wazuh.com/current/user-manual/capabilities/file-integrity/basic-settings.html). Create the directory before restarting the agent. Disable active response for this lab. Enroll with a short-lived token using the official procedure. Never publish tokens.
5. The offline planner can validate a proposed transformation of a **local copy** of the agent configuration without writing it.

   ```bash
   python3 scripts/plan-parrot-config.py --config /path/to/private/ossec.conf
   ```

   It reports validation only. Review and apply any desired changes manually after approval, with a backup and rollback plan.
6. Create a restricted indexer reader using [Wazuh RBAC guidance](https://documentation.wazuh.com/current/user-manual/user-administration/rbac.html). Grant read access to `wazuh-findings-v5-*` and `wazuh-events-v5-system-activity` only. The repository contains no account-provisioning or automatic configuration-apply scripts.
7. Put your own SSH key, verified known-hosts file and trusted indexer CA under the ignored `vm/run/` directory as `id_ed25519`, `known_hosts` and `indexer-ca.pem`. Keep permissions private. Configure the SSH user and port for your VM.

   ```bash
   export SOCLAB_VM_USER=your_vm_user
   export SOCLAB_VM_SSH_PORT=22222
   ./scripts/vm-ssh 'systemctl is-active wazuh-manager wazuh-indexer wazuh-dashboard'
   ```

8. Start `./scripts/agent-tunnel`, `./scripts/vm-dashboard` and `./scripts/indexer-tunnel` in separate terminals as needed. Each binds to host loopback. Start `./scripts/soc-console` in another terminal. The console prompts for the restricted reader unless a private credential file already exists. Never put credentials in the repository.

## Detection review

Validate the portable rule manifest locally with `python3 scripts/validate-detections.py`. This check covers structure and selected invariants only. It does not validate engine behavior or apply changes.

Use the [Wazuh detection workflow](https://documentation.wazuh.com/current/user-manual/data-analysis/detection-workflow.html) to create a custom integration, test both matching and nonmatching samples, review the complete draft-to-test and test-to-custom previews, then create a finding-only detector. Check that the proposed changes include only the intended rules, integration and necessary policy edits. Stop if any unrelated change appears. Record approval and a rollback plan before promotion. The JSON manifest is the API-oriented source; the YAML files are readable Sigma examples.

## Verify and recover

Confirm agent connectivity as well as service health. An active service can be offline when its tunnel is stopped. Review indexed sudo sessions and a benign, approved FIM file creation. The optional `scripts/check-fim PATH --wait 180` checks a lab verification filename using the private reader file at `vm/run/soc-console-credentials.json`.

Back up the VM overlay, backing image and seed after a graceful shutdown. Restore to an isolated location with backing-image paths available. Verify service health and TLS. Review the agent configuration backup before restoring it. Protect reports and define retention for your workload.

To reproduce the sanitized evidence view, start the same local server with
`SOCLAB_EVIDENCE_DEMO=1` and run `python scripts/capture-demo.py --evidence`.
The source is the committed redacted extract, not a live indexer connection.
Set the SSH environment variables in each terminal that runs a tunnel.
