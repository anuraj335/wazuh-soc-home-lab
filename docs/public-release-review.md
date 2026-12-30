# Release review

## Changes made

- Removed instance-specific, write-capable deployment and provisioning helpers from the portfolio. The configuration planner and rule validator operate offline. Installation and promotion require manual review and approval.
- Replaced deployed rule identifiers with portable example identifiers. SSH tunnel helpers require an explicit VM user and enforce loopback forwarding and host-key verification.
- Documented the official installation workflow, prerequisites, validation and recovery steps.
- Added account-aware authentication correlation. Unknown accounts are skipped and a success resets the pending failure sequence.
- Added a sanitized extract of a verified real FIM finding, with clear provenance and redactions. Screenshots remain labeled synthetic.
- Separated indexed events, scheduled detection and findings in the architecture. Added the MIT license and direct case-study links.

## Remaining limitations

- The portfolio does not provision a VM from scratch. Follow the official installation guide and verify network isolation before applying changes.
- The offline manifest validator checks selected structure and invariants. It cannot validate the Wazuh engine or approve a live policy change. Review every live promotion preview.
- Correlation can miss events outside the bounded result window. Shared source addresses and incomplete identity fields can affect interpretation.
- Real endpoint SSH findings remain unverified. The real FIM evidence covers one file creation.
- Review the complete Git history, screenshots and any future additions for private information before publication. Automated checks cannot guarantee that a repository contains no secrets.

## Release checklist

- [ ] Run the test suite and offline manifest validator.
- [ ] Review the tracked files and Git history.
- [ ] Confirm repository visibility and license choice.
- [ ] Keep live credentials, VM images and raw reports outside Git.
