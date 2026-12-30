# SOC investigation report

Generated (UTC) 2026-12-30T00:29:00.209096+00:00

Findings reviewed 6

## Evidence
- ID demo-005 | 2026-01-15T09:05:00Z | demo-parrot | level 12 | Successful login after repeated failures
- ID demo-004 | 2026-01-15T09:04:00Z | demo-parrot | level 8 | SSH authentication failure
- ID demo-003 | 2026-01-15T09:03:00Z | demo-parrot | level 8 | SSH authentication failure
- ID demo-002 | 2026-01-15T09:02:00Z | demo-parrot | level 8 | SSH authentication failure
- ID demo-001 | 2026-01-15T09:01:00Z | demo-parrot | level 8 | SSH authentication failure
- ID demo-000 | 2026-01-15T09:00:00Z | demo-parrot | level 8 | SSH authentication failure

## Authentication correlations
- demo-parrot / 192.0.2.44 / labuser: 5 failures before success demo-005

## Assessment
Findings require analyst validation. Severity alone does not establish compromise.

## Next steps
- Review original evidence and confirm the affected endpoint.
- Correlate relevant authentication and file events before determining impact.
- Record decisions and obtain approval for any remediation.
