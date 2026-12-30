# Example investigation

This case study uses synthetic records from `fixtures/portfolio-demo.jsonl`.

## Observation

Five failed SSH authentication events from documentation address `192.0.2.44` precede a successful login for the same demo account and endpoint within ten minutes. The local correlation function returns a review lead.

## Evidence and assessment

The report links the failure and success record IDs and their timestamps. The sequence warrants review. It does not establish compromise. An analyst should confirm the account owner, authentication method, source context and related file activity using original evidence.

## Disposition

Record the analyst's assessment and any approved follow-up. No automatic response occurs. See [the example report](../examples/investigation.md).
