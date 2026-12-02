# Playbook: repeated authentication failures

1. Record alert ID, UTC time, host, source address, affected accounts and original events.
2. Verify that timestamps are synchronized and the source is expected; check for duplicated ingestion.
3. Review authentication successes, account changes and endpoint activity around the event. Check with the asset owner for scheduled activity or an expired service credential.
4. Classify as confirmed, benign, or inconclusive. A successful login after failures raises priority but does not prove compromise.
5. Escalate according to the organization's procedure. Do not block addresses or disable accounts without authorization.
6. Record evidence, rationale, severity, owner and next steps.

## Sample investigation (synthetic)

The sample has five failures on ubuntu-lab from 192.0.2.10 followed by a success. The separate Windows event is unrelated. The offline detector raises medium and high alerts. Classification: suspicious, unconfirmed; verify account owner and session activity. No real incident or live containment was performed.
