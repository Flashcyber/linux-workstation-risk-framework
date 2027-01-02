# Case Study: When a PASS Wasn't Proof

**In short:** My workstation audit reported five passes. When I tested the audit itself, I found it could report PASS for checks it had never run. I rebuilt it, ran it again, and it found two real control gaps, which I fixed and verified.

| | December 27 | December 31, first run of the new audit | December 31, after fixes |
| :--- | :--- | :--- | :--- |
| Controls checked | 5 of 6 | 6 of 6 | 6 of 6 |
| Result | 5 PASS | 4 PASS, 2 FAIL | 6 PASS |
| Automated tests of the audit | 0 | 7 | 7 |

## The problem

The audit checks a hardened Linux workstation against a risk register mapped to NIST SP 800-53 and CIS. I had already published its results when an AI-assisted review raised a basic assurance question: **would this report look any different if a control were broken?**

To find out, I ran the original and rebuilt versions against the same simulated conditions:

| Simulated condition | Original audit | Rebuilt audit |
| :--- | :--- | :--- |
| No administrator access, so the sudo rule can't be read | PASS | WARN |
| Sudo rule grants unrestricted passwordless access | PASS | FAIL |
| Firewall allows all inbound traffic by default | PASS | FAIL |
| Only a USB drive is encrypted, not the system disk | PASS | FAIL |
| Script is writable by every user | FAIL, but the public report still said "Verified" | FAIL, with the actual setting shown |

The cause was simple. Skipped checks counted as passes, some tests were too shallow, and the public evidence was fixed text instead of the real result.

## What I changed

- **PASS now means the whole check ran and met its criteria.** Incomplete checks return WARN.
- **Public evidence comes from the actual results**, so a failure can't be described as a success.
- **The sixth control is now automated:** a scan for private identifiers in every file I publish, including inside spreadsheets.
- **Regression tests run on every push**, so these mistakes can't quietly return.

## What the new audit found

1. **A sudo rule was broader than my own standard.** It allowed the right three commands, but as any user instead of only `root`, and its file permissions didn't match my documentation. The practical risk was low. I corrected both.
2. **Two broad firewall rules were back, days after I had removed them.** They let any Python script, and anything using `curl`, reach the internet without approval. One lined up with a scheduled job, so I replaced it with two much narrower rules: Python can reach the one website that job checks, and can look up website addresses. I removed the other. My first theory was that these were old settings I had never reviewed. Their creation records showed otherwise: both were new, made two and four days after my cleanup, most likely by choosing "always" on a firewall prompt. The real gap was approving permanent exceptions with no owner, reason or review date.

I ran the audit again and all six controls passed.

## What I learned

- **Test the control test.** An audit that can't fail isn't evidence.
- **"Not tested" is a result.** Reporting it as a pass hides risk from the people relying on the report.
- **Hardening drifts.** One quick approval can undo a control. Permanent exceptions need an owner, a reason and a review date. I now keep them in an [exception log](exception-log.md).
- **Check the theory against the evidence.** My first explanation sounded reasonable, and a timestamp proved it wrong.

## Limits

This is one personal workstation, not an enterprise environment. The audit reports a point in time, and it checks only the six controls in the risk register. The comparison table uses simulated inputs, not live misconfigurations.

AI assistance helped me review the audit and wrote most of the rebuilt code. I ran the checks on my own system, made the configuration changes and verified the results. [How I use AI, and the checks I put around it](ai-assisted-development.md).

## See the evidence

- [Current public report](../sample-reports/sample_compliance_report.csv)
- [Audit script](../scripts/audit_posture.py) and [regression tests](../tests/test_audit_posture.py)
- [The commit that made these changes](https://github.com/Flashcyber/linux-workstation-risk-framework/commit/06d6ddd)
