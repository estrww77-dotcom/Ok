---
name: Attack route input integrity
description: Security tool routes that trigger attacks must derive attack parameters from DB records, not client-supplied values.
---

When building routes like `POST /attacks` that launch server-side attack modules:

**Wrong:** Trusting `checkType`, `targetUrl`, `evidence` from request body.
**Correct:** Accept only `scanId` + `findingId` from client. Look up both records from DB, verify `finding.scanId === scanId`, then pass `scan.url`, `finding.checkType`, and `finding.evidence` to the attack runner.

**Why:** A client could supply a different `checkType` to run an unintended attack module, or supply crafted `evidence` strings to manipulate attack behavior. Server-side derivation ensures the attack is exactly the one the scan found, against the URL that was scanned.

**How to apply:** Parse only identifying integers from the request body; derive all semantic parameters from DB lookups with ownership verification.
