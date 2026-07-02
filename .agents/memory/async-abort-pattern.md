---
name: Async abort pattern
description: Fire-and-forget async tasks need a DB-polled abort sentinel so DELETE requests can actually stop execution.
---

For long-running async operations stored in a DB (scans, attacks, jobs):

**Problem:** `DELETE /attacks/:id` sets `status = "aborted"` in DB, but the async function running `runAttack()` has no knowledge of this and continues to completion, overwriting `status` with "completed"/"failed".

**Solution:**
1. Define a sentinel error class: `class AttackAbortedError extends Error {}`
2. In `appendOutput(attackId, line)`, query DB status; if "aborted", throw `AttackAbortedError` before writing.
3. In the `log` helper inside `runAttack`, re-throw `AttackAbortedError` (don't swallow it).
4. In the outer try/catch of `runAttack`, check `if (err instanceof AttackAbortedError) return;` — skip all status update DB writes so "aborted" is preserved.

**Why:** Without the re-throw + sentinel pattern, the abort is cosmetic — the task runs to completion and the final `db.update(...status:"completed")` overwrites the "aborted" state. Every `await log()` call inside an attack phase already yields to the event loop, making it a natural abort checkpoint.

**How to apply:** Use this pattern for any fire-and-forget DB-tracked task where cancellation must be real, not just a UI label.
