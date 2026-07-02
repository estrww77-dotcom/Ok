---
name: Drizzle execute rows
description: db.execute() with drizzle-orm/node-postgres returns a QueryResult object, not an iterable — use .rows[0] not array destructuring.
---

`db.execute<T>(sql\`...\`)` with the `drizzle-orm/node-postgres` adapter returns a `QueryResult<T>` (the pg `QueryResult` type). It is NOT iterable.

**Wrong (causes TS2488 at compile time, runtime crash):**
```typescript
const [row] = await db.execute<{ count: string }>(sql`SELECT COUNT(*) FROM t`);
```

**Correct:**
```typescript
const result = await db.execute<{ count: string }>(sql`SELECT COUNT(*) FROM t`);
const row = result.rows[0];
```

**Why:** The TypeScript error `Type 'QueryResult<...>' must have a '[Symbol.iterator]()' method` is the symptom. The fix is straightforward but easy to forget since `db.select()` and `db.query.*` DO return arrays.

**How to apply:** Whenever writing raw SQL with `db.execute()`, always access `.rows` on the result before indexing or iterating.
