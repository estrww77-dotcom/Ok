import { Router, type IRouter } from "express";
import { eq, and } from "drizzle-orm";
import { db, attacksTable, findingsTable, scansTable } from "@workspace/db";
import { isTargetAllowed } from "../lib/scanner";
import { runAttack, type AttackConfig } from "../lib/attacker";
import { logger } from "../lib/logger";

const router: IRouter = Router();

// POST /attacks — start a new attack against a finding
router.post("/attacks", async (req, res): Promise<void> => {
  const { scanId, findingId, config: rawConfig } = req.body as {
    scanId?: unknown;
    findingId?: unknown;
    config?: unknown;
  };

  // Sanitize optional visual-attack config — only safe string fields accepted
  const config: AttackConfig | undefined = rawConfig && typeof rawConfig === "object" ? {
    message: typeof (rawConfig as Record<string, unknown>).message === "string"
      ? ((rawConfig as Record<string, unknown>).message as string).slice(0, 300).replace(/[<>]/g, "")
      : undefined,
    alias: typeof (rawConfig as Record<string, unknown>).alias === "string"
      ? ((rawConfig as Record<string, unknown>).alias as string).slice(0, 50).replace(/[<>]/g, "")
      : undefined,
    theme: (["red", "green", "blue", "matrix"] as const).includes(
      (rawConfig as Record<string, unknown>).theme as "red" | "green" | "blue" | "matrix"
    ) ? (rawConfig as Record<string, unknown>).theme as "red" | "green" | "blue" | "matrix" : undefined,
    imageUrl: typeof (rawConfig as Record<string, unknown>).imageUrl === "string"
      ? ((rawConfig as Record<string, unknown>).imageUrl as string).slice(0, 500)
      : undefined,
  } : undefined;

  const parsedScanId = typeof scanId === "number" ? scanId : parseInt(String(scanId ?? ""), 10);
  const parsedFindingId = typeof findingId === "number" ? findingId : parseInt(String(findingId ?? ""), 10);

  if (isNaN(parsedScanId) || isNaN(parsedFindingId)) {
    res.status(400).json({ error: "scanId and findingId are required integers" });
    return;
  }

  // Verify scan exists and is completed
  const [scan] = await db.select().from(scansTable).where(eq(scansTable.id, parsedScanId));
  if (!scan) {
    res.status(404).json({ error: "Scan not found" });
    return;
  }

  // Derive checkType, targetUrl, and evidence from DB — never trust client overrides
  const [finding] = await db
    .select()
    .from(findingsTable)
    .where(and(eq(findingsTable.id, parsedFindingId), eq(findingsTable.scanId, parsedScanId)));

  if (!finding) {
    res.status(404).json({ error: "Finding not found or does not belong to this scan" });
    return;
  }

  const targetUrl = scan.url;
  if (!isTargetAllowed(targetUrl)) {
    res.status(400).json({ error: "Target URL not allowed" });
    return;
  }

  const [attack] = await db
    .insert(attacksTable)
    .values({
      scanId: parsedScanId,
      findingId: parsedFindingId,
      checkType: finding.checkType,
      targetUrl,
      status: "running",
      output: "",
    })
    .returning();

  res.status(201).json({
    id: attack.id,
    scanId: attack.scanId,
    findingId: attack.findingId,
    checkType: attack.checkType,
    targetUrl: attack.targetUrl,
    status: attack.status,
    output: attack.output,
    startedAt: attack.startedAt,
  });

  // Run attack asynchronously — fire and forget
  (async () => {
    try {
      await runAttack(attack.id, finding.checkType, targetUrl, finding.evidence ?? null, config);
    } catch (err) {
      logger.error({ err, attackId: attack.id }, "Top-level attack runner error");
    }
  })();
});

// GET /attacks/:id — poll attack status and output
router.get("/attacks/:id", async (req, res): Promise<void> => {
  const rawId = Array.isArray(req.params.id) ? req.params.id[0] : req.params.id;
  const id = parseInt(rawId ?? "", 10);

  if (isNaN(id)) {
    res.status(400).json({ error: "Invalid attack ID" });
    return;
  }

  const [attack] = await db.select().from(attacksTable).where(eq(attacksTable.id, id));

  if (!attack) {
    res.status(404).json({ error: "Attack not found" });
    return;
  }

  res.json({
    id: attack.id,
    scanId: attack.scanId,
    findingId: attack.findingId,
    checkType: attack.checkType,
    targetUrl: attack.targetUrl,
    status: attack.status,
    output: attack.output,
    summary: attack.summary,
    successPayload: attack.successPayload,
    exfiltratedData: attack.exfiltratedData,
    startedAt: attack.startedAt,
    completedAt: attack.completedAt,
  });
});

// DELETE /attacks/:id — abort a running attack
router.delete("/attacks/:id", async (req, res): Promise<void> => {
  const rawId = Array.isArray(req.params.id) ? req.params.id[0] : req.params.id;
  const id = parseInt(rawId ?? "", 10);

  if (isNaN(id)) {
    res.status(400).json({ error: "Invalid attack ID" });
    return;
  }

  const [attack] = await db.select().from(attacksTable).where(eq(attacksTable.id, id));
  if (!attack) {
    res.status(404).json({ error: "Attack not found" });
    return;
  }

  if (attack.status !== "running") {
    res.status(400).json({ error: "Attack is not running" });
    return;
  }

  const [updated] = await db
    .update(attacksTable)
    .set({ status: "aborted", completedAt: new Date() })
    .where(eq(attacksTable.id, id))
    .returning();

  res.json({
    id: updated.id,
    status: updated.status,
    completedAt: updated.completedAt,
  });
});

// GET /scans/:scanId/attacks — list attacks for a scan
router.get("/scans/:scanId/attacks", async (req, res): Promise<void> => {
  const rawId = Array.isArray(req.params.scanId) ? req.params.scanId[0] : req.params.scanId;
  const scanId = parseInt(rawId ?? "", 10);

  if (isNaN(scanId)) {
    res.status(400).json({ error: "Invalid scan ID" });
    return;
  }

  const attacks = await db
    .select()
    .from(attacksTable)
    .where(eq(attacksTable.scanId, scanId));

  res.json(
    attacks.map((a) => ({
      id: a.id,
      findingId: a.findingId,
      checkType: a.checkType,
      status: a.status,
      summary: a.summary,
      startedAt: a.startedAt,
      completedAt: a.completedAt,
    })),
  );
});

export default router;
