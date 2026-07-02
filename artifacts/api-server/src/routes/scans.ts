import { Router, type IRouter } from "express";
import { eq, sql } from "drizzle-orm";
import { db, scansTable, findingsTable } from "@workspace/db";
import { runScan, computeRiskScore, VULNERABILITY_CATALOG, isTargetAllowed } from "../lib/scanner";
import { logger } from "../lib/logger";

const router: IRouter = Router();

// GET /scans — list all scans
router.get("/scans", async (_req, res): Promise<void> => {
  const scans = await db
    .select()
    .from(scansTable)
    .orderBy(sql`${scansTable.createdAt} DESC`);

  res.json(
    scans.map((s) => ({
      id: s.id,
      url: s.url,
      status: s.status,
      riskScore: s.riskScore,
      findingsCount: s.findingsCount,
      createdAt: s.createdAt,
      completedAt: s.completedAt,
      errorMessage: s.errorMessage,
    })),
  );
});

// POST /scans — create and start a new scan
router.post("/scans", async (req, res): Promise<void> => {
  const { url } = req.body as { url?: string };

  if (!url || typeof url !== "string") {
    res.status(400).json({ error: "url is required" });
    return;
  }

  let parsedUrl: URL;
  try {
    const normalized = url.startsWith("http") ? url : `https://${url}`;
    parsedUrl = new URL(normalized);
  } catch {
    res.status(400).json({ error: "Invalid URL format" });
    return;
  }

  const targetUrl = parsedUrl.href;

  if (!isTargetAllowed(targetUrl)) {
    res.status(400).json({
      error: "Target URL is not allowed. Private/internal addresses are blocked.",
    });
    return;
  }

  const [scan] = await db
    .insert(scansTable)
    .values({ url: targetUrl, status: "pending" })
    .returning();

  res.status(201).json({
    id: scan.id,
    url: scan.url,
    status: scan.status,
    riskScore: scan.riskScore,
    findingsCount: scan.findingsCount,
    createdAt: scan.createdAt,
    completedAt: scan.completedAt,
    errorMessage: scan.errorMessage,
  });

  // Run scan asynchronously — do not block the response
  (async () => {
    try {
      await db
        .update(scansTable)
        .set({ status: "running" })
        .where(eq(scansTable.id, scan.id));

      const findings = await runScan(targetUrl);
      const riskScore = computeRiskScore(findings);

      if (findings.length > 0) {
        await db.insert(findingsTable).values(
          findings.map((f) => ({
            scanId: scan.id,
            checkType: f.checkType,
            severity: f.severity,
            title: f.title,
            description: f.description,
            evidence: f.evidence,
            recommendation: f.recommendation,
            cvssScore: f.cvssScore,
          })),
        );
      }

      await db
        .update(scansTable)
        .set({
          status: "completed",
          riskScore,
          findingsCount: findings.length,
          completedAt: new Date(),
        })
        .where(eq(scansTable.id, scan.id));
    } catch (err) {
      logger.error({ err, scanId: scan.id }, "Scan failed");
      await db
        .update(scansTable)
        .set({
          status: "failed",
          errorMessage: err instanceof Error ? err.message : "Unknown error",
          completedAt: new Date(),
        })
        .where(eq(scansTable.id, scan.id));
    }
  })();
});

// GET /scans/stats — aggregate statistics
router.get("/scans/stats", async (_req, res): Promise<void> => {
  const scanResult = await db.execute<{
    total_scans: string;
    completed_scans: string;
    avg_risk_score: string;
  }>(
    sql`SELECT
      COUNT(*)::text AS total_scans,
      COUNT(*) FILTER (WHERE status = 'completed')::text AS completed_scans,
      COALESCE(AVG(risk_score) FILTER (WHERE status = 'completed'), 0)::text AS avg_risk_score
    FROM ${scansTable}`,
  );
  const scanRow = scanResult.rows[0];

  const findingResult = await db.execute<{
    total_findings: string;
    critical_count: string;
    high_count: string;
    medium_count: string;
  }>(
    sql`SELECT
      COUNT(*)::text AS total_findings,
      COUNT(*) FILTER (WHERE severity = 'critical')::text AS critical_count,
      COUNT(*) FILTER (WHERE severity = 'high')::text AS high_count,
      COUNT(*) FILTER (WHERE severity = 'medium')::text AS medium_count
    FROM ${findingsTable}`,
  );
  const findingRow = findingResult.rows[0];

  res.json({
    totalScans: parseInt(scanRow.total_scans ?? "0", 10),
    completedScans: parseInt(scanRow.completed_scans ?? "0", 10),
    totalFindings: parseInt(findingRow.total_findings ?? "0", 10),
    criticalCount: parseInt(findingRow.critical_count ?? "0", 10),
    highCount: parseInt(findingRow.high_count ?? "0", 10),
    mediumCount: parseInt(findingRow.medium_count ?? "0", 10),
    avgRiskScore: parseFloat(scanRow.avg_risk_score ?? "0"),
  });
});

// GET /scans/:scanId — get scan detail with findings
router.get("/scans/:scanId", async (req, res): Promise<void> => {
  const rawId = Array.isArray(req.params.scanId)
    ? req.params.scanId[0]
    : req.params.scanId;
  const scanId = parseInt(rawId ?? "", 10);

  if (isNaN(scanId)) {
    res.status(400).json({ error: "Invalid scan ID" });
    return;
  }

  const [scan] = await db
    .select()
    .from(scansTable)
    .where(eq(scansTable.id, scanId));

  if (!scan) {
    res.status(404).json({ error: "Scan not found" });
    return;
  }

  const findings = await db
    .select()
    .from(findingsTable)
    .where(eq(findingsTable.scanId, scanId))
    .orderBy(
      sql`CASE severity
        WHEN 'critical' THEN 1
        WHEN 'high' THEN 2
        WHEN 'medium' THEN 3
        WHEN 'low' THEN 4
        ELSE 5
      END`,
    );

  res.json({
    id: scan.id,
    url: scan.url,
    status: scan.status,
    riskScore: scan.riskScore,
    findingsCount: scan.findingsCount,
    createdAt: scan.createdAt,
    completedAt: scan.completedAt,
    errorMessage: scan.errorMessage,
    findings: findings.map((f) => ({
      id: f.id,
      scanId: f.scanId,
      checkType: f.checkType,
      severity: f.severity,
      title: f.title,
      description: f.description,
      evidence: f.evidence,
      recommendation: f.recommendation,
      cvssScore: f.cvssScore,
    })),
  });
});

// POST /scans/:scanId/cancel — cancel a running scan
router.post("/scans/:scanId/cancel", async (req, res): Promise<void> => {
  const rawId = Array.isArray(req.params.scanId)
    ? req.params.scanId[0]
    : req.params.scanId;
  const scanId = parseInt(rawId ?? "", 10);

  if (isNaN(scanId)) {
    res.status(400).json({ error: "Invalid scan ID" });
    return;
  }

  const [scan] = await db
    .select()
    .from(scansTable)
    .where(eq(scansTable.id, scanId));

  if (!scan) {
    res.status(404).json({ error: "Scan not found" });
    return;
  }

  if (scan.status === "completed" || scan.status === "failed") {
    res.status(400).json({ error: "Scan is already finished" });
    return;
  }

  const [updated] = await db
    .update(scansTable)
    .set({ status: "cancelled", completedAt: new Date() })
    .where(eq(scansTable.id, scanId))
    .returning();

  res.json({
    id: updated.id,
    url: updated.url,
    status: updated.status,
    riskScore: updated.riskScore,
    findingsCount: updated.findingsCount,
    createdAt: updated.createdAt,
    completedAt: updated.completedAt,
    errorMessage: updated.errorMessage,
  });
});

// GET /vulnerabilities — catalog
router.get("/vulnerabilities", async (_req, res): Promise<void> => {
  res.json(VULNERABILITY_CATALOG);
});

export default router;
