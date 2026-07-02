import { pgTable, serial, text, integer, timestamp } from "drizzle-orm/pg-core";
import { scansTable } from "./scans";

export const attacksTable = pgTable("attacks", {
  id: serial("id").primaryKey(),
  scanId: integer("scan_id").notNull().references(() => scansTable.id, { onDelete: "cascade" }),
  findingId: integer("finding_id").notNull(),
  checkType: text("check_type").notNull(),
  targetUrl: text("target_url").notNull(),
  status: text("status", { enum: ["running", "completed", "failed", "aborted"] })
    .notNull()
    .default("running"),
  output: text("output").notNull().default(""),
  successPayload: text("success_payload"),
  exfiltratedData: text("exfiltrated_data"),
  summary: text("summary"),
  startedAt: timestamp("started_at").defaultNow().notNull(),
  completedAt: timestamp("completed_at"),
});

export type Attack = typeof attacksTable.$inferSelect;
