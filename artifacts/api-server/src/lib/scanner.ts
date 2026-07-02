import { logger } from "./logger";

export type Severity = "critical" | "high" | "medium" | "low" | "info";

export interface ScanFinding {
  checkType: string;
  severity: Severity;
  title: string;
  description: string;
  evidence: string | null;
  recommendation: string;
  cvssScore: number | null;
}

// ── helpers ────────────────────────────────────────────────────────────────

// SSRF protection: block private/internal/loopback hostnames and IP ranges
const BLOCKED_HOSTNAME_PATTERNS = [
  /^localhost$/i,
  /^127\./,
  /^10\./,
  /^192\.168\./,
  /^172\.(1[6-9]|2\d|3[01])\./,
  /^169\.254\./,             // link-local
  /^fc00:/i,                 // IPv6 ULA
  /^fd[0-9a-f]{2}:/i,        // IPv6 ULA
  /^fe80:/i,                 // IPv6 link-local
  /^::1$/,                   // IPv6 loopback
  /^0\.0\.0\.0$/,
  /\.internal$/i,
  /\.local$/i,
];

export function isTargetAllowed(url: string): boolean {
  try {
    const parsed = new URL(url);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return false;
    const host = parsed.hostname.toLowerCase();
    return !BLOCKED_HOSTNAME_PATTERNS.some((re) => re.test(host));
  } catch {
    return false;
  }
}

function parseUrl(raw: string): URL {
  const s = raw.startsWith("http") ? raw : `https://${raw}`;
  return new URL(s);
}

async function fetchTarget(
  url: string,
  opts: RequestInit = {},
): Promise<Response | null> {
  // Enforce SSRF protection on every fetch call
  if (!isTargetAllowed(url)) {
    logger.warn({ url }, "Blocked SSRF fetch attempt");
    return null;
  }
  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 10000);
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

// ── individual checks ──────────────────────────────────────────────────────

async function checkSecurityHeaders(
  url: string,
): Promise<ScanFinding[]> {
  const findings: ScanFinding[] = [];
  const res = await fetchTarget(url);
  if (!res) return findings;

  const h = (name: string) => res.headers.get(name) ?? "";

  // Content-Security-Policy
  if (!h("content-security-policy")) {
    findings.push({
      checkType: "missing_csp",
      severity: "high",
      title: "Missing Content-Security-Policy Header",
      description:
        "The server does not send a Content-Security-Policy header. Without CSP, browsers will execute inline scripts and load resources from any origin, giving attackers a straightforward XSS escalation path.",
      evidence: `GET ${url}\nContent-Security-Policy: (not present)`,
      recommendation:
        "Add a strict CSP header: `Content-Security-Policy: default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'`",
      cvssScore: 6.5,
    });
  }

  // Strict-Transport-Security
  const hsts = h("strict-transport-security");
  if (!hsts && url.startsWith("https")) {
    findings.push({
      checkType: "missing_hsts",
      severity: "high",
      title: "Missing HTTP Strict-Transport-Security (HSTS)",
      description:
        "The server does not send an HSTS header on HTTPS responses. Attackers can perform SSL stripping attacks, silently downgrading user connections to plaintext HTTP.",
      evidence: `GET ${url}\nStrict-Transport-Security: (not present)`,
      recommendation:
        "Add: `Strict-Transport-Security: max-age=31536000; includeSubDomains; preload`",
      cvssScore: 7.4,
    });
  }

  // X-Frame-Options / clickjacking
  const xfo = h("x-frame-options");
  const csp = h("content-security-policy");
  const cspHasFrameAncestors = csp.toLowerCase().includes("frame-ancestors");
  if (!xfo && !cspHasFrameAncestors) {
    findings.push({
      checkType: "clickjacking",
      severity: "high",
      title: "Clickjacking Protection Missing",
      description:
        "The server sends neither X-Frame-Options nor a CSP frame-ancestors directive. Attackers can embed the page inside a hidden iframe and trick authenticated users into performing unintended actions.",
      evidence: `GET ${url}\nX-Frame-Options: (not present)\nCSP frame-ancestors: (not present)`,
      recommendation:
        "Add `X-Frame-Options: DENY` or set `Content-Security-Policy: frame-ancestors 'none'`",
      cvssScore: 6.8,
    });
  }

  // X-Content-Type-Options
  if (!h("x-content-type-options")) {
    findings.push({
      checkType: "missing_xcto",
      severity: "medium",
      title: "Missing X-Content-Type-Options Header",
      description:
        "Without `X-Content-Type-Options: nosniff`, browsers may MIME-sniff responses as executable types, allowing attackers to execute malicious scripts hosted as images or text files.",
      evidence: `GET ${url}\nX-Content-Type-Options: (not present)`,
      recommendation: "Add `X-Content-Type-Options: nosniff`",
      cvssScore: 5.3,
    });
  }

  // Referrer-Policy
  if (!h("referrer-policy")) {
    findings.push({
      checkType: "missing_referrer_policy",
      severity: "low",
      title: "Missing Referrer-Policy Header",
      description:
        "Without a Referrer-Policy the browser will send the full URL as a Referer header to third-party sites, potentially leaking session tokens, user IDs, or internal paths embedded in URLs.",
      evidence: `GET ${url}\nReferrer-Policy: (not present)`,
      recommendation:
        "Add `Referrer-Policy: strict-origin-when-cross-origin` or `no-referrer`",
      cvssScore: 4.3,
    });
  }

  // Permissions-Policy
  if (!h("permissions-policy")) {
    findings.push({
      checkType: "missing_permissions_policy",
      severity: "low",
      title: "Missing Permissions-Policy Header",
      description:
        "No Permissions-Policy header restricts access to powerful browser APIs (camera, microphone, geolocation). Malicious third-party scripts can silently request these capabilities.",
      evidence: `GET ${url}\nPermissions-Policy: (not present)`,
      recommendation:
        "Add `Permissions-Policy: camera=(), microphone=(), geolocation=(), interest-cohort=()`",
      cvssScore: 4.0,
    });
  }

  return findings;
}

async function checkInformationDisclosure(
  url: string,
): Promise<ScanFinding[]> {
  const findings: ScanFinding[] = [];
  const res = await fetchTarget(url);
  if (!res) return findings;

  const serverHeader = res.headers.get("server") ?? "";
  const poweredBy = res.headers.get("x-powered-by") ?? "";

  if (serverHeader && /[0-9]/.test(serverHeader)) {
    findings.push({
      checkType: "server_version_disclosure",
      severity: "medium",
      title: "Server Version Disclosure",
      description:
        "The Server header reveals the exact web server version. Attackers use this to identify known CVEs and target unpatched software directly.",
      evidence: `GET ${url}\nServer: ${serverHeader}`,
      recommendation:
        "Configure your web server to suppress or genericize the Server header (e.g. `Server: nginx` without version).",
      cvssScore: 5.3,
    });
  }

  if (poweredBy) {
    findings.push({
      checkType: "tech_stack_disclosure",
      severity: "medium",
      title: "Technology Stack Disclosure via X-Powered-By",
      description:
        "The X-Powered-By header exposes the backend language/framework and version. This narrows attacker reconnaissance to framework-specific vulnerabilities.",
      evidence: `GET ${url}\nX-Powered-By: ${poweredBy}`,
      recommendation:
        "Remove the X-Powered-By header (e.g. in Express: `app.disable('x-powered-by')`)",
      cvssScore: 5.3,
    });
  }

  return findings;
}

async function checkCors(url: string): Promise<ScanFinding[]> {
  const findings: ScanFinding[] = [];

  // Send a cross-origin preflight from an attacker origin
  const attackerOrigin = "https://evil-attacker.com";
  const res = await fetchTarget(url, {
    method: "OPTIONS",
    headers: {
      Origin: attackerOrigin,
      "Access-Control-Request-Method": "GET",
      "Access-Control-Request-Headers": "Authorization",
    },
  });
  if (!res) return findings;

  const acao = res.headers.get("access-control-allow-origin") ?? "";
  const acac = res.headers.get("access-control-allow-credentials") ?? "";

  if (acao === "*" && acac.toLowerCase() === "true") {
    findings.push({
      checkType: "cors_wildcard_credentials",
      severity: "critical",
      title: "CORS: Wildcard Origin + Credentials Allowed",
      description:
        "The server allows any origin (`*`) with credentials (`Access-Control-Allow-Credentials: true`). This is an invalid combination per spec that some older browsers honour, and it allows any website to make authenticated API calls on behalf of a logged-in user.",
      evidence: `OPTIONS ${url}\nOrigin: ${attackerOrigin}\n---\nAccess-Control-Allow-Origin: ${acao}\nAccess-Control-Allow-Credentials: ${acac}`,
      recommendation:
        "Specify an explicit allowlist of origins instead of `*`. Never combine `*` with `Allow-Credentials: true`.",
      cvssScore: 9.1,
    });
  } else if (acao === attackerOrigin) {
    findings.push({
      checkType: "cors_origin_reflection",
      severity: "high",
      title: "CORS: Arbitrary Origin Reflected",
      description:
        "The server reflects back any Origin header as the allowed origin, granting cross-origin access to all domains. An attacker can read authenticated API responses from any website.",
      evidence: `OPTIONS ${url}\nOrigin: ${attackerOrigin}\n---\nAccess-Control-Allow-Origin: ${acao}\nAccess-Control-Allow-Credentials: ${acac}`,
      recommendation:
        "Maintain an explicit allowlist of trusted origins. Validate the Origin header against that list before reflecting it.",
      cvssScore: 8.1,
    });
  } else if (acao === "*") {
    findings.push({
      checkType: "cors_open",
      severity: "medium",
      title: "CORS: Open Policy (Wildcard Origin)",
      description:
        "All origins are allowed to read responses. If the API exposes non-public data, any malicious website can exfiltrate it from a victim's browser.",
      evidence: `OPTIONS ${url}\nOrigin: ${attackerOrigin}\n---\nAccess-Control-Allow-Origin: *`,
      recommendation:
        "Restrict the CORS policy to known, trusted origins.",
      cvssScore: 5.4,
    });
  }

  return findings;
}

async function checkCookieSecurity(url: string): Promise<ScanFinding[]> {
  const findings: ScanFinding[] = [];
  const res = await fetchTarget(url);
  if (!res) return findings;

  const cookies = res.headers.getSetCookie?.() ?? [];
  // Fallback for environments where getSetCookie is unavailable
  const rawCookies: string[] =
    cookies.length > 0
      ? cookies
      : (res.headers.get("set-cookie")?.split(/,(?=[^ ])/) ?? []);

  for (const cookie of rawCookies) {
    const lower = cookie.toLowerCase();
    const name = cookie.split("=")[0]?.trim() ?? "unknown";

    if (!lower.includes("secure") && url.startsWith("https")) {
      findings.push({
        checkType: "cookie_no_secure",
        severity: "high",
        title: `Cookie '${name}' Missing Secure Flag`,
        description:
          "A cookie is set without the Secure flag on an HTTPS page. It can be transmitted over plain HTTP if the user is redirected, enabling interception by a network attacker.",
        evidence: `Set-Cookie: ${cookie.substring(0, 200)}`,
        recommendation: "Add the `Secure` flag to all cookies: `Set-Cookie: name=value; Secure`",
        cvssScore: 7.4,
      });
    }

    if (!lower.includes("httponly")) {
      findings.push({
        checkType: "cookie_no_httponly",
        severity: "high",
        title: `Cookie '${name}' Missing HttpOnly Flag`,
        description:
          "A cookie is accessible from JavaScript via `document.cookie`. If an XSS vulnerability exists anywhere on the domain, an attacker can steal this cookie and hijack the session.",
        evidence: `Set-Cookie: ${cookie.substring(0, 200)}`,
        recommendation:
          "Add the `HttpOnly` flag to all session and authentication cookies: `Set-Cookie: name=value; HttpOnly`",
        cvssScore: 7.5,
      });
    }

    if (!lower.includes("samesite")) {
      findings.push({
        checkType: "cookie_no_samesite",
        severity: "medium",
        title: `Cookie '${name}' Missing SameSite Attribute`,
        description:
          "Without a SameSite attribute, the cookie is sent with cross-site requests, enabling Cross-Site Request Forgery (CSRF) attacks against authenticated users.",
        evidence: `Set-Cookie: ${cookie.substring(0, 200)}`,
        recommendation:
          "Add `SameSite=Strict` or `SameSite=Lax` to all cookies: `Set-Cookie: name=value; SameSite=Strict`",
        cvssScore: 6.5,
      });
    }
  }

  // Deduplicate same checkType — keep first occurrence only
  const seen = new Set<string>();
  return findings.filter((f) => {
    if (seen.has(f.checkType)) return false;
    seen.add(f.checkType);
    return true;
  });
}

async function checkSensitiveFiles(url: string): Promise<ScanFinding[]> {
  const findings: ScanFinding[] = [];
  const parsed = parseUrl(url);
  const base = `${parsed.protocol}//${parsed.host}`;

  const sensitiveTargets = [
    { path: "/.git/HEAD", label: ".git/HEAD — Git repository root" },
    { path: "/.env", label: ".env — environment/secrets file" },
    { path: "/.env.backup", label: ".env.backup" },
    { path: "/backup.sql", label: "backup.sql — database dump" },
    { path: "/db.sql", label: "db.sql — database dump" },
    { path: "/wp-config.php.bak", label: "wp-config.php.bak" },
    { path: "/config.php.bak", label: "config.php.bak" },
    { path: "/.htpasswd", label: ".htpasswd — Apache password file" },
    { path: "/phpinfo.php", label: "phpinfo.php — PHP info disclosure" },
    { path: "/server-status", label: "server-status — Apache status page" },
  ];

  await Promise.all(
    sensitiveTargets.map(async (target) => {
      const targetUrl = `${base}${target.path}`;
      const res = await fetchTarget(targetUrl);
      if (!res) return;
      if (res.status === 200) {
        findings.push({
          checkType: "sensitive_file_exposure",
          severity: "critical",
          title: `Sensitive File Exposed: ${target.label}`,
          description:
            `The file \`${target.path}\` is publicly accessible. This file likely contains credentials, secrets, or other sensitive data that an attacker can immediately exfiltrate.`,
          evidence: `GET ${targetUrl}\nHTTP ${res.status} ${res.statusText}`,
          recommendation:
            "Remove or block public access to this file. Audit your deployment process to ensure secrets never land in the web root.",
          cvssScore: 9.8,
        });
      }
    }),
  );

  return findings;
}

async function checkAdminExposure(url: string): Promise<ScanFinding[]> {
  const findings: ScanFinding[] = [];
  const parsed = parseUrl(url);
  const base = `${parsed.protocol}//${parsed.host}`;

  const adminPaths = [
    "/admin",
    "/admin/login",
    "/wp-admin",
    "/administrator",
    "/phpmyadmin",
    "/manage",
    "/dashboard/admin",
    "/control",
    "/backend",
    "/admin.php",
  ];

  await Promise.all(
    adminPaths.map(async (path) => {
      const targetUrl = `${base}${path}`;
      const res = await fetchTarget(targetUrl);
      if (!res) return;
      if (res.status === 200 || res.status === 403) {
        findings.push({
          checkType: "admin_panel_exposure",
          severity: "high",
          title: `Admin Panel Accessible: ${path}`,
          description:
            `The admin interface at \`${path}\` responds with HTTP ${res.status}. Exposed admin panels are prime targets for brute-force attacks and credential stuffing. A 403 still confirms existence.`,
          evidence: `GET ${targetUrl}\nHTTP ${res.status} ${res.statusText}`,
          recommendation:
            "Restrict admin interfaces to internal networks or VPN only. Implement IP allowlisting and multi-factor authentication.",
          cvssScore: 7.5,
        });
      }
    }),
  );

  // Return first finding only to avoid noise
  return findings.slice(0, 1);
}

async function checkOpenRedirect(url: string): Promise<ScanFinding[]> {
  const findings: ScanFinding[] = [];
  const parsed = parseUrl(url);
  const base = `${parsed.protocol}//${parsed.host}`;
  const payloads = [
    `${base}/?redirect=https://evil-attacker.com`,
    `${base}/?next=https://evil-attacker.com`,
    `${base}/?url=https://evil-attacker.com`,
    `${base}/?return=https://evil-attacker.com`,
  ];

  for (const payload of payloads) {
    const res = await fetchTarget(payload);
    if (!res) continue;
    if (res.status >= 300 && res.status < 400) {
      const location = res.headers.get("location") ?? "";
      if (location.includes("evil-attacker.com")) {
        findings.push({
          checkType: "open_redirect",
          severity: "high",
          title: "Open Redirect Vulnerability",
          description:
            "The server redirects to an arbitrary URL supplied via a query parameter without validation. Attackers use this to craft phishing links that appear to come from your legitimate domain.",
          evidence: `GET ${payload}\nHTTP ${res.status}\nLocation: ${location}`,
          recommendation:
            "Validate redirect targets against an allowlist of trusted URLs. Reject or sanitize any redirect parameter that points outside your domain.",
          cvssScore: 7.4,
        });
        break;
      }
    }
  }

  return findings;
}

async function checkXss(url: string): Promise<ScanFinding[]> {
  const findings: ScanFinding[] = [];
  const parsed = parseUrl(url);
  const base = `${parsed.protocol}//${parsed.host}`;

  const xssProbes = [
    `<script>alert(1)</script>`,
    `"><script>alert(1)</script>`,
    `'><img src=x onerror=alert(1)>`,
  ];

  const paramNames = ["q", "search", "query", "id", "name", "input", "term"];

  for (const param of paramNames) {
    for (const probe of xssProbes) {
      const encodedProbe = encodeURIComponent(probe);
      const testUrl = `${base}?${param}=${encodedProbe}`;
      const res = await fetchTarget(testUrl, {
        headers: { Accept: "text/html" },
      });
      if (!res) continue;
      const body = await res.text().catch(() => "");
      // Check if the probe is reflected unencoded in the response body
      if (body.includes(probe)) {
        findings.push({
          checkType: "reflected_xss",
          severity: "high",
          title: "Reflected Cross-Site Scripting (XSS)",
          description:
            `User-supplied input in the \`${param}\` parameter is reflected in the HTML response without encoding. An attacker can craft a malicious URL that executes arbitrary JavaScript in a victim's browser, enabling session hijacking, credential theft, or arbitrary actions on behalf of the user.`,
          evidence: `GET ${testUrl}\nProbe: ${probe}\nReflected in response body`,
          recommendation:
            "HTML-encode all user-supplied values before rendering them in page output. Use a templating engine with automatic escaping (e.g. Handlebars, Jinja2's autoescaping, React JSX).",
          cvssScore: 8.2,
        });
        return findings;
      }
    }
  }

  return findings;
}

async function checkSqlInjection(url: string): Promise<ScanFinding[]> {
  const findings: ScanFinding[] = [];
  const parsed = parseUrl(url);
  const base = `${parsed.protocol}//${parsed.host}`;

  const sqliProbes = [
    `'`,
    `''`,
    `' OR '1'='1`,
    `1 OR 1=1`,
    `'; DROP TABLE users;--`,
  ];

  const errorPatterns = [
    /sql syntax/i,
    /mysql_fetch/i,
    /ora-[0-9]{5}/i,
    /sqlstate/i,
    /pg_query/i,
    /unclosed quotation mark/i,
    /quoted string not properly terminated/i,
    /syntax error.*near/i,
    /invalid query/i,
    /you have an error in your sql/i,
  ];

  const paramNames = ["id", "page", "cat", "category", "pid", "sid", "uid"];

  for (const param of paramNames) {
    for (const probe of sqliProbes) {
      const testUrl = `${base}?${param}=${encodeURIComponent(probe)}`;
      const res = await fetchTarget(testUrl, {
        headers: { Accept: "text/html" },
      });
      if (!res) continue;
      const body = await res.text().catch(() => "");
      if (errorPatterns.some((p) => p.test(body))) {
        findings.push({
          checkType: "sql_injection",
          severity: "critical",
          title: "SQL Injection — Error-Based",
          description:
            `A SQL error was triggered by injecting the probe \`${probe}\` into the \`${param}\` parameter. Error-based SQL injection gives an attacker direct read access to the database, ability to dump all data, and often remote code execution through file read/write primitives.`,
          evidence: `GET ${testUrl}\nProbe: ${probe}\nSQL error pattern detected in response`,
          recommendation:
            "Use parameterized queries or prepared statements for all database interactions. Never interpolate user input directly into SQL strings. Suppress database error messages in production responses.",
          cvssScore: 9.8,
        });
        return findings;
      }
    }
  }

  return findings;
}

async function checkDirectoryListing(url: string): Promise<ScanFinding[]> {
  const findings: ScanFinding[] = [];
  const parsed = parseUrl(url);
  const base = `${parsed.protocol}//${parsed.host}`;

  const commonDirs = ["/images/", "/uploads/", "/static/", "/assets/", "/files/"];
  const listingPatterns = [
    /Index of \//i,
    /\[DIR\]/,
    /Directory listing/i,
    /Parent Directory/,
  ];

  for (const dir of commonDirs) {
    const res = await fetchTarget(`${base}${dir}`);
    if (!res) continue;
    if (res.status === 200) {
      const body = await res.text().catch(() => "");
      if (listingPatterns.some((p) => p.test(body))) {
        findings.push({
          checkType: "directory_listing",
          severity: "high",
          title: "Directory Listing Enabled",
          description:
            `The web server exposes a file directory listing at \`${dir}\`. Attackers can enumerate all files in this directory, discovering sensitive uploads, backup files, configuration files, and source code.`,
          evidence: `GET ${base}${dir}\nHTTP ${res.status} — Directory listing content detected`,
          recommendation:
            "Disable directory listing in your web server configuration (`Options -Indexes` in Apache, `autoindex off` in nginx).",
          cvssScore: 7.5,
        });
        break;
      }
    }
  }

  return findings;
}

async function checkSslTls(url: string): Promise<ScanFinding[]> {
  const findings: ScanFinding[] = [];
  if (!url.startsWith("https")) {
    findings.push({
      checkType: "no_https",
      severity: "critical",
      title: "Site Not Using HTTPS",
      description:
        "The target URL uses plain HTTP. All traffic between the server and users is transmitted in cleartext, allowing network attackers to intercept credentials, session cookies, and sensitive data. This is the most fundamental transport-layer vulnerability.",
      evidence: `Target URL: ${url}`,
      recommendation:
        "Obtain a TLS certificate (free via Let's Encrypt) and redirect all HTTP traffic to HTTPS. Update all internal links and API calls to use HTTPS.",
      cvssScore: 9.4,
    });
    return findings;
  }

  // Test HTTP downgrade
  const httpUrl = url.replace(/^https/, "http");
  const res = await fetchTarget(httpUrl);
  if (res && res.status === 200 && !res.headers.get("location")) {
    findings.push({
      checkType: "http_not_redirected",
      severity: "high",
      title: "HTTP Not Redirected to HTTPS",
      description:
        "The server responds to plain HTTP requests with content rather than redirecting to HTTPS. Users who access the site over HTTP receive an unencrypted session, enabling credential interception.",
      evidence: `GET ${httpUrl}\nHTTP ${res.status} — served content, not redirect`,
      recommendation:
        "Configure your server to return HTTP 301 redirects from all HTTP URLs to their HTTPS equivalents. Combine with HSTS.",
      cvssScore: 7.4,
    });
  }

  return findings;
}

async function checkRateLimit(url: string): Promise<ScanFinding[]> {
  const findings: ScanFinding[] = [];
  const parsed = parseUrl(url);
  const base = `${parsed.protocol}//${parsed.host}`;

  // Target common login/auth endpoints
  const endpoints = [
    `${base}/login`,
    `${base}/api/login`,
    `${base}/auth/login`,
    `${base}/signin`,
  ];

  for (const endpoint of endpoints) {
    const testRes = await fetchTarget(endpoint, { method: "HEAD" });
    if (!testRes || testRes.status === 404) continue;

    // Fire a burst of 10 rapid requests
    const results = await Promise.all(
      Array.from({ length: 10 }, () =>
        fetchTarget(endpoint, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ username: "test@test.com", password: "wrongpassword" }),
        }),
      ),
    );

    const hasRateLimitHeader = results.some(
      (r) =>
        r &&
        (r.headers.get("x-ratelimit-limit") ||
          r.headers.get("retry-after") ||
          r.status === 429),
    );

    if (!hasRateLimitHeader) {
      findings.push({
        checkType: "no_rate_limiting",
        severity: "high",
        title: "No Rate Limiting on Authentication Endpoint",
        description:
          `The authentication endpoint at \`${endpoint}\` accepted 10 rapid requests without any rate-limit response (HTTP 429) or rate-limit headers. This allows attackers to perform brute-force and credential-stuffing attacks without restriction.`,
        evidence: `POST ${endpoint} × 10 requests — no 429, no X-RateLimit-Limit, no Retry-After`,
        recommendation:
          "Implement rate limiting on all authentication endpoints (e.g. max 5 attempts per IP per 15 minutes). Add CAPTCHA after repeated failures. Consider account lockout policies.",
        cvssScore: 7.5,
      });
      break;
    }
  }

  return findings;
}

// ── risk score ─────────────────────────────────────────────────────────────

const SEVERITY_WEIGHTS: Record<Severity, number> = {
  critical: 25,
  high: 12,
  medium: 5,
  low: 2,
  info: 0,
};

export function computeRiskScore(findings: ScanFinding[]): number {
  const raw = findings.reduce(
    (acc, f) => acc + (SEVERITY_WEIGHTS[f.severity] ?? 0),
    0,
  );
  return Math.min(100, raw);
}

// ── main entry point ───────────────────────────────────────────────────────

export async function runScan(url: string): Promise<ScanFinding[]> {
  logger.info({ url }, "Starting security scan");

  const checks = await Promise.allSettled([
    checkSslTls(url),
    checkSecurityHeaders(url),
    checkInformationDisclosure(url),
    checkCors(url),
    checkCookieSecurity(url),
    checkSensitiveFiles(url),
    checkAdminExposure(url),
    checkOpenRedirect(url),
    checkXss(url),
    checkSqlInjection(url),
    checkDirectoryListing(url),
    checkRateLimit(url),
  ]);

  const findings: ScanFinding[] = [];
  for (const result of checks) {
    if (result.status === "fulfilled") {
      findings.push(...result.value);
    } else {
      logger.warn({ reason: result.reason }, "A scan check failed");
    }
  }

  logger.info({ url, count: findings.length }, "Scan complete");
  return findings;
}

// ── vulnerability catalog (static) ────────────────────────────────────────

export const VULNERABILITY_CATALOG = [
  {
    checkType: "no_https",
    name: "No HTTPS / Plain HTTP",
    description: "Site transmits data in cleartext, allowing interception of credentials and session cookies.",
    severity: "critical" as Severity,
    category: "Transport Security",
  },
  {
    checkType: "sql_injection",
    name: "SQL Injection",
    description: "User input is embedded directly into database queries, enabling data exfiltration, modification, or remote code execution.",
    severity: "critical" as Severity,
    category: "Injection",
  },
  {
    checkType: "sensitive_file_exposure",
    name: "Sensitive File Exposure",
    description: "Files such as .env, .git/HEAD, or database dumps are publicly accessible on the web root.",
    severity: "critical" as Severity,
    category: "Information Disclosure",
  },
  {
    checkType: "cors_wildcard_credentials",
    name: "CORS Wildcard + Credentials",
    description: "Wildcard CORS origin combined with Allow-Credentials allows any site to make authenticated cross-origin requests.",
    severity: "critical" as Severity,
    category: "Access Control",
  },
  {
    checkType: "reflected_xss",
    name: "Reflected XSS",
    description: "User input is reflected in the page without encoding, allowing JavaScript injection via crafted URLs.",
    severity: "high" as Severity,
    category: "Injection",
  },
  {
    checkType: "cors_origin_reflection",
    name: "CORS Origin Reflection",
    description: "The server reflects any Origin header as allowed, granting cross-origin read access to all domains.",
    severity: "high" as Severity,
    category: "Access Control",
  },
  {
    checkType: "missing_csp",
    name: "Missing Content-Security-Policy",
    description: "Without CSP, browsers will execute inline scripts and load resources from any origin.",
    severity: "high" as Severity,
    category: "Security Headers",
  },
  {
    checkType: "missing_hsts",
    name: "Missing HTTP Strict-Transport-Security",
    description: "Without HSTS, network attackers can downgrade HTTPS connections to plain HTTP (SSL stripping).",
    severity: "high" as Severity,
    category: "Transport Security",
  },
  {
    checkType: "clickjacking",
    name: "Clickjacking Vulnerability",
    description: "Pages can be embedded in iframes on attacker-controlled sites, enabling UI redressing attacks.",
    severity: "high" as Severity,
    category: "Security Headers",
  },
  {
    checkType: "open_redirect",
    name: "Open Redirect",
    description: "Redirect parameters are not validated, enabling phishing attacks via trusted-looking URLs.",
    severity: "high" as Severity,
    category: "Access Control",
  },
  {
    checkType: "cookie_no_secure",
    name: "Cookie Missing Secure Flag",
    description: "Cookies can be transmitted over plain HTTP, allowing interception by network attackers.",
    severity: "high" as Severity,
    category: "Session Security",
  },
  {
    checkType: "cookie_no_httponly",
    name: "Cookie Missing HttpOnly Flag",
    description: "Cookies are accessible via JavaScript, enabling session theft through XSS attacks.",
    severity: "high" as Severity,
    category: "Session Security",
  },
  {
    checkType: "directory_listing",
    name: "Directory Listing Enabled",
    description: "Web server exposes file listings, allowing attackers to enumerate sensitive files.",
    severity: "high" as Severity,
    category: "Information Disclosure",
  },
  {
    checkType: "admin_panel_exposure",
    name: "Admin Panel Exposed",
    description: "Administrative interfaces are publicly accessible, presenting a target for brute-force attacks.",
    severity: "high" as Severity,
    category: "Access Control",
  },
  {
    checkType: "no_rate_limiting",
    name: "No Rate Limiting on Auth Endpoint",
    description: "Authentication endpoints accept unlimited login attempts, enabling brute-force and credential-stuffing.",
    severity: "high" as Severity,
    category: "Authentication",
  },
  {
    checkType: "http_not_redirected",
    name: "HTTP Not Redirected to HTTPS",
    description: "Plain HTTP connections are not forced to HTTPS, leaving users vulnerable to interception.",
    severity: "high" as Severity,
    category: "Transport Security",
  },
  {
    checkType: "cors_open",
    name: "Open CORS Policy",
    description: "All origins can read API responses, potentially exposing non-public data to malicious sites.",
    severity: "medium" as Severity,
    category: "Access Control",
  },
  {
    checkType: "server_version_disclosure",
    name: "Server Version Disclosure",
    description: "Server header reveals exact web server version, aiding attacker reconnaissance for CVE targeting.",
    severity: "medium" as Severity,
    category: "Information Disclosure",
  },
  {
    checkType: "tech_stack_disclosure",
    name: "Technology Stack Disclosure",
    description: "X-Powered-By header exposes backend language and framework, narrowing attack surface for the attacker.",
    severity: "medium" as Severity,
    category: "Information Disclosure",
  },
  {
    checkType: "missing_xcto",
    name: "Missing X-Content-Type-Options",
    description: "Browser MIME-sniffing can cause files served as non-executable types to be interpreted as scripts.",
    severity: "medium" as Severity,
    category: "Security Headers",
  },
  {
    checkType: "cookie_no_samesite",
    name: "Cookie Missing SameSite Attribute",
    description: "Cookies are sent with cross-site requests, enabling CSRF attacks against authenticated users.",
    severity: "medium" as Severity,
    category: "Session Security",
  },
  {
    checkType: "missing_referrer_policy",
    name: "Missing Referrer-Policy",
    description: "Sensitive URL fragments (tokens, IDs) are leaked to third parties via the Referer header.",
    severity: "low" as Severity,
    category: "Security Headers",
  },
  {
    checkType: "missing_permissions_policy",
    name: "Missing Permissions-Policy",
    description: "No restriction on powerful browser APIs like camera and microphone for third-party scripts.",
    severity: "low" as Severity,
    category: "Security Headers",
  },
];
