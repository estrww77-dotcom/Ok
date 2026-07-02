---
name: SSRF scanner guard
description: Security tools that fetch user-supplied URLs must enforce SSRF protection at both the route validation layer and inside every fetch helper.
---

When building tools that perform server-side HTTP requests to user-controlled URLs (scanners, crawlers, proxies), two guard layers are required:

1. **Route layer**: Validate the URL with `isTargetAllowed()` before saving to DB or starting async work. Return HTTP 400 if blocked.
2. **Fetch helper layer**: Re-check `isTargetAllowed(url)` inside the fetch wrapper so derived URLs (e.g. `/path` appended to base) are also blocked.

Block list must cover: loopback (127.x, ::1), private RFC1918 (10.x, 172.16-31.x, 192.168.x), link-local (169.254.x, fe80:), IPv6 ULA (fc00:/fd), .local/.internal TLDs, and 0.0.0.0.

**Why:** Without both layers, an attacker can construct crafted hostnames that pass route validation but resolve to internal IPs after the check (DNS rebinding), or scanner helper code can derive internal paths from a partially-valid base URL.

**How to apply:** Export `isTargetAllowed(url: string): boolean` from the scanner lib and import it in both the route handler and the fetch helper.
