# Adam - DAST and Configuration Report

## Scope

This report covers Adam's work only: DAST with OWASP ZAP, selected configuration fixes in `server.ts`, the DAST conclusion, and A-prefixed risk-register rows. It uses the local Docker target `http://127.0.0.1:3000`.

## Chapter 7 - DAST

### 7.1 Setup

- Target: `http://127.0.0.1:3000`
- Before image: `bkimminich/juice-shop`
- After image: locally built `juice-shop-adam:latest`
- ZAP version: 2.17.1
- Command pattern:

```bash
docker run --rm -t -v "${PWD}:/zap/wrk" zaproxy/zap-stable \
  zap-baseline.py -t http://host.docker.internal:3000 -r zap-before.html
```

The after scan used the same command with `-r zap-after.html`. Both containers were bound only to `127.0.0.1:3000`.

### 7.2 Before scan

The before report was exported to [zap-before.html](/C:/Users/adamo/Documents/GitHub/juice-shop/zap-before.html).

- ZAP found 116 URLs.
- 62 passive checks passed.
- 6 warnings were reported.
- 0 failures were reported.

The relevant baseline warnings were:

| Alert | Risk | URL/instances | OWASP Top 10:2025 | Owner |
|---|---|---|---|---|
| Content Security Policy (CSP) Header Not Set | Medium | 5 instances, including `/` | A02 - Security Misconfiguration | Adam |
| Cross-Domain Misconfiguration | Medium | 5 instances | A01 - Broken Access Control / A02 - Security Misconfiguration | Adam |
| Storable and Cacheable Content | Informational/Low | 8 instances | A02 - Security Misconfiguration | Justification or future work |
| Modern Web Application | Informational | 5 instances | False positive/context finding | No fix |
| Dangerous JavaScript Functions | Informational | 2 JS bundles | Informational; retest manually | Tahri/false-positive assessment |
| Cross-Origin-Embedder-Policy Header Missing or Invalid | Informational | 10 instances | A02 - Security Misconfiguration | Optional COEP hardening |

Other code-level findings, such as SQL injection and open redirect issues, are not repeated here because they belong to Tahri's SAST and secure-coding fixes.

Screenshot: [ZAP before report](/C:/Users/adamo/Documents/GitHub/juice-shop/screenshots/adam-dast/zap-before-report.png)

### 7.3 Configuration fixes

#### Security headers - T-24/A-02

Before:

```typescript
app.use(helmet.noSniff())
app.use(helmet.frameguard())
```

After:

```typescript
app.use(helmet.noSniff())
app.use(helmet.frameguard())
app.use(helmet.hsts({
  maxAge: 31536000,
  includeSubDomains: true
}))
app.use(helmet.contentSecurityPolicy({
  directives: {
    defaultSrc: ["'self'"],
    baseUri: ["'self'"],
    fontSrc: ["'self'", 'data:'],
    imgSrc: ["'self'", 'data:', 'blob:'],
    objectSrc: ["'none'"],
    scriptSrc: ["'self'", "'unsafe-inline'", "'unsafe-eval'"],
    styleSrc: ["'self'", "'unsafe-inline'"],
    upgradeInsecureRequests: []
  }
}))
app.use(helmet.referrerPolicy({ policy: 'no-referrer' }))
```

This works by instructing browsers to block mixed or unexpected active content, frame the app according to the chosen policy, use HTTPS through HSTS, and suppress referrer leakage. The local HTTP response can still expose HSTS, while real HTTPS deployment is required for it to take effect.

Manual after verification showed `X-Frame-Options: SAMEORIGIN`, `X-Content-Type-Options: nosniff`, `Strict-Transport-Security`, `Content-Security-Policy`, and `Referrer-Policy`.

#### Strict CORS policy

Before:

```typescript
app.options('*', cors())
app.use(cors())
```

After:

```typescript
const allowedOrigins = (process.env.CORS_ALLOWED_ORIGINS ??
  'http://127.0.0.1:3000,http://localhost:3000')
  .split(',')
  .map(origin => origin.trim())
  .filter(origin => origin.length > 0)

app.use(cors({
  origin: (origin, callback) => {
    callback(null, origin === undefined || allowedOrigins.includes(origin))
  },
  methods: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'],
  allowedHeaders: ['Authorization', 'Content-Type']
}))
```

This prevents unrelated origins from receiving a permissive `Access-Control-Allow-Origin: *` response. Manual verification showed no CORS header for `https://untrusted.example` and `Access-Control-Allow-Origin: http://127.0.0.1:3000` for the allowed origin.

#### Directory listing

Before, `/ftp`, `/encryptionkeys`, and `/support/logs` mounted `serveIndex(...)` directory listings.

After, the listing middleware mounts were removed. Direct file routes remain where the application still needs to serve them. A manual request was made to `/ftp`, `/encryptionkeys`, and `/support/logs`; none returned a directory listing.

Screenshot: [No-listing verification](/C:/Users/adamo/Documents/GitHub/juice-shop/screenshots/adam-dast/adam-after-ftp-no-listing.png)

#### Cookie flags

Before, the application routes used `res.cookie(...)` without a global enforced policy.

After, `server.ts` wraps `res.cookie()` and forces:

- `HttpOnly: true`
- `SameSite=Strict`
- `Secure` for `NODE_ENV=production`

This was not implemented inside `lib/insecurity.ts` or `routes/`, in line with the assignment scope. A profile-update response manually verified `HttpOnly` and `SameSite=Strict`. `Secure` is conditional on production HTTPS because a browser will not safely use it on the required local HTTP target.

#### Login rate limiting

Before, `/rest/user/login` had no route-specific login limiter.

After:

```typescript
app.post('/rest/user/login', rateLimit({
  windowMs: 5 * 60 * 1000,
  max: 10,
  standardHeaders: true,
  legacyHeaders: false,
  validate: false
}), login())
```

Manual verification produced ten `401` responses followed by `429 Too Many Requests`.

### 7.4 After scan

The after report was exported to [zap-after.html](/C:/Users/adamo/Documents/GitHub/juice-shop/zap-after.html).

- ZAP found 15 URLs.
- 63 passive checks passed.
- 5 warnings remained.
- 0 failures were reported.

The remaining after-scan warnings were:

| Alert | Risk | Why it remains / action |
|---|---|---|
| Storable and Cacheable Content | Informational/Low | Static resources may be cached intentionally; production cache policy should be reviewed separately |
| CSP: Failure to Define Directive with No Fallback | Informational/Low | CSP is restrictive; remaining directives should be inventory-checked before a production hardening pass |
| Modern Web Application | Informational | Context/framework detection; not an exploitable baseline result |
| Dangerous JavaScript Functions | Informational | Retain for manual code review; no ZAP active failure |
| COEP Header Missing or Invalid | Informational | Optional isolation-header hardening; not required for the selected fix |

The after scan no longer reported the baseline CSP header-not-set, cross-domain misconfiguration, or cookie-header passive findings. The difference is evidenced by the before/after reports and manual HTTP checks.

Screenshot: [ZAP after report](/C:/Users/adamo/Documents/GitHub/juice-shop/screenshots/adam-dast/zap-after-report.png)

### 7.5 Production recommendations

- Terminate HTTPS at a reverse proxy and set `NODE_ENV=production`.
- Add CSP reporting and tighten the remaining `unsafe-inline` and `unsafe-eval` allowances if Angular and third-party integrations permit it.
- Restrict CORS with actual deployed origins rather than the local defaults.
- Keep rate limits behind a trusted proxy and tune limits by operational traffic.
- Apply a cache policy for static assets and sensitive responses.
- Consider COEP and CSRF protection only after compatibility testing.
- Run authenticated ZAP scans with a test account in an isolated environment after deployment.

## Chapter 11 - Justifications for Practices Not Applied

- **Full authenticated ZAP scan:** not applied as a complete pass because this environment did not provide a stable authenticated ZAP context and scan credentials. Baseline and manual checks were completed.
- **Secure cookie flag in HTTP:** not emitted for the local HTTP target. It is enabled by the code when `NODE_ENV=production`; a deployed HTTPS reverse proxy is required.
- **COEP:** optional hardening, not applied because it can break third-party resources and is outside the required local fixes.
- **Cache policy:** the remaining ZAP warning is mostly about static/cacheable content. It was not changed without a deployed cache architecture.
- **CSRF/Cookie improvements beyond SameSite:** full CSRF redesign is outside Adam's scope and can affect teammate fixes.
- **Product PUT access check:** optional and not applied; it is a route/access-control change and should be owned by Andrei or Tahri as appropriate.

## Chapter 13 - Conclusion

Across the team, the application moved from analysis to concrete mitigation: Tahri completed architecture, threat modeling, SAST and secure-coding fixes; Andrei handled dependency, logging and monitoring work; and Adam tested the runtime target with ZAP and hardened the selected configuration areas. The before ZAP scan identified missing CSP, permissive CORS and related configuration weaknesses. The after scan reduced the warning set and manual checks confirmed CSP/HSTS/frame/nosniff/referrer headers, a restricted CORS origin policy, disabled directory listings, cookie attributes and login throttling. Remaining warnings were assessed as cache, CSP tuning, framework detection or optional isolation findings rather than confirmed active failures. In production, the fixes should be applied behind HTTPS with deployed origins, authenticated DAST and a monitored cache/CSP policy.

## Adam Risk Register Rows

The exact format required by the assignment is used below.

| ID · Element · STRIDE · Threat · L · I · Score · Level · Mitigation · Fix by · Status |
|---|
| A-01 · Web application · Information Disclosure · Directory listing exposes FTP, key and log locations · 3 · 3 · 9 · High · Remove directory listing middleware and restrict direct file routes · Adam · Fixed |
| A-02 · HTTP response headers · Tampering/Elevation of Privilege · Missing CSP and security headers enable framing, script injection or mixed-content risk · 3 · 3 · 9 · High · Helmet CSP, HSTS, frameguard, nosniff and Referrer-Policy · Adam · Fixed |
| A-03 · CORS configuration · Spoofing/Elevation of Privilege · Wildcard CORS permits unintended cross-origin requests · 3 · 3 · 9 · High · Allow explicit local origins and define methods/headers · Adam · Fixed |
| A-04 · Authentication cookie · Spoofing · Missing HttpOnly/SameSite/Secure cookie protection · 3 · 3 · 9 · High · Enforce HttpOnly and SameSite; enable Secure in production · Adam · Fixed |
| A-05 · Login endpoint · Denial of Service/Repudiation · Unlimited login attempts enable brute force · 3 · 3 · 9 · High · Limit login to 10 attempts per 5 minutes · Adam · Fixed |
| A-06 · Static/cache responses · Information Disclosure · Static or cacheable content may retain sensitive data · 2 · 2 · 4 · Medium · Review cache headers and sensitive response caching in production · Adam · Recommended, not applied |

### Score explanations

- A-01: Likelihood 3 and Impact 3 because directory exposure is easy to discover and can reveal sensitive files, producing a High score of 9.
- A-02: Likelihood 3 and Impact 3 because missing browser policy controls are common and can amplify script or frame abuse, producing a High score of 9.
- A-03: Likelihood 3 and Impact 3 because wildcard CORS is easy to test and can enable unintended cross-origin access, producing a High score of 9.
- A-04: Likelihood 3 and Impact 3 because a stolen or misused session cookie can lead to account compromise, producing a High score of 9.
- A-05: Likelihood 3 and Impact 3 because automated login attempts are common and can support account compromise or availability abuse, producing a High score of 9.
- A-06: Likelihood 2 and Impact 2 because cache exposure is conditional and the remaining ZAP warning mainly affects static/cacheable content, producing a Medium score of 4.
