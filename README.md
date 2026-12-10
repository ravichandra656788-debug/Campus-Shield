# Campus Shield© — Suspicious SMS & URL Threat Analyzer

**Live Web Application:** [https://campus-shield-tau.vercel.app](https://campus-shield-tau.vercel.app)

Campus Shield is a web-only educational digital-safety application designed for Indian students and campus communities. It inspects suspicious SMS and chat messages using evidence-backed **Scam DNA** detection, Indian **TRAI sender header** context, **SSRF-protected URL Intelligence**, a deduplicated **Combined Investigation Verdict**, and India-specific safe next steps.

> **Educational Scope & Disclaimer:** Risk scores are explainable heuristic and AI-assisted estimates—not mathematical probabilities of fraud. Campus Shield cannot guarantee fraud detection and is not an emergency service or a substitute for official bank or university verification. For active cyber fraud in India, call **1930** or report at **[https://cybercrime.gov.in](https://cybercrime.gov.in)**.

---

## Key Features

- **Web-Only Architecture (Desktop & Mobile Browser):** Works directly in Chrome, Safari, and modern mobile browsers with zero app installation, zero APK downloads, and zero SMS inbox permissions.
- **Five Application Views:**
  1. **Home (`/`)** — Overview of the hybrid threat pipeline, live Indian demo scenario preview cards, and quick QR access.
  2. **SMS Analyzer (`/analyzer`)** — Paste any suspicious SMS or load one of 4 zero-API local Indian demo presets to inspect a structured 5-section report (Threat Verdict, Scam DNA Evidence, Highlighted Message, URL Intelligence, and Safe Next Steps).
  3. **My Messages (`/messages`)** — Ephemeral in-memory tab history (cleared on refresh; never written to a database) paired with a privacy-first clipboard import workflow.
  4. **Safety Guide (`/safety-guide`)** — Indian TRAI sender suffix reference (`-S`, `-T`, `-P`, `-G`), common campus scam tactics, malicious `.apk` sideloading warnings, and official cybercrime reporting steps.
  5. **Mobile Web (`/mobile-web`)** — Dynamically generated QR code encoding the official website URL (`https://campus-shield-tau.vercel.app`), one-tap URL copy, and Add-to-Home-Screen browser guidance (legacy `/get-app` routes here automatically).
- **Zero Message Storage:** No user accounts, logins, analytics trackers, or persistent SMS database.

---

## Technical Architecture

- **Frontend:** React 19, TypeScript, Tailwind CSS v4, Motion, Lucide icons, Vite 8
- **Backend (Dual Runtime):**
  - Shared security, validation, and threat-analysis pipeline in `server/lib/*`
  - Express server (`server.ts`) for local development and standalone Node.js hosting on port `3000`
  - Vercel Serverless Functions (`api/analyze.ts`, `api/verify-url.ts`, `api/health.ts`) configured via `vercel.json`
- **External Integrations (Server-Side Only):**
  - **Google Gemini API** (`@google/genai`) for structured Scam DNA and explanation synthesis
  - **Google Safe Browsing v4** (and optional **VirusTotal v3**) for URL reputation verification
  - **Upstash Redis REST** for shared sliding-window rate limiting and normalized URL reputation caching

---

## API Endpoints

| Method & Path | Purpose | Key Responses |
| --- | --- | --- |
| `POST /api/analyze` | Hybrid deterministic + Gemini + URL intelligence analysis for a single SMS/chat message | `200` analysis JSON, `400 VALIDATION_ERROR`, `403 CORS_FORBIDDEN`, `413 PAYLOAD_TOO_LARGE`, `429 RATE_LIMITED` |
| `POST /api/verify-url` | Standalone SSRF-protected URL structure and reputation check | `200` URL intelligence (including `blocked_ssrf` for valid private/internal targets), `400 INVALID_URL` for malformed/missing URLs, `403`, `429` |
| `GET /api/health` | Non-secret integration readiness check (`gemini`, `safeBrowsing`, `virusTotal`, `upstashRedis`) | `200` status JSON, `403 CORS_FORBIDDEN`, `405 METHOD_NOT_ALLOWED`, `429 RATE_LIMITED` |

All API responses emit `X-Correlation-Id` and structured JSON error payloads without exposing stack traces, internal file paths, or secrets. See **[API_CONTRACT.md](./API_CONTRACT.md)** for full request/response schemas.

---

## Security & Privacy Controls

- **Strict Secret Isolation:** All API keys and Redis tokens are server-side only; zero private credentials are exposed with `VITE_` prefixes or bundled into `dist/`.
- **Pre-Gemini PII Masking:** Before sending user-submitted text to Gemini, `maskSensitiveTextForAi()` redacts email addresses (`[REDACTED_EMAIL]`), Indian PAN identifiers (`[REDACTED_PAN]`), 16-digit card numbers (`[MASKED_CARD]`), and 12-digit numeric IDs (`[MASKED_ID]`).
- **SSRF & URL Protection:** Malformed URLs are rejected upfront with `400 INVALID_URL`. Private IPv4/IPv6 ranges, loopback, link-local, cloud metadata endpoints, and unsafe schemes are blocked before any outbound request. `ENABLE_SAFE_REDIRECT_RESOLUTION` defaults to `false`.
- **Hardened Rate Limiting:** Upstash Redis sliding-window counters enforce per-IP and session limits with automatic `EXPIRE` recovery (`rawTtl === -1`), trusted proxy extraction (`x-vercel-forwarded-for` honored strictly when `VERCEL=1`/`true`), and documented per-instance in-memory fallback during Redis outages.
- **CORS & HTTP Security Headers:** Production same-origin matching enforces `https:` (rejecting `http:` downgrades), honors explicit `ALLOWED_ORIGINS` without wildcards, and emits `X-Frame-Options: DENY`, strict HTML/API Content-Security-Policy, HSTS, `X-Content-Type-Options: nosniff`, `Referrer-Policy`, and `Permissions-Policy`.

Additional architecture details are documented in **[SECURITY_NOTES.md](./SECURITY_NOTES.md)**.

---

## Local Development

**Prerequisites:** Node.js `22.x`

```bash
npm install
cp .env.example .env
# Add server-side API keys to .env (never commit .env)
npm run dev
```

The development server runs at `http://localhost:3000`.

### Available Scripts

| Command | Description |
| --- | --- |
| `npm run dev` | Starts Express + Vite middleware dev server on port `3000` |
| `npm run build` | Builds the production frontend bundle into `dist/` |
| `npm run start` | Runs `server.ts` serving `dist/` and `/api/*` |
| `npm run lint` | Runs TypeScript static type-checking (`tsc --noEmit`) |
| `npm test` | Runs all automated tests (`tsx --test tests/*.test.ts`) |

---

## Environment Variables (Names Only)

Configure server secrets only in `.env` locally or in **Vercel Project Settings → Environment Variables**. Never prefix secrets with `VITE_`.

### Server-Only Variables

| Variable | Required | Description |
| --- | --- | --- |
| `GEMINI_API_KEY` | Yes (for live AI) | Google Gemini API key for server-side SMS analysis |
| `GEMINI_MODEL` | Optional | Gemini model override (defaults to `gemini-3.5-flash-lite`) |
| `GOOGLE_SAFE_BROWSING_API_KEY` | Recommended | Enables Google Safe Browsing v4 URL reputation checks |
| `VIRUSTOTAL_API_KEY` | Optional | Enables optional VirusTotal v3 URL reputation checks |
| `UPSTASH_REDIS_REST_URL` | Recommended | Upstash Redis REST endpoint for distributed rate limiting & URL cache |
| `UPSTASH_REDIS_REST_TOKEN` | Recommended | Upstash Redis REST bearer token paired with `UPSTASH_REDIS_REST_URL` |
| `ALLOWED_ORIGINS` | Recommended | Comma-separated trusted HTTPS origins for CORS (e.g., `https://campus-shield-tau.vercel.app`) |
| `TRUST_PROXY` | Optional | Set `"true"` only behind a trusted reverse proxy (`"false"` by default) |
| `ENABLE_SAFE_REDIRECT_RESOLUTION` | Optional | Keep `"false"` (default) to avoid following untrusted redirects |

### Public Client-Safe Variable (Non-Secret)

| Variable | Required | Description |
| --- | --- | --- |
| `VITE_PUBLIC_SITE_URL` | Optional | Public HTTPS website URL encoded into QR codes (defaults to the active HTTPS origin or `https://campus-shield-tau.vercel.app`) |

---

## Automated Verification

The test suite (`npm test`) covers **63 automated tests across 18 suites**, validating:

- Local Indian demo presets, safe phrase highlighting, sticky-header scroll offsets, and public website URL QR resolution
- Deterministic heuristics, Indian TRAI sender header parsing, and deduplicated risk scoring
- SSRF blocking, malformed URL `400 INVALID_URL` validation, and hybrid analysis pipeline contracts
- Gemini error classification, retry-storm prevention, cooldown expiration/persistence recovery, and URL verification independence
- Upstash Redis rate limiting, URL caching, TTL recovery (`rawTtl === -1`), and fail-safe outage fallback
- Vercel proxy-header trust, production HTTPS origin enforcement, Express/API security headers, correlation IDs, and pre-Gemini PAN/email PII masking

---

## Vercel Deployment Checklist

1. Confirm `.env` is gitignored and no secrets exist in the repository or `dist/`.
2. Push changes to GitHub and deploy on Vercel (`Framework: Vite`, `Build Command: npm run build`, `Output Directory: dist`).
3. Configure server-side environment variables in Vercel Project Settings and restrict Google API keys to their respective APIs in Google Cloud Console.
4. Keep `ENABLE_SAFE_REDIRECT_RESOLUTION` unset or `"false"`.
5. Verify live endpoints after deployment:
   - `GET /api/health` returns `200` with `X-Correlation-Id` and expected integration statuses
   - `POST /api/health` returns `405 METHOD_NOT_ALLOWED` with `X-Correlation-Id`
   - `POST /api/verify-url` returns `400 INVALID_URL` for malformed URLs and `200` for valid HTTPS URLs
   - `POST /api/analyze` succeeds on valid messages and rejects empty/oversized inputs cleanly
   - Security headers (`X-Frame-Options: DENY`, CSP, HSTS, `X-Content-Type-Options: nosniff`) are present on responses
