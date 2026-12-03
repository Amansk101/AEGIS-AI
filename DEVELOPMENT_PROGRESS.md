# AEGIS AI — Development Progress

Running log of what is **completed**, **pending** and **blocked**, organised by the
16 development phases of the master specification. Update this file as work proceeds.

Last verified state (run these to reproduce):

```powershell
.\.venv\Scripts\python.exe manage.py check                 # → System check identified no issues (0 silenced).
.\.venv\Scripts\python.exe manage.py makemigrations --check --dry-run  # → No changes detected
.\.venv\Scripts\python.exe manage.py test                  # → Ran 185 tests ... OK
```

---

## Phase status summary

| # | Phase | Status |
| --- | --- | --- |
| 1 | Project initialisation and architecture | ✅ Completed |
| 2 | Database design and authentication | ✅ Completed |
| 3 | Landing page | ✅ Completed |
| 4 | User dashboard | ✅ Completed |
| 5 | Message Intelligence + central Risk Engine | ✅ Completed |
| 6 | URL Phishing Intelligence | ✅ Completed |
| 7 | Screenshot OCR Scanner | ✅ Completed |
| 8 | UPI Shield | ✅ Completed |
| 9 | QR Code Security | ✅ Completed |
| 10 | Gemini AI Assistant | ✅ Completed |
| 11 | Voice Scam Intelligence | ✅ Completed |
| 12 | Threat Intelligence system | ✅ Completed |
| 13 | Admin dashboard | ✅ Completed |
| 14 | Reports and notifications | ✅ Completed |
| 15 | Security hardening and automated testing | ✅ Completed |
| 16 | Deployment and documentation | ✅ Completed |

## Completed

### Phase 1 — Project initialisation and architecture
- Django 6.1 project (`config/`) with environment-driven settings.
- Ten apps under `apps/`: `core`, `accounts`, `dashboard`, `risk_engine`, `scanner`,
  `reports`, `notifications`, `intelligence`, `ai_assistant`, `audit`.
- Root URLconf with namespaced app includes and custom 400/403/404/429/500 handlers.
- Stack honoured: no React/Next/Vue/Angular/Node frontend anywhere.
- `ARCHITECTURE.md` documents the design and data flow.

### Phase 2 — Database design and authentication
- Twelve models across seven apps; one migration per app.
- `auth.User` extended by `accounts.Profile` (PK = `user`), created by a `post_save`
  signal.
- Registration, login, logout, password reset, password change, profile update and
  account deletion, each audit-logged.
- Login and contact rate limiting; suspended accounts are refused.

### Phase 3 — Landing page
- Public pages: landing, about, features, how-it-works, security, responsible-ai, faq,
  contact, privacy, terms.
- Honest statistics: activity figures are only shown once a real, configurable threshold
  is met; otherwise an explicit notice is shown. No invented numbers.

### Phase 4 — User dashboard
- Personal dashboard with risk-level, trend and scan-type charts computed server-side
  and rendered with Chart.js.
- Scan centre, history (filterable, paginated), notifications and account pages.

### Phase 5 — Message Intelligence + central Risk Engine
- `apps/risk_engine/`: `Evidence`, deterministic de-duplication, weighted scoring,
  corroboration caps, band assignment, and a **separate** confidence formula.
- Message detector using correlated-term matching (a lone keyword is never enough).
- Every scanner funnels into the single engine via `scanner.services`.

### Phase 6 — URL Phishing Intelligence
- Structural URL analysis (host, TLD, subdomain depth, IP host, punycode, shortener,
  HTTPS, dangerous extensions, look-alike heuristics).
- Optional external reputation providers (Google Safe Browsing / VirusTotal / URLhaus),
  each degrading to a logged limitation when unconfigured.
- **SSRF guard:** submitted URLs are never fetched (asserted by a `socket.socket` mock).

### Phase 7 — Screenshot OCR Scanner
- Image upload validation (size/type), private storage, OCR via pytesseract/easyocr when
  available, otherwise `NEEDS_REVIEW` with a limitation.
- User-corrected text path and re-analysis.

### Phase 8 — UPI Shield
- UPI ID + context analysis for collect-request and payment-pressure patterns.
- Guidance emphasising that a UPI PIN is never needed to receive money.

### Phase 9 — QR Code Security
- QR decoding via OpenCV/pyzbar when available; payload classification.
- Decoded payloads are classified, never followed.

### Phase 10 — Gemini AI Assistant
- Stdlib-only Gemini REST client (`urllib`), no SDK, never raises.
- Evidence-only explanation; no invention of indicators/statistics/certifications.
- Fail-closed guardrail that replaces any reply requesting an OTP/PIN/CVV/password.
- English / हिन्दी / मराठी sessions with persistence and audit logging.

### Phase 11 — Voice Scam Intelligence
- Audio upload validation, local transcription (faster-whisper/whisper) when available,
  otherwise `NEEDS_REVIEW`; user-pasted transcript supported.

### Phase 12 — Threat Intelligence system
- Database-backed `ThreatIndicator` store with normalised value hashing and a unique
  constraint.
- `ThreatReport` review queue; **user submissions are never auto-promoted** — only an
  administrator can verify, and it is audit-logged.

### Phase 13 — Admin dashboard
- Admin overview, user management (search, suspend/reactivate), scan analytics and a
  configuration page that never leaks secrets.

### Phase 14 — Reports and notifications
- HTML, print and PDF reports built from a single assembled context.
- In-app notifications with unread badge, mark-read semantics and cleanup.

### Phase 15 — Security hardening and automated testing
- Private media storage, rate limiting, audit logging with redaction, security headers,
  secure cookies and HSTS support.
- `purge_expired_data` management command for retention.
- **185 automated tests**, all passing; `manage.py check` clean; migrations in sync.

### Phase 16 — Deployment and documentation
- `requirements.txt` (pinned) with optional extras documented as comments.
- `.env.example`, `Procfile`, `build.sh` and `.gitignore`.
- Documentation set: `README.md`, `ARCHITECTURE.md`, `DATABASE.md`,
  `API_DOCUMENTATION.md`, `SECURITY.md`, `DEPLOYMENT.md`, `TESTING.md`,
  `USER_GUIDE.md`, and this file.

## Bugs found and fixed during testing

| Bug | Impact | Fix |
| --- | --- | --- |
| `Count("id")` on `ScanResult` | User dashboard and staff analytics/overview would crash (the model's PK is `scan`, so there is no `id` column) | Changed all occurrences to `Count("pk")` |
| Strict template filter argument `\|default:entry.actor.get_username` | `/audit/` list and detail would 500 for any anonymous audit event (failed logins, rate limits) | Changed to `\|default:"anonymous"` using the service's stored fallback label |
| Missing `__init__.py` in seven apps | `manage.py test` silently discovered only 49 of 185 tests; CI would have missed 136 tests | Added package markers to all apps |

## Pending

These are not defects — they are items that require a decision or an environment:

- **Optional packages not installed in this environment.** OCR (pytesseract/easyocr),
  QR (opencv-python-headless/pyzbar), speech-to-text (faster-whisper/whisper) and PDF
  (reportlab) are absent, so those capabilities correctly degrade to `NEEDS_REVIEW` /
  print-view fallback. Install them (see `DEPLOYMENT.md` §7) to enable them.
- **External reputation keys unset.** `GOOGLE_SAFE_BROWSING_API_KEY` and
  `VIRUSTOTAL_API_KEY` are empty, so URL scans rely on structural analysis only and
  record a limitation.
- **`GEMINI_API_KEY` unset.** The assistant runs in "not configured" mode. Set the key
  to enable explanations.
- **Shared cache not configured.** The default `LocMemCache` makes rate limits
  per-process; configure Redis for multi-instance deployments.
- **Production deployment not performed.** The deployment files are ready, but no live
  environment has been provisioned from this workspace.
- **Scheduling of `purge_expired_data`.** The command exists; scheduling it (Render Cron
  / crontab) is an operational task.
- **`collectstatic` not yet run locally.** `STATIC_ROOT` (`staticfiles/`) is empty until
  `manage.py collectstatic` is run; this is expected in development (`DEBUG=True` serves
  from `STATICFILES_DIRS`).

## Blocked

- **None.** No task is blocked on an external dependency at this time.

## Hard rules verified in code and tests

- No fabricated statistics, user counts, threat counts, accuracy figures or
  certifications anywhere in the product.
- No claim that an unconfigured integration works — affected modules return
  `NEEDS_REVIEW` with an explicit limitation.
- No OTP/PIN/password/CVV/card-number collection, ever.
- No automatic visiting of submitted URLs (SSRF protection).
- No auto-promotion of user submissions to verified threats (administrator-only).
- `NEEDS_REVIEW` is returned when evidence is insufficient.
- A single common keyword is never enough (correlated-term matching + corroboration
  caps).
- Gemini explains structured evidence only and may not invent indicators.
- No fake buttons, no hardcoded dashboard analytics, no fake scanner results.
