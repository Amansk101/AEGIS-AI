# AEGIS AI — Security

AEGIS AI is a defensive security product, so its own security posture matters. This
document describes the threat model, the controls that are implemented, the
responsible-AI rules enforced in code, and the things AEGIS AI deliberately does **not**
do.

> AEGIS AI makes no claim to any external security certification. It is not "ISO
> certified", "SOC 2 compliant" or "government approved" — no such claim appears
> anywhere in the product, and none should be added.

---

## 1. Threat model

AEGIS AI is a multi-user web application that ingests untrusted content (messages,
links, images, audio) from authenticated users. Relevant adversaries and risks:

| Threat | Example | Primary control |
| --- | --- | --- |
| Credential theft via the product itself | A scammer uses the assistant to ask a victim for an OTP | Assistant guardrail + safe refusal (fail-closed) |
| Server-side request forgery (SSRF) | A user submits `http://169.254.169.254/...` and expects the server to fetch it | Submitted URLs are **never** fetched; only parsed structurally |
| Cross-user data exposure | User A opens User B's report or upload | Owner checks on every object-scoped route; private storage |
| Account takeover | Credential stuffing on the login form | Login rate limiting, audit logging, Django password validators |
| Privilege escalation | A normal user reaches an admin route | `is_staff` checks on all admin views + staff-only URL namespace |
| Malicious file upload | Oversized or wrong-type image/audio | Size + content-type validation, private storage outside web root |
| Threat-intel poisoning | A user "reports" a legitimate domain to get it blocked | User submissions are never auto-verified; admin-only promotion |
| Log leakage | Passwords or OTPs written to logs | Redaction in `audit.services`; the platform never receives secrets at all |
| Information disclosure via errors | A stack trace with settings | Custom error handlers; `DEBUG` off in production |

**Out of scope / explicit non-goals:** AEGIS AI does not attempt to detect *all* fraud.
It reports likelihood from the evidence supplied and can produce both false positives
and false negatives. It is not a substitute for reporting fraud to the authorities
(India: **cybercrime.gov.in** / **1930**).

## 2. What AEGIS AI never does

These are product invariants, enforced in code and covered by tests:

1. **Never asks for or stores secrets.** No OTP, UPI PIN, ATM/card PIN, CVV, password,
   net-banking credential or full card number is requested, collected or persisted
   anywhere in the schema.
2. **Never visits a submitted URL.** URL analysis is purely structural (host, TLD,
   subdomain depth, IP host, punycode, shortener, HTTPS, lookalike heuristics) plus
   optional reputation API calls. The server never fetches the link, preventing SSRF.
3. **Never follows a QR payload.** A decoded QR payload is classified, not opened.
4. **Never auto-promotes user reports.** A `ThreatReport` starts `PENDING`; only an
   administrator can create/verify the corresponding indicator.
5. **Never fabricates statistics or capabilities.** No invented user counts, threat
   counts, accuracy figures or certifications. Missing integrations degrade to
   `NEEDS_REVIEW` with an explicit limitation.
6. **Never lets a single keyword decide.** Detectors require *correlated* terms before
   raising an indicator, and the engine caps single-category evidence at `HIGH`.
7. **Never lets the LLM decide.** Gemini receives only the engine's structured evidence
   and may not introduce new indicators.

## 3. Authentication and sessions

- Django's built-in authentication with `auth.User` plus a `Profile`.
- **Password validators:** `UserAttributeSimilarityValidator`,
  `MinimumLengthValidator`, `CommonPasswordValidator`, `NumericPasswordValidator`.
- **Session security:**
  - `SESSION_COOKIE_HTTPONLY = True`
  - `SESSION_COOKIE_SAMESITE = "Lax"`, `CSRF_COOKIE_SAMESITE = "Lax"`
  - `SESSION_COOKIE_AGE` default 8 hours; `SESSION_SAVE_EVERY_REQUEST = True`
  - In production: `SESSION_COOKIE_SECURE` and `CSRF_COOKIE_SECURE` are on and SSL
    redirect is enabled (`AEGIS_SECURE_COOKIES` derives from `DEBUG`).
- **Login protection:** cache-backed rate limiting on login attempts (default
  `10/15m`), with `LOGIN_FAILED` and `RATE_LIMITED` audit entries. Suspended accounts
  are refused at login.
- **Password reset:** Django's token-based flow (`uidb64`/`token`), with
  `PASSWORD_RESET_REQUEST` / `PASSWORD_RESET_COMPLETE` audit entries.

## 4. Authorisation

- Every scanner and report route is `@login_required`.
- Object-scoped routes (`scanner:result`, `scanner:reanalyse`, `scanner:delete`,
  `scanner:upload`, `reports:*`, notification mutations, assistant sessions) verify the
  object belongs to the requester; staff may also pass. A mismatch raises 403
  (`PermissionDenied`), not 404 (which would leak existence to a non-owner in some
  flows — the code uses 403 deliberately and consistently).
- All admin routes require `is_staff`; the admin navigation is only rendered for staff.
- Notification mutations and other state changes are POST-only.

## 5. Input validation and uploads

- Text input length is bounded by `MAX_TEXT_INPUT_LENGTH` (default 20 000 characters).
- Image uploads: `MAX_IMAGE_UPLOAD_SIZE` (default 8 MiB), allowed types
  `image/jpeg`, `image/png`, `image/webp`.
- Audio uploads: `MAX_AUDIO_UPLOAD_SIZE` (default 25 MiB), allowed types
  `audio/mpeg`, `audio/mp3`, `audio/wav`, `audio/x-wav`, `audio/ogg`, `audio/webm`,
  `audio/mp4`, `audio/x-m4a`, `audio/flac`.
- Hard request-body cap: `DATA_UPLOAD_MAX_MEMORY_SIZE` (default 30 MiB).
- Uploaded filenames are **discarded**; the stored name is regenerated as
  `{user_id}/{uuid4}{ext}` with a sanitised extension.
- All user input is auto-escaped by Django templates (no `|safe` on user content).

## 6. Private media storage

Evidence uploads are stored via `private_media_storage` under the project's
`private_uploads/` directory — **outside the static/media web root**. There is no public
URL. Files are served only by `scanner:serve_upload`, which:

1. loads the `UploadedFile`,
2. verifies ownership (or staff),
3. audit-logs `REPORT_DOWNLOADED`,
4. streams the bytes with `Content-Disposition` inline (images) or attachment
   (everything else) and `Cache-Control: private, no-store`.

`UploadedFile.delete()` removes the blob together with the row; `purge_expired_data`
removes expired blobs on schedule.

## 7. Rate limiting

Implemented in `apps/core/ratelimit.py` using the configured cache backend and rule
strings (`"<count>/<window>"`). Defaults:

| Key | Default | Applies to |
| --- | --- | --- |
| `scanner_submit` | `30/15m` | Every scanner submission |
| `assistant_message` | `60/15m` | Assistant messages |
| `contact_form` | `5/1h` | Public contact form |
| `login_attempt` | `10/15m` | Login attempts |

Exceeding a limit returns HTTP 429, renders the custom 429 page, and writes a
`RATE_LIMITED` audit entry. DRF clients additionally pass through
`ScopedRateThrottle` (`scanner` `60/hour`, `assistant` `120/hour`).

> For multi-instance deployments the cache must be **shared** (e.g. Redis) for rate
> limits to be enforced globally; the default `LocMemCache` is per-process.

## 8. Security headers and transport

| Setting | Value |
| --- | --- |
| `SECURE_CONTENT_TYPE_NOSNIFF` | `True` |
| `SECURE_REFERRER_POLICY` | `same-origin` |
| `X_FRAME_OPTIONS` | `DENY` |
| `SECURE_PROXY_SSL_HEADER` | `("HTTP_X_FORWARDED_PROTO", "https")` |
| `SECURE_SSL_REDIRECT` | on when `AEGIS_SECURE_COOKIES` is on |
| `SECURE_HSTS_SECONDS` | set when `DJANGO_HSTS_ENABLED=true` (default 1 year, include subdomains, preload) |

CSRF protection is Django's default middleware and is enabled everywhere.

## 9. Audit logging

`apps/audit/` records every security-relevant action (25 action types) with
actor, action, severity, target, metadata, client IP, user agent and a request id.

- **Redaction:** metadata keys matching sensitive names (`password`, `api_key`,
  `user_otp`, …) are replaced with `[redacted]`; long values are truncated; list values
  are stringified safely.
- **Client IP:** taken from `X-Forwarded-For` (first hop) when present, else
  `REMOTE_ADDR`.
- **Durability:** `actor_label` stores the username snapshot so history survives account
  deletion (`actor` is `SET_NULL`).
- **No secrets or message bodies** are ever written to the audit log.

## 10. Responsible-AI and assistant guardrails

- The assistant's system prompt forbids inventing indicators, statistics, accuracy
  figures, certifications or endorsements, and requires it to flag when the evidence
  context does not cover something.
- A **fail-closed post-filter** (`contains_secret_request` → `sanitise_reply`) replaces
  any model reply that requests an OTP/PIN/CVV/password with a fixed safe refusal and
  records a `safety_note`. The filter is deliberately conservative: even wording like
  *"Never share your OTP with anyone"* is treated as unsafe and replaced, because the
  cost of a false negative is higher than a false positive.
- The assistant is told a `NEEDS_REVIEW` result must not be described as safe or as
  fraud.
- The model never receives raw credentials — because AEGIS AI never has them.

## 11. Threat-intelligence integrity

- `ThreatIndicator` rows carry a `verification_status`; only `VERIFIED` and unexpired
  indicators (`is_active`) can contribute evidence to a scan.
- A `UniqueConstraint(indicator_type, value_hash)` prevents duplicates; values are
  normalised before hashing.
- `ThreatReport` (user-submitted) never influences scans on its own. Administrator
  approval creates/links the verified indicator and is audit-logged.

## 12. Risk-engine integrity

- Scoring is deterministic: identical evidence always produces the identical score.
- Evidence is de-duplicated by `key` and by `(category, label)`.
- Corroboration caps prevent escalation on thin evidence: a single category cannot
  exceed `HIGH`; all-weak evidence cannot exceed `MEDIUM`; zero evidence yields
  `NEEDS_REVIEW`.
- Score and confidence use separate formulas, so a high score is never conflated with
  certainty.

## 13. Privacy and data minimisation

- The platform collects the minimum: a username, an optional e-mail address and optional
  display preferences; scan metadata; structured evidence; audit entries.
- Raw submitted artefacts are not stored in the database. Text is stored only as a
  **masked, truncated** preview plus a hash.
- Evidence uploads expire (`AEGIS_UPLOAD_RETENTION_DAYS`, default 30) and are purged by
  `purge_expired_data`.
- Users can delete individual scans (removing result and blobs) and delete their whole
  account.

## 14. Production configuration checklist

- [ ] `DJANGO_DEBUG=false`
- [ ] A strong, unique `DJANGO_SECRET_KEY` (not the repo default)
- [ ] `DJANGO_ALLOWED_HOSTS` and `DJANGO_CSRF_TRUSTED_ORIGINS` set to real hostnames
- [ ] `DATABASE_URL` points at PostgreSQL over TLS
- [ ] `AEGIS_SECURE_COOKIES` on (secure cookies + SSL redirect)
- [ ] `DJANGO_HSTS_ENABLED=true` once HTTPS is verified end-to-end
- [ ] A **shared** cache backend (e.g. Redis) for global rate limiting
- [ ] Secrets supplied via environment, never committed (`/admin/`? see `.gitignore`)
- [ ] `manage.py check --deploy` reviewed
- [ ] Log aggregation configured for the `aegis` logger
- [ ] Automatic backups for the database

## 15. Reporting a vulnerability

Security disclosures should be sent through the platform's contact form using the
**Security disclosure** category, or to the maintainer of this deployment. Please do not
open a public issue for an unfixed vulnerability.
