# AEGIS AI — Architecture

This document describes how AEGIS AI is put together: the Django project layout, the
request lifecycle, the central risk engine, the scan pipeline, and the surrounding
services (threat intelligence, assistant, reporting, audit, notifications).

It is written to be read top-to-bottom, but the section headings are stable so you can
jump to the layer you care about.

---

## 1. Design principles

1. **One verdict engine.** Every scanner — message, URL, screenshot, UPI, QR, voice —
   produces `Evidence` objects and hands them to the *same* deterministic engine. No
   module computes its own risk score.
2. **Deterministic core, optional AI.** The score and band are computed from explicit
   rules with no network calls and no randomness. Gemini only *explains* the evidence;
   it never produces or alters the verdict.
3. **Fail soft, fail honest.** Every optional dependency (OCR, QR decoding,
   speech-to-text, PDF, reputation, assistant) is imported lazily and, when absent,
   returns `NEEDS_REVIEW` plus a human-readable limitation. Nothing is faked.
4. **Evidence-first persistence.** Raw artefacts are never stored in the database. Only
   masked previews, hashes, structured indicators and evidence rows are stored.
5. **Least privilege.** Evidence uploads live outside the public web root and are
   streamed only after an ownership/staff check. User threat reports never influence a
   scan until an administrator verifies them.
6. **Everything auditable.** Security-relevant actions are written to an append-only
   audit log with redaction of sensitive values.

## 2. Django project layout

```
config/                  project package
├── settings.py          environment-driven settings
├── urls.py              root URLconf (+ custom error handlers)
├── wsgi.py / asgi.py    deployment entry points

apps/                    all AEGIS AI applications
├── core/                public site, navigation, errors, storage, rate limiting
├── accounts/            auth, profile, moderation, password reset
├── dashboard/           user dashboard and staff/admin surface
├── risk_engine/         the deterministic engine (pure Python + constants)
├── scanner/             detectors + orchestration + persistence
├── reports/             HTML / print / PDF report rendering
├── notifications/       in-app alerts
├── intelligence/        verified indicator store + user threat reports
├── ai_assistant/        Gemini client, guardrails, chat sessions
├── ml/                  real ML training, dataset management, model registry
└── audit/               append-only security log
```

`INSTALLED_APPS` registers all eleven apps plus Django's own apps and DRF. `MIDDLEWARE`
adds two project middleware classes after Django's defaults:

- `apps.accounts.middleware.UserActivityMiddleware` — updates `Profile.last_seen_at`
  for authenticated requests (throttled).
- `apps.audit.middleware.AuditRequestMiddleware` — attaches a request id and client IP
  to the request so audit entries and rate limits can reference them.

`ROOT_URLCONF` is `config.urls`, which includes each app's URLconf under a prefix and
wires custom handlers for 400 / 403 / 404 / 429 / 500. See
[API_DOCUMENTATION.md](API_DOCUMENTATION.md) for the route table.

### App layering

Each app follows the same internal shape where it applies:

```
models.py       persistence
services.py     business logic (the only place that mutates domain state)
views.py        HTTP concerns: auth, permissions, forms, templates
forms.py        input validation
urls.py         routing (app_name namespace)
tests.py        automated tests
```

Views are thin: they validate input and delegate to a service function. This keeps the
risk engine and scanner pipeline testable without HTTP.

## 3. Request lifecycle

```
Browser
  │  HTTPS
  ▼
SecurityMiddleware            (HTTPS redirect, HSTS, nosniff, referrer policy)
  ▼
WhiteNoiseMiddleware          (serves hashed static files)
  ▼
SessionMiddleware             (session cookie)
  ▼
CommonMiddleware / Csrf / Authentication
  ▼
UserActivityMiddleware        (last_seen_at)
  ▼
AuditRequestMiddleware        (request id + client IP)
  ▼
URLconf → view
        │
        ├── permission check (login required / staff required / owner check)
        ├── form validation
        ├── service call  →  evidence  →  risk engine  →  ScanResult
        ├── audit log + notification
        └── template render (Bootstrap 5, Chart.js where charts are used)
  ▼
Response (with security headers, masked previews only)
```

Error responses (400 / 403 / 404 / 429 / 500) are rendered by
`apps.core.views.custom_*` using the templates in `templates/errors/`.

## 4. The central risk engine (`apps/risk_engine/`)

The engine converts a list of `Evidence` objects into a `RiskAssessment`. It is pure,
deterministic and dependency-free.

```
apps/risk_engine/
├── constants.py       ScanType, RiskLevel, IndicatorCategory, EvidenceSource
├── schema.py          Evidence, Indicator, RiskAssessment dataclasses
├── engine.py          RiskEngine.assess(...) — the orchestrator
├── scoring.py         dedupe, score, corroboration caps, confidence, bands
├── recommendations.py builds the recommended-actions list
├── text.py            normalisation, keyword hits, digit masking, clamping
└── tests.py           18 tests
```

### 4.1 Evidence

An `Evidence` item carries `key`, `category`, `label`, `description`, `weight`,
`severity`, `confidence`, `snippet` and `source`. Detectors create these directly; the
engine never invents them.

### 4.2 Scoring pipeline

1. **Deduplicate** — collapsed by `key`, and also by `(category, label)` so two rules
   reporting the same indicator do not double-count. The stronger observation wins.
2. **Sum** the distinct weights, capped at `RISK_MAX_SCORE` (100).
3. **Band** the score using configurable thresholds:
   `LOW ≤ 19`, `MEDIUM ≤ 44`, `HIGH ≤ 69`, `CRITICAL` above.
4. **Apply corroboration caps** (`cap_level`):
   - a *single* indicator category can never exceed `HIGH`;
   - evidence that is entirely weak (weight ≤ `WEAK_EVIDENCE_WEIGHT`, 8) can never
     exceed `MEDIUM` (and stays `LOW` unless there are ≥ 3 weak observations);
   - with no evidence at all, the level is `NEEDS_REVIEW`.
5. **Compute confidence separately** (`compute_confidence`) from the reliability of the
   individual observations, the strength of the strongest signal and the number of
   independent categories. Confidence is never the same formula as the score.

The scoring module documents the design goals explicitly: deterministic, explainable,
de-duplicated, corroborated, separated.

### 4.3 Verdicts

| Band | Meaning |
| --- | --- |
| `LOW` | No strong indicators; **not** a safety certificate |
| `MEDIUM` | Some indicators; proceed with caution |
| `HIGH` | Multiple corroborating indicators |
| `CRITICAL` | Strong, multi-category evidence of fraud |
| `NEEDS_REVIEW` | Evidence insufficient, or a required capability was unavailable |

`NEEDS_REVIEW` is returned when `analyzed=False` (unusable input / missing optional
capability) or when no evidence was collected at all.

### 4.4 Limitation reporting

The assessment carries a `limitations` list. The engine adds entries for
non-corroborated evidence, single-indicator results, and unreachable reputation
providers. Detectors add entries when a capability was missing. These are surfaced in
the UI and passed to the assistant so it never over-claims.

## 5. The scan pipeline (`apps/scanner/`)

```
apps/scanner/
├── models.py          Scan, ScanResult, Evidence, UploadedFile
├── services.py        the only writer of scan records
├── forms.py           per-module input forms (size/type validation)
├── views.py           scan centre, 6 scanners, history, result, reanalyse, delete
├── urls.py
└── detectors/
    ├── base.py        DetectionResult, snippet/ correlation helpers
    ├── message.py     text analysis (used by message, OCR and voice paths)
    ├── url.py         structural URL analysis + optional reputation
    ├── upi.py         UPI request analysis
    ├── ocr.py         screenshot → text (optional)
    ├── qr.py          QR → payload (optional decoder)
    ├── voice.py       audio → transcript (optional)
    └── reputation.py  optional external reputation providers
```

### 5.1 Detectors are pure

A detector is a pure function of its input. It never touches the database, never makes a
network call unless a provider is explicitly configured, and always returns a
`DetectionResult` (evidence + metadata + limitations + `analyzed` flag). This is what
makes the modules independently testable and safe.

The `correlated_terms(text, primary, secondary, window)` helper is the mechanism that
enforces *"a single common keyword is never enough"*: an indicator is only raised when a
**topic** term and a **context** term appear near each other. `snippet_around` produces
a digit-masked excerpt so evidence can be shown without exposing the raw value.

### 5.2 Orchestration

`apps/scanner/services.py` owns the pipeline. Every module funnels through
`_finalise`:

1. cross-check the collected metadata and masked preview against the **verified**
   threat-intelligence store (`intelligence.build_known_indicator_evidence`);
2. run `RiskEngine().assess(...)`;
3. atomically persist `ScanResult` and rewrite the de-duplicated `Evidence` rows;
4. create an in-app notification for the owner;
5. write an audit entry (`SCAN_COMPLETED`).

`_new_scan` creates the `Scan` row with a human-readable reference id
(`AEG-XXXXXXXX`, generated from `secrets.token_hex`), a masked `input_preview` and an
`input_hash`. Uploaded files are stored via `_store_upload` using private storage and a
retention deadline.

Screenshot and voice paths share the message detector: OCR/ASR extracts text and the
message analysis runs on it. If the user supplies corrected text/transcript, that text
is analysed directly and the platform records which source was used
(`ocr` / `user_corrected` / `transcript`).

### 5.3 Reanalysis and deletion

- `reanalyse_scan` re-runs the message analysis on user-corrected text (owner only) and
  updates the preview and hash before re-finalising.
- `delete_scan` removes the scan, its result and its blobs (owner or staff only) and
  records the deletion.

## 6. AI/ML training subsystem (`apps/ml/`)

A real, end-to-end supervised-learning subsystem. Full operator documentation is
in [AI_TRAINING_GUIDE.md](AI_TRAINING_GUIDE.md); the architecture summary is here.

```
apps/ml/
├── constants.py       Modality, DatasetLabel, ModelType, ModelStatus, TrainingStatus
├── models.py          Dataset, DatasetRecord, TrainingJob, MLModel
├── datasets.py        strict import/validation/stats for CSV/JSON/JSONL/TXT/ZIP
├── features.py        TextNormalizer + URL/UPI feature extractors (module-level,
│                      so serialised pipelines reload cleanly)
├── training.py        real scikit-learn training + held-out evaluation
├── registry.py        artifact storage, SHA-256 integrity, load cache, deployment
├── inference.py       turns a prediction into one ML_MODEL Evidence item
├── services.py        create_dataset / run_training / activate / rollback / overview
├── views.py + urls.py staff-only AI Training Center (/ml/…)
├── management/commands/{train_*_model, train_all_models, seed_ml_dataset}
└── tests.py           real-training test suite (no mocks)
```

### 6.1 One model per modality

The orchestrator picks a specialised model family per input (`SCAN_TYPE_MODALITY`):
`TEXT`, `URL`, `UPI`, `IMAGE`, `QR`, `VOICE`, `FILE` and `MULTIMODAL`. All eight
have a fully implemented training pipeline. IMAGE and VOICE are trained on
OCR-extracted text and speech transcripts (a dedicated vision/acoustic backbone is
optional, not required); QR trains on decoded payloads, FILE on JSON file metadata
and MULTIMODAL on the vector of per-modality scores. A scan prefers its own
modality's model and falls back to a related one (screenshot/voice → `TEXT`,
QR → `URL` → `TEXT`) when the primary model is not deployed.

### 6.2 Evidence, not verdicts

An active model contributes exactly one `Evidence` item with source `ML_MODEL`
(severity scaled from an uncalibrated classifier score, model name + version
recorded). Its evidence confidence is neutral; it is weighed alongside every
deterministic signal, and the central engine still owns the verdict. When no
eligible model is active for a modality, `inference.analyse()` returns no evidence
and a clear reason, so the scanner falls back to deterministic rules and never
shows a fabricated AI confidence.

### 6.3 Leak-free training

Duplicates are dropped *before* splitting; URL datasets are split grouped by
registrable domain (the same site never appears in train and test); other splits
are stratified. Every reported metric comes from an actual held-out evaluation.
Training refuses to proceed (with a precise reason) on a single class, too few
samples per class, or an unimplemented modality.

### 6.4 Registry, integrity and deployment

Trained pipelines are serialised to `ML_ARTIFACT_DIR` (outside `MEDIA_ROOT`,
git-ignored), checksummed with SHA-256, and integrity-verified before every load.
Promotion to `ACTIVE` is gated on real evaluation thresholds, only one model per
modality may be active, and activation/deactivation/rollback are audit-logged.
In addition, demo datasets are permanently ineligible for production, even under
forced activation. Production models require recorded source, license, labeling
method and intended use, at least 500 unique records per class, 800 training
records, and a 200-record independent test split with at least 75 examples from
each class. The deploy command rebuilds artifacts only from eligible staff-
uploaded datasets; bundled smoke-test data is never served as a production model.

## 7. Threat intelligence (`apps/intelligence/`)

The intelligence store is **database-backed and human-verified**:

- `ThreatIndicator` holds curated indicators (phishing domain, malicious URL, scam
  phone, suspicious UPI, fraud message pattern, QR threat, other). Values are
  normalised and hashed (`value_hash`) so lookups and de-duplication are stable, with a
  unique constraint on `(indicator_type, value_hash)`.
- `ThreatReport` holds **user-submitted suspicions**. A report starts `PENDING` and is
  reviewed by an administrator.

**Hard rule:** a user submission is *never* auto-promoted to a verified threat. Only an
administrator can set an indicator `VERIFIED`, and that action is audit-logged. When a
report is approved, the administrator creates/confirms the corresponding indicator and
links it back via `promoted_indicator`.

`build_known_indicator_evidence(metadata, preview)` is the scanner's read path. It only
ever returns evidence for indicators whose `is_active` property is true (i.e. `VERIFIED`
and not expired); everything else is ignored.

## 8. AI assistant (`apps/ai_assistant/`)

The assistant is an **explanation layer**, not a detector.

- `gemini.py` is a small stdlib-only client (`urllib.request`) for the Gemini REST API.
  It never raises: failures come back as a structured `GeminiReply` with an `error`
  code. When `GEMINI_API_KEY` is empty it returns `error="not_configured"`.
- `services.py` builds the system prompt, assembles an *evidence context* digest from
  the deterministic report (`build_report_context`), and posts the conversation.
- **Guardrails:** `contains_secret_request` (fail-closed regex) detects replies that
  request an OTP/PIN/CVV/password; `sanitise_reply` replaces such a reply with a safe
  refusal and records a safety note. This runs even if the model misbehaves.
- **No invention:** the system prompt forbids inventing indicators, statistics,
  accuracy figures, certifications or endorsements, and requires the model to state
  when the context does not cover something.
- Sessions and messages are persisted (`ChatSession`, `ChatMessage`) and every exchange
  is audit-logged (`ASSISTANT_MESSAGE`) with the model name, latency and whether the
  reply was sanitised.

## 9. Reporting (`apps/reports/`)

`build_report_context(scan)` assembles the report view-model: brand, reference,
scan type, band, score, confidence, indicators, evidence, recommendations, limitations
and fixed disclaimers. The same view-model drives:

- the HTML report (`/reports/<reference>/`),
- the print view (`/reports/<reference>/print/`), and
- the PDF export (`/reports/<reference>/pdf/`).

PDF rendering uses ReportLab, which is **optional**: `services.py` raises
`PdfUnavailable` when ReportLab is not importable and the view redirects to the print
view instead of failing.

Reports are strictly owner-scoped; staff may view any report. Views and downloads are
audit-logged (`REPORT_VIEWED`, `REPORT_DOWNLOADED`).

## 10. Notifications (`apps/notifications/`)

In-app notifications are created when a scan completes and are surfaced through a
context processor (unread badge) and the notification list. E-mail is only ever
attempted when SMTP is configured (`AEGIS_EMAIL_ENABLED`). `mark_read`, `mark_all_read`
and `clear_all` are POST-only state changes.

## 11. Audit logging (`apps/audit/`)

`log_action(...)` writes an `AuditLog` row for each security-relevant action (25 action
values across authentication, scanning, intelligence, moderation, assistant and
configuration). Metadata is redacted: keys matching sensitive names (`password`,
`api_key`, `user_otp`, …) become `[redacted]`, long values are truncated, and the client
IP is resolved from `X-Forwarded-For` (behind a trusted proxy) or `REMOTE_ADDR`. The
actor's username is copied into `actor_label` so history survives account deletion.
Staff can browse, filter, search and export audit logs as CSV.

## 12. Cross-cutting concerns

### 12.1 Private media storage

`apps/core/storage.py` provides `private_media_storage` (`base_url=None`), writing under
`AEGIS_PRIVATE_UPLOAD_DIR` (`private_uploads/`). Files are never in the public web root.
`UploadedFile.delete()` removes the blob alongside the row.

### 12.2 Rate limiting

`apps/core/ratelimit.py` implements a cache-backed limiter keyed by client identity.
Rule strings (e.g. `"30/15m"`) are configured under `RATE_LIMITS`. Triggered limits
return 429 and are audit-logged (`RATE_LIMITED`). DRF endpoints additionally use
`ScopedRateThrottle` with `scanner` and `assistant` scopes.

### 12.3 Data retention

`manage.py purge_expired_data` deletes expired uploads (and their blobs) based on
`AEGIS_UPLOAD_RETENTION_DAYS`. It is suitable for scheduling as a cron job.

### 12.4 Configuration surface

`apps/dashboard/views.staff_config` renders the *effective, non-secret* configuration
(which integrations are configured, thresholds, limits). A test asserts it never leaks
`SECRET_KEY`.

## 13. Extension points

- **New scanner type** — add a `ScanType`, a pure detector returning a
  `DetectionResult`, a form, a view, a template and a URL entry. It will inherit the
  central engine, persistence, notifications and audit logging automatically.
- **New indicator category** — add it to `IndicatorCategory`; the engine, reports and
  assistant consume categories generically.
- **New evidence source** — add it to `EvidenceSource`; the engine treats sources
  uniformly.
- **New reputation provider** — extend `detectors/reputation.py`; always degrade to a
  limitation when misconfigured.
- **New ML modality/model type** — add the modality to `Modality`, implement its
  extractor/training branch and evaluation in `apps/ml/`, and map a scan type to it in
  `inference.SCAN_TYPE_MODALITY`. It inherits dataset management, registry, integrity
  checks, deployment and the training dashboard.

See [DATABASE.md](DATABASE.md) for the persistence model and
[SECURITY.md](SECURITY.md) for the controls in detail.
