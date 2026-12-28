# AEGIS AI — Product Requirements Document (PRD)

**Product:** AEGIS AI — Intelligent Digital Protection Platform
**Tagline:** DETECT. DEFEND. PROTECT.
**Document type:** Product Requirements Document
**Status:** Living document (describes the shipped product and the forward roadmap)
**Owner:** Product & Engineering

---

## 1. Overview

AEGIS AI is a defensive cybersecurity platform focused on **Indian digital-fraud
prevention**. It analyses suspicious content across multiple input types — **messages,
links, screenshots, UPI requests, QR codes and voice recordings** — and produces an
explainable **risk verdict** from a single deterministic risk engine, explained in
natural language (English / हिन्दी / मराठी) by a Gemini-powered assistant.

AEGIS AI is a **decision-support tool**. It reports *likelihood based on the evidence
it was given* — never a guarantee, and never a certification that content is safe.

This PRD describes what the product does today, the constraints it must honour, and
the direction of future releases. Where a capability depends on optional external
services or real labeled data, that dependency is stated explicitly.

---

## 2. Problem statement

Digital fraud in India (phishing links, fake UPI collect requests, malicious QR codes,
scam SMS/WhatsApp messages, voice-call scams) is high-volume and increasingly
convincing. Consumers lack an easy, trustworthy way to check "is this safe?" without:

- expertise to inspect a URL, UPI handle or QR payload,
- risking their own device by clicking a suspicious link,
- being misled by tools that over-claim certainty or fabricate confidence.

Existing consumer tools are opaque ("safe/unsafe" with no reasoning), often unsafe
(the tool itself visits the link), or dishonest (invented statistics and accuracy).

## 3. Goals and non-goals

### 3.1 Goals

1. Give users a fast, explainable risk assessment for suspicious digital content.
2. Use **one** deterministic verdict engine so assessment logic is consistent,
   auditable and testable.
3. Never over-claim: report limitations and prefer `NEEDS_REVIEW` over false certainty.
4. Keep users' data private: no raw artefact storage, no credential collection, no
   server-side URL visits.
5. Provide real (non-simulated) supervised ML as an *evidence source*, not a verdict.
6. Support Indian users in their own language with responsible-AI safeguards.

### 3.2 Non-goals

- Not a guaranteed fraud detector; false positives/negatives are possible.
- Not a substitute for a bank, law-enforcement (report at **cybercrime.gov.in** or
  **1930**) or a qualified professional.
- Not an offensive/red-team tool. No malware hosting, no attack tooling.
- Not a consumer mobile app in the current scope (web application only for now).

---

## 4. Target users and personas

| Persona | Description | Primary needs |
| --- | --- | --- |
| **Concerned consumer** | Everyday user who received a suspicious SMS/WhatsApp/link/call | Quick, plain-language verdict; clear "what to do next" |
| **Elderly / low-tech user** | Less able to judge a scam | Very simple guidance; local language; screenshot/voice scanning |
| **Small-business / merchant** | Receives UPI payment requests and QR codes | Verify UPI IDs, QR payloads and payment-pressure messages |
| **Registered user (analyst-lite)** | Uses history, reports, assistant | Track past scans, ask follow-up questions, download reports |
| **Staff / Security admin** | Operates the platform | Review threat queue, manage indicators/users, manage ML models, audit |
| **ML / Data operator (staff)** | Maintains model quality | Upload licensed datasets, train, evaluate, activate models |

---

## 5. Scope

### 5.1 In scope

- Web application (server-rendered Django templates + Bootstrap 5, no SPA framework).
- Six scanner modules: Message, URL, Screenshot (OCR), UPI, QR, Voice.
- Central deterministic risk engine producing band + score + confidence.
- Gemini AI assistant as an *explanation* layer (3 languages).
- Threat-intelligence store with human-verified indicators + user report queue.
- Reports (HTML / print / optional PDF) and in-app notifications.
- User dashboard and a staff/admin surface.
- Append-only audit logging, rate limiting, private media storage, retention purge.
- Real ML training subsystem: dataset management, leak-free training, model registry,
  inference bridge (8 modalities).
- i18n scaffolding (English / Hindi / Marathi).

### 5.2 Out of scope (current release)

- Native mobile apps.
- Real-time browser extension.
- Automatic URL fetching/browsing of submitted content.
- Automatic promotion of user reports to verified threats.
- Any collection of OTP/PIN/CVV/password/card numbers.
- Vision/acoustic deep-learning backbones (IMAGE/VOICE currently use OCR text /
  transcripts rather than raw pixels/audio).

---

## 6. Functional requirements

Priority legend: **P0** = must-have (shipped/required), **P1** = important, **P2** = nice-to-have.

### 6.1 Public site (P0)

- **FR-PUB-1:** Landing page with product value proposition and module overview.
- **FR-PUB-2:** Public pages: About, Features, How it works, Security, Responsible AI,
  FAQ, Privacy, Terms.
- **FR-PUB-3:** Contact form (rate-limited, persisted, audit-logged).
- **FR-PUB-4:** Honest statistics — activity figures are shown only once a real,
  configurable threshold is met; otherwise an explicit notice is shown. No invented
  numbers.

### 6.2 Identity & accounts (P0)

- **FR-ACC-1:** Registration (requires terms acceptance), login, logout.
- **FR-ACC-2:** Password reset (email flow) and password change.
- **FR-ACC-3:** Profile view/update; security overview page.
- **FR-ACC-4:** Account deletion with confirmation (password + username).
- **FR-ACC-5:** Suspended accounts are refused at login; staff can suspend/reactivate.
- **FR-ACC-6:** All auth-relevant actions are audit-logged.

### 6.3 Scan Centre and scanners (P0)

- **FR-SCAN-1:** Scan Centre hub listing all scanning modules.
- **FR-SCAN-2 Message:** Analyse pasted SMS/WhatsApp/email/chat text.
- **FR-SCAN-3 URL:** Structural analysis of a link *without visiting it*; optional
  external reputation lookups; SSRF-safe.
- **FR-SCAN-4 Screenshot:** Image upload → OCR text → analysis; user-corrected text path.
- **FR-SCAN-5 UPI:** UPI ID + optional context (collect-request / payment-pressure).
- **FR-SCAN-6 QR:** Decode QR payload (never followed) and classify it.
- **FR-SCAN-7 Voice:** Audio upload → local transcription → analysis; pasted transcript
  path.
- **FR-SCAN-8:** Per-module input validation (size/type), private storage, retention.
- **FR-SCAN-9:** Every module funnels into the same engine; successful submission
  redirects to a result page keyed by `AEG-XXXXXXXX` reference.
- **FR-SCAN-10:** Result page shows band, score, confidence, indicators, evidence,
  recommendations and limitations.
- **FR-SCAN-11:** History (filterable by type, paginated), reanalyse (owner), delete
  (owner/staff), JSON status endpoint.
- **FR-SCAN-12:** All submissions rate-limited; every scan audit-logged.

### 6.4 Central risk engine (P0)

- **FR-RISK-1:** One deterministic engine consumes `Evidence[]` and returns a
  `RiskAssessment` (score, band, confidence, limitations).
- **FR-RISK-2:** De-duplicate evidence by key and by (category, label); the stronger
  observation wins.
- **FR-RISK-3:** Weighted sum capped at 100; configurable bands
  (LOW ≤ 19, MEDIUM ≤ 44, HIGH ≤ 69, CRITICAL above).
- **FR-RISK-4:** Corroboration caps: a single indicator category never exceeds HIGH;
  entirely-weak evidence never exceeds MEDIUM; with no evidence → `NEEDS_REVIEW`.
- **FR-RISK-5:** Confidence computed **separately** from score (never the same formula).
- **FR-RISK-6:** `NEEDS_REVIEW` when input is unusable or a required optional capability
  is unavailable.
- **FR-RISK-7:** Limitation reporting surfaced in UI and passed to the assistant.
- **FR-RISK-8:** Must be pure, deterministic, dependency-free, and offline (no network,
  no randomness).

### 6.5 Threat intelligence (P0)

- **FR-INT-1:** Curated `ThreatIndicator` store (phishing domain, malicious URL, scam
  phone, suspicious UPI, fraud message pattern, QR threat, other).
- **FR-INT-2:** Indicators normalised + hashed; unique constraint on
  `(indicator_type, value_hash)`.
- **FR-INT-3:** Only **VERIFIED**, non-expired, active indicators influence a scan.
- **FR-INT-4:** Users submit suspicions → `ThreatReport` starts `PENDING`.
- **FR-INT-5:** A user report is **never** auto-promoted; only an administrator can
  verify, and every promotion is audit-logged.
- **FR-INT-6:** Staff review queue with approve/reject and indicator linking.

### 6.6 AI assistant (P1)

- **FR-AI-1:** Gemini REST client (stdlib only, never raises); returns structured
  `GeminiReply` with an error code when not configured.
- **FR-AI-2:** Explanation-only: receives only structured evidence the engine produced;
  may not invent indicators, statistics, accuracy figures or certifications.
- **FR-AI-3:** Fail-closed guardrail replaces any reply that requests OTP/PIN/CVV/
  password with a safe refusal, and records a safety note.
- **FR-AI-4:** Sessions/messages persisted; each exchange audit-logged (model, latency,
  sanitised flag).
- **FR-AI-5:** Language support: English / हिन्दी / मराठी (anything else → English).

### 6.7 Reports & notifications (P1)

- **FR-REP-1:** Single assembled view-model drives HTML, print and PDF reports.
- **FR-REP-2:** PDF export optional (ReportLab); absent → redirect to print view.
- **FR-REP-3:** Reports are owner-scoped; staff may view any; views/downloads logged.
- **FR-NOT-1:** In-app notifications on scan completion; unread badge; mark-read /
  mark-all / clear (POST-only). Email only when SMTP configured.

### 6.8 Dashboards (P1)

- **FR-DASH-1:** User dashboard with risk-level, trend and scan-type charts (server
  computed, Chart.js).
- **FR-DASH-2:** Staff overview, analytics, user management (search, suspend/reactivate).
- **FR-DASH-3:** Staff configuration page showing effective non-secret config; must never
  leak `SECRET_KEY`.

### 6.9 ML training subsystem (P1)

- **FR-ML-1:** Dataset management: import CSV/JSON/JSONL/TXT/ZIP; strict label mapping;
  duplicate/missing/corruption detection; class distribution; provenance/license.
- **FR-ML-2:** One specialised model family per modality (TEXT, URL, UPI, IMAGE, QR,
  VOICE, FILE, MULTIMODAL) with fallback routing
  (screenshot/voice → TEXT, QR → URL → TEXT).
- **FR-ML-3:** Leak-free training: de-duplicate before splitting; domain-grouped URL
  splits; stratified splits elsewhere; all metrics from real held-out evaluation.
- **FR-ML-4:** Registry with SHA-256 integrity check; one active model per modality;
  threshold-gated activation, deactivation and rollback; all audit-logged.
- **FR-ML-5:** Inference contributes exactly one `ML_MODEL` evidence item with neutral
  confidence; the engine still owns the verdict. No eligible model → no ML evidence and
  a clear reason.
- **FR-ML-6:** Production activation gates (non-bypassable): non-demo READY dataset;
  recorded source/license/labeling/intended-use; ≥ 500 unique records per class;
  ≥ 800 training rows; ≥ 200 held-out rows with ≥ 75 per class; plus precision/recall/
  F1/FPR gates.
- **FR-ML-7:** Demo/smoke-test datasets are permanently ineligible, even under forced
  activation. Staff AI Training Center is `is_staff`-only.
- **FR-ML-8:** Deploy rebuilds artifacts only from eligible, staff-uploaded, non-demo
  datasets in the database (Render filesystem is ephemeral).

### 6.10 Audit & compliance surfaces (P1)

- **FR-AUD-1:** Append-only audit log for security-relevant actions with sensitive-value
  redaction and actor label preserved across account deletion.
- **FR-AUD-2:** Staff can browse/filter/search/export audit logs (CSV).
- **FR-RET-1:** `purge_expired_data` command deletes expired uploads and blobs per
  retention policy; schedulable.

---

## 7. Non-functional requirements

### 7.1 Security (P0)

- Private media storage outside the public web root; streamed only after ownership/staff
  check; `Cache-Control: private, no-store`.
- No automatic visiting of submitted URLs (SSRF protection, asserted by test).
- CSRF on all state-changing requests; secure cookies; HSTS support; security headers.
- Rate limiting (cache-backed) with 429 + audit log; DRF scoped throttles for JSON.
- Sensitive-value redaction in audit metadata.

### 7.2 Privacy (P0)

- Raw artefacts are never stored in the database — only masked previews, hashes,
  structured indicators and evidence rows.
- No collection/storage of OTP, PIN, CVV, password or full card numbers, ever.
- Retention-based deletion of uploads; account deletion supported.

### 7.3 Reliability & honesty (P0)

- Every optional dependency is lazily imported and degrades to `NEEDS_REVIEW` +
  human-readable limitation when absent. Nothing is faked.
- A capability must never be reported as "working" when unconfigured.

### 7.4 Performance & scalability (P1)

- Analysis completes synchronously for text/URL/UPI; heavy media handling depends on
  optional local libraries.
- Static files served via WhiteNoise; app served by Gunicorn.
- Rate limiting per-process by default; Redis recommended for multi-instance.

### 7.5 Internationalization & accessibility (P1)

- UI strings translated (English / Hindi / Marathi); locale compilation command present.
- Semantic HTML, accessible charts/labels, Bootstrap 5 responsive layout.

### 7.6 Maintainability & testability (P1)

- Thin views delegate to services; detectors are pure functions; engine is pure.
- Full Django test suite covering engine, detectors, scanners, accounts, dashboards,
  notifications, intelligence, assistant, reports, audit, ML, and a route smoke test.
- `manage.py check` clean; migrations in sync (`makemigrations --check`).

### 7.7 Extensibility (P2)

- Documented extension points: new scanner type, new indicator category, new evidence
  source, new reputation provider, new ML modality/model type.

---

## 8. Key user flows

### 8.1 Quick scan (unauthenticated → registered)

1. Visitor opens landing → chooses a module (e.g., Message).
2. Pastes content → submits (rate-limited).
3. Engine returns band/score/confidence + indicators + recommended actions.
4. User may register to save history, download a report, or ask the assistant.

### 8.2 Screenshot/voice with missing capability

1. User uploads image/audio.
2. If OCR/ASR unavailable, module returns `NEEDS_REVIEW` + explicit limitation.
3. User may type the text / paste a transcript and re-analyse.

### 8.3 Threat report → verification

1. User submits a suspicion → `ThreatReport` `PENDING`.
2. Staff reviews in queue → approve (creates/links a verified indicator) or reject.
3. Verified indicators begin influencing future scans; action is audit-logged.

### 8.4 ML model promotion (staff)

1. Staff uploads a licensed, labeled dataset with provenance.
2. Training runs; metrics come from a real held-out evaluation.
3. Activation requires all quality/data gates; demo and thin datasets are rejected.
4. Activated model contributes ML evidence; the engine still decides the verdict.

---

## 9. Data model (summary)

Authoritative detail is in [DATABASE.md](DATABASE.md). Principal entities:

- **Accounts:** `Profile` (extends `auth.User`).
- **Scanner:** `Scan`, `ScanResult`, `Evidence`, `UploadedFile`, `ScanFeedback`.
- **Intelligence:** `ThreatIndicator`, `ThreatReport`.
- **Assistant:** `ChatSession`, `ChatMessage`.
- **Notifications:** `Notification`.
- **Audit:** `AuditLog`.
- **Core:** `ContactMessage`.
- **ML:** `Dataset`, `DatasetRecord`, `TrainingJob`, `MLModel`.

---

## 10. Success metrics

Metrics must be **real and measured**, never fabricated. Instrumentation should support:

| Area | Metric | Target (initial) |
| --- | --- | --- |
| Adoption | Scans per active user | Baseline → grow |
| Engagement | % users who run ≥ 2 scans | Increasing |
| Quality | Precision / Recall / F1 / FPR on held-out test sets | Meet activation gates (P ≥ 0.80, R ≥ 0.60, F1 ≥ 0.70, FPR ≤ 0.20) |
| Safety | % scans returning a limitation instead of a guess when capability missing | 100% honest behaviour |
| Coverage | Modalities with an eligible production model | 0 → 8 (data-dependent) |
| Trust | Report-download and assistant-usage rates | Increasing |
| Reliability | Route smoke test + full suite passing | 100% pass |

> Note: Real-world accuracy targets require representative, licensed, labeled data.
> Without it, the product intentionally reports deterministic-rule results and shows
> no fabricated AI confidence.

---

## 11. Constraints and assumptions

- **No representative production training data ships with the repo.** Bundled corpora
  are hand-authored smoke-test fixtures and are demo-only.
- **Optional dependencies** (OCR, QR decode, ASR, PDF, reputation keys) may be absent;
  behaviour must degrade honestly.
- **Render filesystem is ephemeral;** ML artifacts are git-ignored and rebuilt at deploy
  from eligible DB-backed datasets.
- **Gemini explains, never decides;** the deterministic engine is the sole verdict
  authority.
- Stack is **Django + Bootstrap 5**, server-rendered; no SPA framework.

---

## 12. Compliance & responsible-AI requirements

- No fabricated statistics, user counts, threat counts, accuracy figures or
  certifications anywhere in the product.
- No false capability claims.
- No secret/credential collection.
- No automatic URL visits.
- No auto-promotion of user submissions.
- A single common keyword is never enough (correlated-term matching + corroboration caps).
- `NEEDS_REVIEW` over false certainty.
- ML provides evidence only; uncalibrated model output is labelled as a **model threat
  score**, not a calibrated probability.
- Explicit disclaimers on reports; guidance to report fraud via official channels.

---

## 13. Release plan (roadmap)

| Release | Theme | Contents |
| --- | --- | --- |
| **R1 (shipped)** | Core platform | Public site, accounts, 6 scanners, central engine, intelligence, assistant, reports, notifications, dashboards, audit, security hardening, tests |
| **R2 (shipped)** | Real ML subsystem | Datasets, leak-free training, registry/versioning, inference bridge, 8 modalities, staff Training Center, production activation gates |
| **R3 (shipped, pending deploy)** | Model honesty & quality gates | Demo-data exclusion, non-bypassable gates, uncalibrated-score labelling, deploy-time artifact rebuild from eligible data. *Local + uncommitted at time of writing.* |
| **R4 (planned)** | Data & accuracy | Ingest licensed/labeled datasets; train + evaluate all modalities; enable optional OCR/ASR/QR/PDF and reputation providers; schedule retention purge; configure shared cache |
| **R5 (proposed)** | Reach & depth | Richer multimodal fusion, calibration of ML scores, expanded Indian-language coverage, browser-extension exploration |

---

## 14. Risks and mitigations

| Risk | Impact | Mitigation |
| --- | --- | --- |
| No real training data | Models can't reach production accuracy | Honest deterministic fallback; strict activation gates; clear staff process to upload licensed data |
| Optional deps missing | Screenshot/voice/QR/PDF unavailable | Lazy import + `NEEDS_REVIEW` + limitation; user-provided text/transcript path |
| Over-claiming AI certainty | Loss of user trust, harm | Uncalibrated score labelled as "model threat score"; neutral evidence confidence; disclaimers |
| Ephemeral Render disk | Models lost on deploy | Rebuild artifacts at deploy from eligible DB datasets |
| Rate limits per-process | Inconsistent limits across instances | Configure Redis shared cache |
| Fraud target abuse | Users misled by false negatives | Always show limitations; guidance to verify via official channels; `NEEDS_REVIEW` default |

---

## 15. Open questions

1. Which licensed datasets will be procured for each modality, and under what license?
2. Should IMAGE/VOICE graduate to dedicated vision/acoustic backbones, and when?
3. What is the target calibration approach for ML scores (isotonic/Platt) in R5?
4. Will a persistent disk be provisioned on Render to retain trained artifacts?
5. Priorities and scope for a future mobile/browser-extension surface?

---

## 16. Related documents

- [README.md](README.md) — product overview and quick start
- [ARCHITECTURE.md](ARCHITECTURE.md) — components and data flow
- [DATABASE.md](DATABASE.md) — persistence model
- [API_DOCUMENTATION.md](API_DOCUMENTATION.md) — route and interface reference
- [SECURITY.md](SECURITY.md) — threat model and controls
- [AI_TRAINING_GUIDE.md](AI_TRAINING_GUIDE.md) — ML operator guide
- [TESTING.md](TESTING.md) — test strategy
- [DEPLOYMENT.md](DEPLOYMENT.md) — deployment guide
- [USER_GUIDE.md](USER_GUIDE.md) — end-user walkthrough
- [DEVELOPMENT_PROGRESS.md](DEVELOPMENT_PROGRESS.md) — completed / pending / blocked
