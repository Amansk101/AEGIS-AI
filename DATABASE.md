# AEGIS AI — Database Reference

This document lists every model, field, index and constraint in the AEGIS AI schema,
plus the migration layout and retention behaviour.

The schema is deliberately conservative: AEGIS AI stores **metadata and structured
evidence only** — never raw uploaded artefacts in the database, and never credentials.

---

## 1. Overview

| App | Models | Migration file |
| --- | --- | --- |
| `apps.core` | `ContactMessage` | `0001_initial.py` |
| `apps.accounts` | `Profile` | `0001_initial.py` |
| `apps.scanner` | `Scan`, `ScanResult`, `Evidence`, `UploadedFile` | `0001_initial.py` |
| `apps.intelligence` | `ThreatIndicator`, `ThreatReport` | `0001_initial.py` |
| `apps.notifications` | `Notification` | `0001_initial.py` |
| `apps.ai_assistant` | `ChatSession`, `ChatMessage` | `0001_initial.py` |
| `apps.audit` | `AuditLog` | `0001_initial.py` |
| `apps.dashboard` | *(no models)* | — |
| `apps.risk_engine` | *(no models — pure Python)* | — |

`django.contrib.auth.User` is used as the identity model (`AUTH_USER_MODEL`) and is
extended by `accounts.Profile` rather than replaced.

Verify the schema is current at any time with:

```powershell
.\.venv\Scripts\python.exe manage.py makemigrations --check --dry-run   # → "No changes detected"
```

## 2. Entity relationships

```
User (auth) 1───1 Profile
User 1───* Scan 1───1 ScanResult 1───* Evidence
Scan 1───* UploadedFile
Scan 1───* Notification        (optional link)
Scan 1───* ThreatReport        (optional link)
Scan 1───* ChatSession         (optional link)
User 1───* Notification
User 1───* ChatSession 1───* ChatMessage
User 1───* ThreatReport        (reporter)
User 1───* ThreatIndicator     (created_by / verified_by)
ThreatReport *───1 ThreatIndicator (promoted_indicator, optional)
User 1───* AuditLog            (actor, SET_NULL)
```

Two models use a non-default primary key:

- `accounts.Profile.user` — `OneToOneField(..., primary_key=True)`
- `scanner.ScanResult.scan` — `OneToOneField(..., primary_key=True)`

> **Implementation note:** because `ScanResult` has no `id` column, aggregate queries
> must use `Count("pk")`, not `Count("id")`.

## 3. `apps.core`

### `ContactMessage`

Public-site enquiries. Stored in the database so a message is never silently lost when
SMTP is unconfigured.

| Field | Type | Notes |
| --- | --- | --- |
| `id` | AutoField | PK |
| `name` | CharField(120) | |
| `email` | EmailField | |
| `category` | CharField(16) | choices: `GENERAL`, `TECHNICAL`, `SECURITY`, `PARTNERSHIP`, `PRIVACY` (default `GENERAL`) |
| `subject` | CharField(180) | |
| `message` | TextField | |
| `ip_address` | GenericIPAddressField | nullable — used for rate-limit forensics |
| `is_handled` | BooleanField | default `False`, indexed |
| `created_at` | DateTimeField | `auto_now_add`, indexed |

- **Ordering:** `-created_at`
- **Indexes:** `is_handled`, `created_at`

## 4. `apps.accounts`

### `Profile`

Extends `auth.User`. Extends the user with display preferences, acceptance record and
moderation state. **No credentials are stored here.**

| Field | Type | Notes |
| --- | --- | --- |
| `user` | OneToOneField(User) | **primary key**, `related_name="profile"` |
| `display_name` | CharField(120) | optional |
| `organisation` | CharField(160) | optional |
| `preferred_language` | CharField(8) | `en` / `hi` / `mr`, default `en` |
| `accepted_terms_at` | DateTimeField | set at registration |
| `is_suspended` | BooleanField | moderation state (admin-managed) |
| `suspended_reason` | CharField(280) | |
| `suspended_at` | DateTimeField | |
| `email_notifications` | BooleanField | only used when SMTP is configured |
| `notify_high_risk` | BooleanField | default `True` |
| `last_seen_at` | DateTimeField | updated by `UserActivityMiddleware` |
| `created_at` | DateTimeField | `auto_now_add` |
| `updated_at` | DateTimeField | `auto_now` |

- **Indexes:** `is_suspended` (`profile_suspended_idx`)
- **Methods:** `suspend(reason)`, `reactivate()`; **properties:** `display`,
  `is_administrator`
- A `post_save` receiver creates a `Profile` for every new user; `profile_for(user)`
  creates it lazily as a fallback.

## 5. `apps.scanner`

### `Scan`

A single analysis request.

| Field | Type | Notes |
| --- | --- | --- |
| `id` | AutoField | PK |
| `reference_id` | CharField(24) | unique, indexed, default `AEG-XXXXXXXX` |
| `user` | ForeignKey(User) | `related_name="scans"`, indexed, CASCADE |
| `scan_type` | CharField(16) | `MESSAGE` / `URL` / `SCREENSHOT` / `UPI` / `QR` / `VOICE`, indexed |
| `status` | CharField(12) | `PENDING` / `COMPLETED` / `FAILED`, indexed |
| `label` | CharField(160) | short user-facing summary |
| `input_preview` | TextField | **masked, truncated** copy — never the raw artefact |
| `input_hash` | CharField(64) | SHA-256 of the submitted value, indexed |
| `failure_reason` | CharField(300) | |
| `engine_version` | CharField(40) | e.g. `aegis-risk-engine/1.0` |
| `created_at` | DateTimeField | `auto_now_add`, indexed |
| `completed_at` | DateTimeField | nullable |

- **Ordering:** `-created_at`
- **Indexes:** `(user, -created_at)` `scan_user_time_idx`; `(user, scan_type)`
  `scan_user_type_idx`; `(status, -created_at)` `scan_status_time_idx`
- **Constraints:** `scan_reference_not_empty` — `~Q(reference_id="")`
- **Helpers:** `Scan.hash_input(value)`, properties `is_completed`, `is_high_risk`,
  `risk_level`

### `ScanResult`

The persisted outcome of the central risk engine. **One row per scan.**

| Field | Type | Notes |
| --- | --- | --- |
| `scan` | OneToOneField(Scan) | **primary key**, `related_name="result"` |
| `risk_score` | PositiveSmallIntegerField | 0–100 |
| `risk_level` | CharField(16) | `LOW`/`MEDIUM`/`HIGH`/`CRITICAL`/`NEEDS_REVIEW`, default `NEEDS_REVIEW`, indexed |
| `confidence` | FloatField | 0.0–1.0 (separate formula from the score) |
| `explanation` | TextField | deterministic narrative |
| `ai_narrative` | TextField | optional Gemini elaboration (explanation only) |
| `summary` | CharField(300) | one-line summary |
| `indicators` | JSONField (list) | user-facing indicators |
| `recommendations` | JSONField (list) | recommended actions |
| `limitations` | JSONField (list) | known limitations |
| `metadata` | JSONField (dict) | engine/detector metadata |
| `created_at` | DateTimeField | `auto_now_add` |
| `updated_at` | DateTimeField | `auto_now` |

- **Ordering:** `-created_at`
- **Indexes:** `(risk_level, -created_at)` `result_level_time_idx`; `(-risk_score)`
  `result_score_idx`
- **Properties:** `confidence_percent`, `indicator_count`

### `Evidence`

One **deduplicated** observation that contributed to a result.

| Field | Type | Notes |
| --- | --- | --- |
| `id` | AutoField | PK |
| `result` | ForeignKey(ScanResult) | `related_name="evidence_items"`, CASCADE |
| `key` | CharField(120) | indexed — dedupe key |
| `category` | CharField(40) | `IndicatorCategory` choices, indexed |
| `label` | CharField(160) | |
| `description` | TextField | |
| `weight` | PositiveSmallIntegerField | contribution to the score |
| `severity` | CharField(12) | `CRITICAL`/`HIGH`/`MEDIUM`/`LOW`/`INFO` |
| `confidence` | FloatField | default 0.7 |
| `snippet` | CharField(280) | **digit-masked** excerpt |
| `source` | CharField(16) | `EvidenceSource` (`rule`/`text`/`ocr`/`transcript`/`decoder`/`external`/`user`/`system`) |
| `order` | PositiveSmallIntegerField | display order |

- **Ordering:** `order`, `-weight`
- **Indexes:** `category` (`evidence_category_idx`)
- **Constraints:** `evidence_unique_key_per_result` — unique `(result, key)`

### `UploadedFile`

A user-supplied artefact stored **outside the public web root** via
`private_media_storage`.

| Field | Type | Notes |
| --- | --- | --- |
| `id` | AutoField | PK |
| `user` | ForeignKey(User) | `related_name="uploaded_files"`, CASCADE |
| `scan` | ForeignKey(Scan) | nullable, `related_name="files"`, SET_NULL |
| `kind` | CharField(10) | `IMAGE` / `AUDIO` |
| `file` | FileField | `private_media_storage`, path `{user_id}/{uuid}{ext}` |
| `original_name` | CharField(255) | |
| `content_type` | CharField(120) | |
| `size_bytes` | PositiveBigIntegerField | |
| `sha256` | CharField(64) | indexed |
| `created_at` | DateTimeField | `auto_now_add` |
| `expires_at` | DateTimeField | retention deadline enforced by `purge_expired_data` |

- **Ordering:** `-created_at`
- **Indexes:** `(user, -created_at)` `upload_user_time_idx`
- **Property:** `is_expired`
- **`delete()` override** removes the underlying blob together with the row.

## 6. `apps.intelligence`

### `ThreatIndicator`

A curated, administrator-verified indicator.

| Field | Type | Notes |
| --- | --- | --- |
| `id` | AutoField | PK |
| `indicator_type` | CharField(32) | 7 values, indexed |
| `value` | CharField(2048) | |
| `value_hash` | CharField(64) | computed in `save()`, indexed, not editable |
| `title` | CharField(200) | |
| `description` | TextField | |
| `source` | CharField(24) | `ADMIN`/`USER_REPORT`/`INTERNAL_ANALYSIS`/`EXTERNAL_FEED`, indexed |
| `source_detail` | CharField(200) | provider name or internal reference |
| `confidence` | FloatField | 0.0–1.0 |
| `verification_status` | CharField(16) | `UNVERIFIED`/`PENDING_REVIEW`/`VERIFIED`/`REJECTED`/`EXPIRED`, indexed |
| `verification_note` | CharField(300) | |
| `tags` | JSONField (list) | |
| `first_seen` | DateTimeField | default now, indexed |
| `last_seen` | DateTimeField | default now |
| `expires_at` | DateTimeField | nullable |
| `created_by` | ForeignKey(User) | nullable, SET_NULL |
| `verified_by` | ForeignKey(User) | nullable, SET_NULL |
| `verified_at` | DateTimeField | nullable |
| `created_at` / `updated_at` | DateTimeField | auto |

- **Ordering:** `-last_seen`
- **Constraints:** `indicator_unique_type_value` — unique `(indicator_type, value_hash)`
- **Indexes:** `(indicator_type, verification_status)` `indicator_type_status_idx`;
  `(-last_seen)` `indicator_last_seen_idx`
- **`IndicatorType`:** `PHISHING_DOMAIN`, `MALICIOUS_URL`, `SCAM_PHONE`,
  `SUSPICIOUS_UPI`, `FRAUD_MESSAGE_PATTERN`, `QR_THREAT`, `OTHER`
- **Property `is_active`** — true only when `VERIFIED` and not expired. **Only active
  indicators ever influence a scan.**
- **Methods:** `save()` recomputes `value_hash`; `touch()` updates `last_seen`.

### `ThreatReport`

A **user-submitted** suspicion awaiting administrator review. Never auto-promoted.

| Field | Type | Notes |
| --- | --- | --- |
| `id` | AutoField | PK |
| `reporter` | ForeignKey(User) | `related_name="threat_reports"`, CASCADE |
| `indicator_type` | CharField(32) | `ThreatIndicator.IndicatorType` choices |
| `value` | CharField(2048) | |
| `description` | TextField | |
| `scan` | ForeignKey(Scan) | nullable, SET_NULL |
| `status` | CharField(16) | `PENDING`/`UNDER_REVIEW`/`VERIFIED`/`REJECTED`, default `PENDING`, indexed |
| `reviewer` | ForeignKey(User) | nullable, SET_NULL |
| `review_note` | CharField(300) | |
| `reviewed_at` | DateTimeField | nullable |
| `promoted_indicator` | ForeignKey(ThreatIndicator) | nullable, SET_NULL, `related_name="source_reports"` |
| `created_at` / `updated_at` | DateTimeField | auto |

- **Indexes:** `(status, -created_at)` `report_status_time_idx`;
  `(reporter, -created_at)` `report_reporter_time_idx`

Value normalisation and hashing live in `normalise_indicator_value` and
`hash_indicator` (domains lower-cased and stripped of `www.`; phones reduced to digits
and a leading `+`).

## 7. `apps.notifications`

### `Notification`

| Field | Type | Notes |
| --- | --- | --- |
| `id` | AutoField | PK |
| `user` | ForeignKey(User) | `related_name="notifications"`, CASCADE |
| `kind` | CharField(12) | `INFO`/`SUCCESS`/`WARNING`/`CRITICAL`, indexed |
| `title` | CharField(160) | |
| `body` | TextField | |
| `action_url` | CharField(300) | |
| `action_label` | CharField(60) | |
| `scan` | ForeignKey(Scan) | nullable, SET_NULL |
| `is_read` | BooleanField | indexed |
| `read_at` | DateTimeField | nullable |
| `created_at` | DateTimeField | `auto_now_add`, indexed |

- **Ordering:** `-created_at`
- **Indexes:** `(user, is_read, -created_at)` `notif_user_read_time_idx`
- **Properties:** `badge_class`, `icon`; **method:** `mark_read()` (idempotent)

## 8. `apps.ai_assistant`

### `ChatSession`

| Field | Type | Notes |
| --- | --- | --- |
| `id` | AutoField | PK |
| `user` | ForeignKey(User) | `related_name="chat_sessions"`, CASCADE |
| `title` | CharField(160) | auto-set from the first user message |
| `language` | CharField(8) | `en` / `hi` / `mr` |
| `scan` | ForeignKey(Scan) | nullable, SET_NULL — the report being explained |
| `is_archived` | BooleanField | indexed |
| `created_at` | DateTimeField | `auto_now_add`, indexed |
| `updated_at` | DateTimeField | `auto_now` |

- **Ordering:** `-updated_at`
- **Indexes:** `(user, -updated_at)` `chat_session_user_idx`
- **Helpers:** `recent_messages(limit)`, properties `display_title`, `message_count`

### `ChatMessage`

| Field | Type | Notes |
| --- | --- | --- |
| `id` | AutoField | PK |
| `session` | ForeignKey(ChatSession) | `related_name="messages"`, CASCADE |
| `role` | CharField(10) | `USER` / `ASSISTANT` / `SYSTEM` |
| `content` | TextField | |
| `model_name` | CharField(60) | Gemini model used |
| `is_error` | BooleanField | true for a fallback message |
| `safety_note` | CharField(300) | set when a reply was sanitised |
| `latency_ms` | PositiveIntegerField | |
| `created_at` | DateTimeField | `auto_now_add`, indexed |

- **Ordering:** `created_at`
- **Indexes:** `(session, created_at)` `chat_message_session_idx`
- **Property:** `is_user`

## 9. `apps.audit`

### `AuditLog`

Append-only security log. Stores metadata only — never message bodies, credentials or
file contents.

| Field | Type | Notes |
| --- | --- | --- |
| `id` | AutoField | PK |
| `actor` | ForeignKey(User) | nullable, SET_NULL |
| `actor_label` | CharField(150) | username snapshot, survives account deletion |
| `action` | CharField(48) | 25 `AuditAction` values, indexed |
| `severity` | CharField(12) | `INFO`/`NOTICE`/`WARNING`/`CRITICAL`, indexed |
| `target_type` | CharField(64) | |
| `target_id` | CharField(64) | |
| `description` | CharField(400) | |
| `metadata` | JSONField (dict) | **sensitive keys redacted** |
| `ip_address` | GenericIPAddressField | nullable |
| `user_agent` | CharField(300) | |
| `request_id` | CharField(64) | indexed — correlates a request's entries |
| `created_at` | DateTimeField | default now, indexed |

- **Ordering:** `-created_at`
- **Indexes:** `(-created_at, action)` `audit_time_action_idx`;
  `(actor, -created_at)` `audit_actor_time_idx`
- **`AuditAction` values:** login success/failed, logout, register, password
  change/reset request/reset complete, profile update, account delete, scan
  created/completed/failed, report downloaded/viewed, threat report submitted, threat
  indicator created/verified/rejected, user suspended/reactivated, rate limited,
  suspicious request, assistant message, config changed, contact message.

## 10. Retention and maintenance

| Data | Retention | Mechanism |
| --- | --- | --- |
| Uploaded evidence | `AEGIS_UPLOAD_RETENTION_DAYS` (default 30) | `expires_at` + `manage.py purge_expired_data` |
| Scan previews / results | Indefinite (owner-deletable) | `delete_scan` removes scan, result and blobs |
| Audit logs | Indefinite by default | Administrative export to CSV is available |

```powershell
.\.venv\Scripts\python.exe manage.py purge_expired_data          # delete expired uploads
.\.venv\Scripts\python.exe manage.py purge_expired_data --dry-run # preview only
```

## 11. Migrations

Every app ships a single `0001_initial.py`. Because `makemigrations --check` currently
reports *"No changes detected"*, the migrations match the models exactly. Apply them
with:

```powershell
.\.venv\Scripts\python.exe manage.py migrate
```
