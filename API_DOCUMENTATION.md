# AEGIS AI — Route and Interface Reference

AEGIS AI is a server-rendered Django application. Most routes return HTML; a small
number return JSON or a file. This document is the authoritative route table plus the
handful of non-HTML interfaces.

Legend for **Access**:

| Code | Meaning |
| --- | --- |
| **Public** | Anyone, including anonymous visitors |
| **Auth** | Any authenticated user |
| **Owner** | Authenticated **and** the object belongs to the requester (staff may also pass) |
| **Staff** | Authenticated staff (`is_staff=True`) |
| **POST** | The view rejects non-POST methods |

Root URLconf: `config.urls` (`APPEND_SLASH` applies to all routes).

---

## 1. Root mounts

| Prefix | App namespace |
| --- | --- |
| `/admin/` | Django admin |
| `/` | `core` |
| `/accounts/` | `accounts` |
| `/dashboard/` | `dashboard` |
| `/scanner/` | `scanner` |
| `/reports/` | `reports` |
| `/notifications/` | `notifications` |
| `/intelligence/` | `intelligence` |
| `/assistant/` | `ai_assistant` |
| `/audit/` | `audit` |

Custom error handlers: `handler400/403/404/429/500 → apps.core.views.custom_*`.

---

## 2. `core` — public site

| Method | Path | Name | Access | Purpose |
| --- | --- | --- | --- | --- |
| GET | `/` | `core:landing` | Public | Landing page (hero, modules, honest statistics or the threshold notice) |
| GET | `/about/` | `core:about` | Public | About the platform |
| GET | `/features/` | `core:features` | Public | Feature catalogue |
| GET | `/how-it-works/` | `core:how_it_works` | Public | Pipeline explainer |
| GET | `/security/` | `core:security` | Public | Security posture |
| GET | `/responsible-ai/` | `core:responsible_ai` | Public | Responsible-AI commitments |
| GET | `/faq/` | `core:faq` | Public | Frequently asked questions |
| GET, POST | `/contact/` | `core:contact` | Public | Contact form (rate-limited, stored in DB) |
| GET | `/legal/privacy/` | `core:privacy` | Public | Privacy notice |
| GET | `/legal/terms/` | `core:terms` | Public | Terms of use |

`POST /contact/` validates the form, enforces the `contact_form` rate limit
(`5/1h` by default), stores a `ContactMessage` and audit-logs `CONTACT_MESSAGE`.
A 429 is returned when the limit is exceeded.

---

## 3. `accounts` — authentication and profile

| Method | Path | Name | Access | Purpose |
| --- | --- | --- | --- | --- |
| GET, POST | `/accounts/register/` | `accounts:register` | Public | Create an account (requires `accept_terms`) |
| GET, POST | `/accounts/login/` | `accounts:login` | Public | Log in (rate-limited) |
| POST | `/accounts/logout/` | `accounts:logout` | Auth | Log out |
| GET, POST | `/accounts/profile/` | `accounts:profile` | Auth | View / update profile |
| GET | `/accounts/security/` | `accounts:security` | Auth | Security overview |
| GET, POST | `/accounts/security/password/` | `accounts:password_change` | Auth | Change password |
| GET, POST | `/accounts/security/delete/` | `accounts:delete_account` | Auth | Delete account (confirmation required) |
| GET, POST | `/accounts/password-reset/` | `accounts:password_reset` | Public | Request a reset e-mail |
| GET | `/accounts/password-reset/sent/` | `accounts:password_reset_done` | Public | "Check your e-mail" notice |
| GET, POST | `/accounts/password-reset/<uidb64>/<token>/` | `accounts:password_reset_confirm` | Public | Set a new password |
| GET | `/accounts/password-reset/complete/` | `accounts:password_reset_complete` | Public | Confirmation |

Notes:

- Registration creates the account, a `Profile`, records `accepted_terms_at`, creates a
  welcome `Notification` and audit-logs `REGISTER`.
- A suspended account (`Profile.is_suspended`) is blocked at login.
- Login failures audit-log `LOGIN_FAILED` with the attempted username (never a
  password); login attempts are rate-limited and trigger `RATE_LIMITED` when exceeded.
- Account deletion requires the correct password **and** username and audit-logs
  `ACCOUNT_DELETE`.

---

## 4. `dashboard` — user dashboard and staff surface

| Method | Path | Name | Access | Purpose |
| --- | --- | --- | --- | --- |
| GET | `/dashboard/` | `dashboard:home` | Auth | Personal dashboard (charts, recent scans) |
| GET | `/dashboard/admin/` | `dashboard:staff_home` | Staff | Admin overview |
| GET | `/dashboard/admin/analytics/` | `dashboard:staff_analytics` | Staff | Platform analytics |
| GET | `/dashboard/admin/users/` | `dashboard:staff_users` | Staff | User management list (search) |
| POST | `/dashboard/admin/users/<int:user_id>/action/` | `dashboard:staff_user_action` | Staff | Suspend / reactivate a user |
| GET | `/dashboard/admin/configuration/` | `dashboard:staff_config` | Staff | Effective configuration (never leaks secrets) |

Chart data is computed server-side and handed to Chart.js as JSON via the template.
`staff_user_action` ignores GET requests, blocks self-moderation, and rejects unknown
actions.

---

## 5. `scanner` — the six modules

### 5.1 Submission endpoints (Auth, POST-heavy)

| Method | Path | Name | Input |
| --- | --- | --- | --- |
| GET | `/scanner/` | `scanner:centre` | — (Scan Centre) |
| GET | `/scanner/history/` | `scanner:history` | `?type=<ScanType>&page=<n>` |
| GET, POST | `/scanner/message/` | `scanner:message` | `text`, optional `label` |
| GET, POST | `/scanner/url/` | `scanner:url` | `url`, optional `label` |
| GET, POST | `/scanner/screenshot/` | `scanner:screenshot` | `image` (≤ `MAX_IMAGE_UPLOAD_SIZE`), optional `label` |
| GET, POST | `/scanner/upi/` | `scanner:upi` | `upi_id`, optional `context`, optional `label` |
| GET, POST | `/scanner/qr/` | `scanner:qr` | `image`, optional `label` |
| GET, POST | `/scanner/voice/` | `scanner:voice` | `audio` (≤ `MAX_AUDIO_UPLOAD_SIZE`), optional `label` |

All submissions are rate-limited (`scanner_submit`, default `30/15m`). A successful
submission redirects to `scanner:result` with the generated reference id.

### 5.2 Result and lifecycle endpoints

| Method | Path | Name | Access | Purpose |
| --- | --- | --- | --- | --- |
| GET | `/scanner/report/<reference_id>/` | `scanner:result` | Owner | Full result page (indicators, evidence, recommendations) |
| POST | `/scanner/report/<reference_id>/reanalyse/` | `scanner:reanalyse` | Owner | Re-run analysis on corrected text |
| POST | `/scanner/report/<reference_id>/delete/` | `scanner:delete` | Owner | Delete the scan, result and its blobs |
| GET | `/scanner/report/<reference_id>/status/` | `scanner:status` | Owner | **JSON** status (see §9) |
| GET | `/scanner/upload/<int:pk>/` | `scanner:upload` | Owner | Stream a private upload (inline for images, attachment otherwise) |

`<reference_id>` matches the pattern `AEG-XXXXXXXX`. Unknown references return 404;
another user's reference returns 403.

`scanner:reanalyse` accepts `text` (the corrected OCR/transcript) and is POST-only.
`serve_upload` sets `Cache-Control: private, no-store` and audit-logs
`REPORT_DOWNLOADED`.

---

## 6. `reports` — HTML, print and PDF

| Method | Path | Name | Access | Purpose |
| --- | --- | --- | --- | --- |
| GET | `/reports/` | `reports:index` | Auth | Paginated list of the user's completed reports (excludes `PENDING`) |
| GET | `/reports/<reference_id>/` | `reports:view` | Owner | Full HTML report |
| GET | `/reports/<reference_id>/print/` | `reports:print` | Owner | Print-optimised report |
| GET | `/reports/<reference_id>/pdf/` | `reports:pdf` | Owner | PDF download (or a redirect to the print view if ReportLab is absent) |

- Viewing a report audit-logs `REPORT_VIEWED`; a PDF download audit-logs
  `REPORT_DOWNLOADED`.
- A scan with no stored result redirects to `scanner:history` (HTML/print) or returns
  404 (print/PDF).
- PDF responses carry
  `Content-Disposition: attachment; filename="AEGIS-AI-<reference>-<YYYYMMDD>.pdf"`.

---

## 7. `notifications`

| Method | Path | Name | Access | Purpose |
| --- | --- | --- | --- | --- |
| GET | `/notifications/` | `notifications:list` | Auth | List (supports `?filter=unread`) |
| POST | `/notifications/<int:pk>/read/` | `notifications:mark_read` | Owner | Mark one read (redirects to its `action_url`) |
| POST | `/notifications/read-all/` | `notifications:mark_all_read` | Auth | Mark all read |
| POST | `/notifications/clear/` | `notifications:clear_all` | Auth | Remove read notifications |

The three state-changing routes are POST-only; a GET receives 405. Requesting another
user's notification returns 404.

---

## 8. `intelligence` — verified indicators and user reports

| Method | Path | Name | Access | Purpose |
| --- | --- | --- | --- | --- |
| GET | `/intelligence/reports/` | `intelligence:my_reports` | Auth | The user's own submitted reports |
| GET, POST | `/intelligence/reports/submit/` | `intelligence:submit_report` | Auth | Submit a suspicion (starts `PENDING`) |
| GET | `/intelligence/indicators/` | `intelligence:indicator_list` | Staff | Indicator store list |
| GET, POST | `/intelligence/indicators/new/` | `intelligence:indicator_create` | Staff | Create an indicator |
| POST | `/intelligence/indicators/<int:pk>/status/` | `intelligence:indicator_set_status` | Staff | Verify / reject / expire an indicator |
| GET | `/intelligence/reports/queue/` | `intelligence:report_queue` | Staff | Review queue |
| GET | `/intelligence/reports/queue/<int:pk>/` | `intelligence:report_detail` | Staff | Review one report |
| POST | `/intelligence/reports/queue/<int:pk>/review/` | `intelligence:report_review` | Staff | Approve / reject a report |

**Critical behaviour:** submitting a report creates a `ThreatReport` only — **no
indicator is created or modified**. Promotion to a verified indicator happens solely in
`report_review`, by an administrator, and is audit-logged
(`THREAT_INDICATOR_VERIFIED` / `THREAT_INDICATOR_REJECTED`).

---

## 9. `ai_assistant`

| Method | Path | Name | Access | Purpose |
| --- | --- | --- | --- | --- |
| GET, POST | `/assistant/` | `ai_assistant:home` | Auth | Start a conversation (optional `scan` reference, `language`) |
| GET | `/assistant/sessions/` | `ai_assistant:sessions` | Auth | Conversation list |
| GET, POST | `/assistant/sessions/<int:pk>/` | `ai_assistant:session` | Owner | Conversation view / send a message |
| POST | `/assistant/sessions/<int:pk>/archive/` | `ai_assistant:archive` | Owner | Archive a conversation |
| POST | `/assistant/sessions/<int:pk>/delete/` | `ai_assistant:delete` | Owner | Delete a conversation |

- Language is normalised to one of `en`, `hi`, `mr` (anything else → `en`).
- A scan may only be attached if it belongs to the requester.
- Sending a message is rate-limited (`assistant_message`, default `60/15m`).
- When `GEMINI_API_KEY` is unset the endpoint still works: it stores an assistant
  message explaining that the assistant is not configured and that the deterministic
  report is unaffected.

### JSON endpoint — `GET /scanner/report/<reference_id>/status/`

```json
{
  "reference_id": "AEG-7F3A2C91",
  "status": "COMPLETED",
  "risk_level": "HIGH",
  "risk_score": 62
}
```

- Anonymous → `403 {"error": "authentication required"}`
- Another user's scan → `403 {"error": "forbidden"}`
- Unknown reference → `404`

## 10. `audit`

| Method | Path | Name | Access | Purpose |
| --- | --- | --- | --- | --- |
| GET | `/audit/` | `audit:list` | Staff | Log list; `?action=`, `?severity=`, `?q=` |
| GET | `/audit/export/` | `audit:export` | Staff | CSV export (`text/csv`) |
| GET | `/audit/<int:pk>/` | `audit:detail` | Staff | Single entry |

The CSV export begins with the header `timestamp,action,severity,...` and contains the
filtered rows.

---

## 11. Django admin

`/admin/` exposes Django's built-in admin for the staff superuser. It is a convenience
surface; the AEGIS AI admin dashboard (`/dashboard/admin/`) is the intended operational
UI.

## 12. Error responses

| Status | Handler | Meaning |
| --- | --- | --- |
| 400 | `custom_400` | Bad request |
| 403 | `custom_403` | Permission denied (wrong owner / not staff) |
| 404 | `custom_404` | Not found |
| 429 | `custom_429` | Rate limit exceeded |
| 500 | `custom_500` | Server error (rendered without leaking internals) |

## 13. Conventions

- **CSRF** — all state-changing requests require a valid CSRF token.
- **Auth** — unauthenticated access to protected routes redirects to
  `accounts:login` with a `?next=` parameter.
- **Rate limiting** — enforced per client identity using the rules in `RATE_LIMITS`
  and the `Scanner`/`assistant` DRF throttle scopes for JSON clients.
- **Audit** — security-relevant actions are logged with the action name, target,
  client IP and a request id.
- **Method safety** — destructive or state-changing actions are POST-only; a GET is
  either ignored (staff user action) or rejected with 405 (notifications).
