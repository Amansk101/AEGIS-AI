# AEGIS AI — Intelligent Digital Protection Platform

**DETECT. DEFEND. PROTECT.**

AEGIS AI is a defensive cybersecurity platform for Indian digital-fraud prevention.
It analyses suspicious **messages, links (URLs), screenshots, UPI requests, QR codes
and voice recordings**, produces an explainable risk verdict from a single
**deterministic risk engine**, and explains that evidence in natural language through a
Gemini-powered assistant (English / हिन्दी / मराठी).

AEGIS AI is a *decision-support* tool. It reports **likelihood based on the evidence it
was given** — never a guarantee, and never a certification that content is safe.

---

## Table of contents

- [What it does](#what-it-does)
- [Technology stack](#technology-stack)
- [Architecture at a glance](#architecture-at-a-glance)
- [Quick start (local)](#quick-start-local)
- [Configuration](#configuration)
- [Documentation index](#documentation-index)
- [Safety and honesty rules](#safety-and-honesty-rules)
- [Optional capabilities](#optional-capabilities)
- [Project layout](#project-layout)
- [Testing](#testing)
- [Licence and disclaimer](#licence-and-disclaimer)

---

## What it does

| Module | Route | What it analyses |
| --- | --- | --- |
| Message Intelligence | `/scanner/message/` | Pasted SMS / WhatsApp / e-mail / chat text |
| URL Phishing Intelligence | `/scanner/url/` | A suspicious link (analysed **without** visiting it) |
| Screenshot OCR Scanner | `/scanner/screenshot/` | Text extracted from an uploaded image |
| UPI Shield | `/scanner/upi/` | A UPI ID plus optional request context |
| QR Code Security | `/scanner/qr/` | A QR image (decoded payload, never followed) |
| Voice Scam Intelligence | `/scanner/voice/` | An uploaded call recording (transcribed locally) |
| AI Assistant | `/assistant/` | Explains a stored report, in three languages |
| Threat Intelligence | `/intelligence/` | Curated indicators + user-submitted reports |
| Admin Dashboard | `/dashboard/admin/` | Platform overview, users, analytics, configuration |
| Reports | `/reports/` | HTML, print and (optional) PDF exports |
| Notifications | `/notifications/` | In-app alerts for completed scans |

Every scanner funnels into one shared pipeline:

```
detector  →  Evidence[]  →  central risk engine  →  ScanResult  →  report + notification + audit log
```

## Technology stack

- **Backend:** Python 3.14, Django 6.1, Django REST Framework
- **Database:** SQLite (development) / PostgreSQL (production) via `DATABASE_URL`
- **Frontend:** HTML5, CSS3, Bootstrap 5, vanilla JavaScript, Chart.js, Django templates
- **AI:** Google Gemini REST API (stdlib `urllib`, no SDK) — *explanation only*
- **Media:** Pillow; OpenCV / EasyOCR / Tesseract / Whisper are optional extras
- **Serving:** WhiteNoise for static files, Gunicorn on Render

> No React, Next.js, Vue, Angular or Node frontend framework is used anywhere in this
> project, by design.

## Architecture at a glance

- `apps/risk_engine/` — the single deterministic engine every scanner uses. Evidence →
  dedupe → weighted score → corroboration caps → band + confidence.
- `apps/scanner/` — detectors plus the orchestration service that persists scans,
  results and evidence rows.
- `apps/intelligence/` — the database-backed threat-intelligence store. **Only
  administrator-verified indicators ever influence a scan result.**
- `apps/ai_assistant/` — Gemini client, guardrails and the explanation layer.
- `apps/audit/` — append-only security log with sensitive-value redaction.
- `apps/accounts/`, `apps/dashboard/`, `apps/reports/`, `apps/notifications/`,
  `apps/core/` — identity, admin surface, reporting, alerts and the public site.

See [ARCHITECTURE.md](ARCHITECTURE.md) for the full data-flow description.

## Quick start (local)

```powershell
# 1. Clone and enter the project
cd "AEGIS AI"

# 2. Create and activate a virtual environment
python -m venv .venv
.\.venv\Scripts\Activate.ps1

# 3. Install dependencies
pip install -r requirements.txt

# 4. Configure the environment
Copy-Item .env.example .env      # then edit .env (at minimum set DJANGO_SECRET_KEY)

# 5. Prepare the database
.\.venv\Scripts\python.exe manage.py migrate

# 6. Create an administrator (for the admin dashboard)
.\.venv\Scripts\python.exe manage.py createsuperuser

# 7. Run the development server
.\.venv\Scripts\python.exe manage.py runserver
```

Open <http://127.0.0.1:8000/>.

On Windows you can also use the bundled build helper described in
[DEPLOYMENT.md](DEPLOYMENT.md).

## Configuration

All configuration is environment-driven and documented in [.env.example](.env.example).
The most important variables:

| Variable | Purpose | Default |
| --- | --- | --- |
| `DJANGO_SECRET_KEY` | Cryptographic signing key | insecure dev value |
| `DJANGO_DEBUG` | Debug mode | `True` |
| `DJANGO_ALLOWED_HOSTS` | Comma-separated host allow-list | `localhost,127.0.0.1,…` |
| `DATABASE_URL` | Database connection string | bundled `db.sqlite3` |
| `GEMINI_API_KEY` | Enables the AI assistant | empty (assistant reports *not configured*) |
| `GOOGLE_SAFE_BROWSING_API_KEY` | Optional URL reputation | empty |
| `VIRUSTOTAL_API_KEY` | Optional URL reputation | empty |
| `URLHAUS_ENABLED` | Optional URLhaus lookup | `True` |
| `OCR_ENGINE` | `auto` / `tesseract` / `easyocr` | `auto` |
| `WHISPER_ENABLED` | Enable local speech-to-text | `True` |
| `RISK_THRESHOLD_LOW_MAX` / `_MEDIUM_MAX` / `_HIGH_MAX` | Score band boundaries | `19` / `44` / `69` |

Every integration is **optional**. When a key is missing the platform degrades
gracefully and says so in the UI — it never pretends the capability is working.

## Documentation index

| Document | Contents |
| --- | --- |
| [ARCHITECTURE.md](ARCHITECTURE.md) | Components, data flow, risk engine |
| [DATABASE.md](DATABASE.md) | Every model, field, index and constraint |
| [API_DOCUMENTATION.md](API_DOCUMENTATION.md) | All URL routes and the JSON endpoints |
| [SECURITY.md](SECURITY.md) | Threat model, controls, responsible-AI rules |
| [DEPLOYMENT.md](DEPLOYMENT.md) | Local, staging and production deployment |
| [TESTING.md](TESTING.md) | How to run and extend the test suite |
| [USER_GUIDE.md](USER_GUIDE.md) | End-user walkthrough |
| [DEVELOPMENT_PROGRESS.md](DEVELOPMENT_PROGRESS.md) | Completed / pending / blocked tasks |

## Safety and honesty rules

These rules are enforced in code and by tests — they are not aspirations:

- **No fabricated statistics.** AEGIS AI never claims a number of protected users,
  detected threats, detection accuracy, or any security certification it does not hold.
- **No false capability claims.** If Gemini, OCR, QR decoding, speech-to-text or a
  reputation provider is not configured, the affected module returns `NEEDS_REVIEW`
  plus an explicit limitation instead of a fabricated verdict.
- **No secret collection.** AEGIS AI never asks for or stores an OTP, PIN, CVV,
  password or full card number. The assistant has a fail-closed guardrail that blocks
  any reply which requests credential material.
- **No automatic URL visits.** Submitted links are parsed structurally and (optionally)
  checked against reputation APIs. The platform never fetches or browses a submitted
  URL, which prevents server-side request forgery.
- **No auto-promotion of user reports.** A user-submitted threat report is *never*
  turned into a verified indicator automatically. Only an administrator can verify, and
  every verification is audit-logged.
- **A single keyword is never enough.** Detectors require *correlated* terms — a topic
  word and a context word near each other — before raising an indicator.
- **`NEEDS_REVIEW` over false certainty.** When evidence is insufficient, the engine
  returns `NEEDS_REVIEW` rather than guessing.
- **Gemini explains; it never decides.** The model only receives structured evidence the
  engine already produced and may not invent new indicators.

## Optional capabilities

| Capability | Package(s) | Behaviour when absent |
| --- | --- | --- |
| Screenshot OCR | `pytesseract` + Tesseract, or `easyocr` | `NEEDS_REVIEW` + "OCR not available"; the user may type the text manually |
| QR decoding | `opencv-python-headless` + `pyzbar` | `NEEDS_REVIEW` + "QR decoder not available" |
| Speech-to-text | `faster-whisper` or `openai-whisper` | `NEEDS_REVIEW`; the user may paste a transcript |
| PDF export | `reportlab` | The PDF route redirects to the browser print view |
| AI explanation | `GEMINI_API_KEY` | The assistant states it is not configured |
| URL reputation | API keys / `URLHAUS_ENABLED` | Structural URL analysis only, with a logged limitation |

## Project layout

```
AEGIS AI/
├── apps/
│   ├── accounts/       # registration, login, profile, moderation state
│   ├── ai_assistant/   # Gemini client, guardrails, chat sessions
│   ├── audit/          # append-only security log
│   ├── core/           # public pages, navigation, errors, contact, storage, rate limit
│   ├── dashboard/      # user dashboard + staff/admin surface
│   ├── intelligence/   # indicator store + user threat reports
│   ├── notifications/  # in-app alerts
│   ├── reports/        # HTML / print / PDF reports
│   ├── risk_engine/    # the central deterministic engine
│   └── scanner/        # detectors + scan orchestration
├── config/             # settings, root URLconf, WSGI/ASGI
├── static/             # css, js, images
├── templates/          # all Django templates
├── manage.py
├── requirements.txt
├── Procfile
└── .env.example
```

## Testing

```powershell
.\.venv\Scripts\python.exe manage.py check
.\.venv\Scripts\python.exe manage.py test
```

The suite currently contains **185 tests** covering the risk engine, every detector, all
scanner flows, accounts, dashboards, notifications, intelligence, the assistant,
reports, audit logging, and a URL smoke test that confirms every route renders. See
[TESTING.md](TESTING.md).

## Licence and disclaimer

AEGIS AI is provided as a defensive security tool. It produces **probabilistic
assessments from limited evidence**; false positives and false negatives are possible.
It is not a substitute for the judgement of a bank, a law-enforcement agency (report
fraud to **cybercrime.gov.in** or **1930** in India) or a qualified professional. Do not
rely on a single scan as proof that content is safe or fraudulent.
