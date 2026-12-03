# AEGIS AI — Deployment

This guide covers running AEGIS AI locally, on a staging server and in production
(Render). It also documents the environment variables, static/media strategy, database
setup and post-deploy operations.

---

## 1. Requirements

| Component | Version / note |
| --- | --- |
| Python | 3.14 (3.12+ should also work) |
| Database | SQLite for local; **PostgreSQL** for production |
| Web server | Gunicorn behind a reverse proxy / platform router |
| Static files | WhiteNoise (no separate CDN required) |
| OS | Linux for production; Windows/macOS fine for development |

Python dependencies are pinned in [requirements.txt](requirements.txt). Optional
capabilities (OCR, QR, speech-to-text, PDF) require extra packages — see §7.

## 2. Environment variables

All configuration is environment-driven; the authoritative list is
[.env.example](.env.example). Copy it to `.env` for local development.

### Critical

| Variable | Example | Notes |
| --- | --- | --- |
| `DJANGO_SECRET_KEY` | `(50+ random chars)` | **Change from the default in any shared environment** |
| `DJANGO_DEBUG` | `false` | Must be `false` in production |
| `DJANGO_ALLOWED_HOSTS` | `aegis.example.com` | Comma-separated |
| `DJANGO_CSRF_TRUSTED_ORIGINS` | `https://aegis.example.com` | Comma-separated |
| `DATABASE_URL` | `postgres://user:pass@host:5432/aegis` | Parsed by `dj-database-url` |

### Security / cookies

Top-level

| Variable | Default | Notes |
| --- | --- | --- |
| `DJANGO_SECURE_COOKIES` | `not DEBUG` | Secure cookies + SSL redirect |
| `DJANGO_SECURE_SSL_REDIRECT` | `true` | |
| `DJANGO_HSTS_ENABLED` | `false` | Enable after HTTPS is verified |
| `DJANGO_HSTS_SECONDS` | `31536000` | 1 year |
| `DJANGO_SESSION_COOKIE_AGE` | `28800` | 8 hours |

### Domain integrations (all optional)

| Variable | Default | Effect when empty |
| --- | --- | --- |
| `GEMINI_API_KEY` | empty | Assistant reports "not configured" |
| `GEMINI_MODEL` | `gemini-flash-latest` | |
| `GEMINI_TIMEOUT_SECONDS` | `25.0` | |
| `GOOGLE_SAFE_BROWSING_API_KEY` | empty | That reputation source is skipped |
| `VIRUSTOTAL_API_KEY` | empty | That reputation source is skipped |
| `URLHAUS_ENABLED` | `true` | |
| `REPUTATION_TIMEOUT_SECONDS` | `6.0` | |
| `WHISPER_ENABLED` | `true` | Voice scans return `NEEDS_REVIEW` |
| `WHISPER_MODEL_SIZE` | `base` | |
| `OCR_ENGINE` | `auto` | Screenshot scans return `NEEDS_REVIEW` |
| `TESSERACT_CMD` | empty | Path to the Tesseract binary if not on `PATH` |

### Risk engine, limits and cache

| Variable | Default |
| --- | --- |
| `RISK_THRESHOLD_LOW_MAX` | `19` |
| `RISK_THRESHOLD_MEDIUM_MAX` | `44` |
| `RISK_THRESHOLD_HIGH_MAX` | `69` |
| `MAX_IMAGE_UPLOAD_SIZE` | `8388608` (8 MiB) |
| `MAX_AUDIO_UPLOAD_SIZE` | `26214400` (25 MiB) |
| `MAX_TEXT_INPUT_LENGTH` | `20000` |
| `RATE_LIMIT_SCANNER` | `30/15m` |
| `RATE_LIMIT_ASSISTANT` | `60/15m` |
| `RATE_LIMIT_CONTACT` | `5/1h` |
| `RATE_LIMIT_LOGIN` | `10/15m` |
| `DJANGO_CACHE_BACKEND` | `django.core.cache.backends.locmem.LocMemCache` |
| `DJANGO_CACHE_LOCATION` | `aegis-ai` |
| `AEGIS_UPLOAD_RETENTION_DAYS` | `30` |
| `DJANGO_TIME_ZONE` | `Asia/Kolkata` |
| `AEGIS_LOG_LEVEL` | `INFO` |

> **Important:** in a multi-instance deployment the default `LocMemCache` makes rate
> limits per-process. Use a shared cache (e.g. Redis) for global enforcement.

## 3. Local development

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
Copy-Item .env.example .env      # edit DJANGO_SECRET_KEY at minimum
.\.venv\Scripts\python.exe manage.py migrate
.\.venv\Scripts\python.exe manage.py createsuperuser
.\.venv\Scripts\python.exe manage.py runserver
```

The app runs on SQLite by default; no database server is required. Uploaded evidence is
written under `private_uploads/` (development) and is never served publicly.

## 4. Production on Render

AEGIS AI ships with the files Render expects:

- `requirements.txt` — pinned dependencies
- `Procfile` — process definitions
- `build.sh` — build steps
- `.env.example` — the variables to configure

### 4.1 Procfile

```
web:     gunicorn config.wsgi:application --bind 0.0.0.0:$PORT --workers 3 --timeout 60 --log-file -
release: python manage.py migrate --noinput
```

### 4.2 Build script (`build.sh`)

```bash
python -m pip install -r requirements.txt
python manage.py check --deploy
python manage.py migrate --noinput
python manage.py collectstatic --noinput
```

### 4.3 Steps

1. Create a **PostgreSQL** instance and copy its internal connection string.
2. Create a **Web Service** from the repository.
   - Build command: `bash build.sh`
   - Start command: `gunicorn config.wsgi:application --bind 0.0.0.0:$PORT --workers 3 --timeout 60`
3. Set environment variables (see §2). At minimum:
   `DJANGO_SECRET_KEY`, `DJANGO_DEBUG=false`, `DATABASE_URL`,
   `DJANGO_ALLOWED_HOSTS`, `DJANGO_CSRF_TRUSTED_ORIGINS`.
   Render injects `RENDER_EXTERNAL_HOSTNAME`, which the settings append to
   `ALLOWED_HOSTS` and `CSRF_TRUSTED_ORIGINS` automatically.
4. Deploy. On first boot run `python manage.py createsuperuser` from the Render shell.

### 4.4 Deploy checklist

```powershell
.\.venv\Scripts\python.exe manage.py check --deploy
.\.venv\Scripts\python.exe manage.py makemigrations --check --dry-run
.\.venv\Scripts\python.exe manage.py test
```

- [ ] `DJANGO_DEBUG=false`
- [ ] Unique `DJANGO_SECRET_KEY`
- [ ] `DJANGO_ALLOWED_HOSTS` / `DJANGO_CSRF_TRUSTED_ORIGINS` correct
- [ ] PostgreSQL `DATABASE_URL` set
- [ ] Secure cookies enabled (automatic when `DEBUG=false`)
- [ ] HSTS enabled after verifying HTTPS
- [ ] Shared cache configured for global rate limiting
- [ ] Administrator account created
- [ ] `purge_expired_data` scheduled (§6)

## 5. Database

- **Development:** SQLite (`db.sqlite3`) — no `DATABASE_URL` required.
- **Production:** PostgreSQL via `DATABASE_URL`. `psycopg` (v3) is the driver; set
  `DB_CONN_MAX_AGE` (default 0; use a modest value such as 60 with a connection pooler).
- Migrations: `python manage.py migrate`. `makemigrations --check` currently reports
  *"No changes detected"*, so the migrations are in sync.

## 6. Static files, media and retention

- **Static files** are collected to `STATIC_ROOT` (`staticfiles/`) by
  `collectstatic` and served by WhiteNoise. In production the
  `CompressedManifestStaticFilesStorage` backend hashes and compresses assets, so run
  `collectstatic` on every deploy (it is part of `build.sh`).
- **Uploaded evidence** is written to `private_uploads/` (configured by
  `AEGIS_PRIVATE_UPLOAD_DIR`) and is **never** placed in the public static/media tree.
  On platforms with ephemeral disks, mount a persistent volume at the project's
  `private_uploads/` directory, or extend `private_media_storage` to use object storage.
- **Retention:** uploads expire after `AEGIS_UPLOAD_RETENTION_DAYS`. Schedule the purge
  command:

  ```bash
  python manage.py purge_expired_data
  ```

  On Render use a Cron Job; on Linux, a crontab entry, e.g. daily at 03:15.

## 7. Optional capabilities

Enable any of these by installing the extra packages (they are commented in
`requirements.txt`):

| Capability | Install | Also needs |
| --- | --- | --- |
| Screenshot OCR (Tesseract) | `pip install pytesseract` | The Tesseract binary on `PATH` (or set `TESSERACT_CMD`) |
| Screenshot OCR (EasyOCR) | `pip install easyocr` | — (heavier; ships models) |
| QR decoding | `pip install opencv-python-headless pyzbar` | `libzbar0` on Debian/Ubuntu |
| Speech-to-text | `pip install faster-whisper` (or `openai-whisper`) | FFmpeg for some formats |
| PDF export | `pip install reportlab` | — |
| URL reputation | — | `GOOGLE_SAFE_BROWSING_API_KEY` / `VIRUSTOTAL_API_KEY` / `URLHAUS_ENABLED` |

Without these packages AEGIS AI still runs: affected modules return `NEEDS_REVIEW` with
a limitation, and PDF export redirects to the print view.

## 8. Logging and observability

The `aegis` logger and Django's loggers output to the console (`LOGGING` in
`settings.py`) and are collected by the platform. Do **not** lower the log level to
`DEBUG` in production. No secrets or raw uploaded content are ever logged.

## 9. Backups

- Back up the PostgreSQL database on a schedule and test restores.
- If uploads live on a persistent volume, back that up too (or rely on the retention
  policy and treat uploads as ephemeral).

## 10. Rollback

1. Re-deploy the previous build/commit.
2. If a migration is involved, reverse it explicitly (`manage.py migrate <app> <prev>`)
   — never rely on an automatic reverse in production.

## 11. Post-deploy smoke test

1. Open `/` — the landing page renders.
2. Register an account, log in, reach `/dashboard/`.
3. Run a **message** scan on obvious scam text (e.g. an OTP request) and confirm a
   `HIGH`/`CRITICAL` result; run a benign message and confirm a low-risk result.
4. Submit a URL and confirm the server did **not** fetch it (check logs).
5. Open `/reports/<reference>/` and download the PDF (or land on the print view).
6. As an administrator, open `/dashboard/admin/`, `/audit/` and the indicator store.
7. Confirm `/assistant/` either answers or clearly states it is not configured.
