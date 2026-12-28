"""
Django settings for the AEGIS AI project.

Configuration is environment-driven so that the same codebase can run locally
(SQLite, DEBUG on) and in production (PostgreSQL, DEBUG off, Render).

A full description of every variable lives in `.env.example` and `DEPLOYMENT.md`.
"""

from pathlib import Path

import dj_database_url
from dotenv import load_dotenv
import os

BASE_DIR = Path(__file__).resolve().parent.parent

# Load a local .env (never committed) if it exists.
load_dotenv(BASE_DIR / ".env")


def env(name: str, default: str = "") -> str:
    return os.environ.get(name, default)


def env_bool(name: str, default: bool = False) -> bool:
    value = os.environ.get(name)
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def env_int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, default))
    except (TypeError, ValueError):
        return default


def env_float(name: str, default: float) -> float:
    try:
        return float(os.environ.get(name, default))
    except (TypeError, ValueError):
        return default


def env_list(name: str, default: str = "") -> list[str]:
    raw = os.environ.get(name, default)
    return [item.strip() for item in raw.split(",") if item.strip()]


# ---------------------------------------------------------------------------
# Core
# ---------------------------------------------------------------------------
SECRET_KEY = env("DJANGO_SECRET_KEY", "dev-insecure-key-change-me-in-production")
DEBUG = env_bool("DJANGO_DEBUG", True)
ALLOWED_HOSTS = env_list("DJANGO_ALLOWED_HOSTS", "localhost,127.0.0.1,testserver,[::1]")

CSRF_TRUSTED_ORIGINS = env_list("DJANGO_CSRF_TRUSTED_ORIGINS")

# Render provides this automatically; honour it in production.
RENDER_EXTERNAL_HOSTNAME = env("RENDER_EXTERNAL_HOSTNAME")
if RENDER_EXTERNAL_HOSTNAME:
    ALLOWED_HOSTS.append(RENDER_EXTERNAL_HOSTNAME)
    CSRF_TRUSTED_ORIGINS.append(f"https://{RENDER_EXTERNAL_HOSTNAME}")

# ---------------------------------------------------------------------------
# Applications
# ---------------------------------------------------------------------------
INSTALLED_APPS = [
    "django.contrib.admin",
    "django.contrib.auth",
    "django.contrib.contenttypes",
    "django.contrib.sessions",
    "django.contrib.messages",
    "django.contrib.humanize",
    "django.contrib.staticfiles",
    "rest_framework",
    "apps.core",
    "apps.accounts",
    "apps.dashboard",
    "apps.risk_engine",
    "apps.scanner",
    "apps.reports",
    "apps.notifications",
    "apps.intelligence",
    "apps.ai_assistant",
    "apps.audit",
    "apps.cases",
    "apps.ml",
]

MIDDLEWARE = [
    "django.middleware.security.SecurityMiddleware",
    "whitenoise.middleware.WhiteNoiseMiddleware",
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.locale.LocaleMiddleware",
    "django.middleware.common.CommonMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "django.contrib.messages.middleware.MessageMiddleware",
    "django.middleware.clickjacking.XFrameOptionsMiddleware",
    "apps.accounts.middleware.UserActivityMiddleware",
    "apps.audit.middleware.AuditRequestMiddleware",
]

ROOT_URLCONF = "config.urls"

TEMPLATES = [
    {
        "BACKEND": "django.template.backends.django.DjangoTemplates",
        "DIRS": [BASE_DIR / "templates"],
        "APP_DIRS": True,
        "OPTIONS": {
            "context_processors": [
                "django.template.context_processors.debug",
                "django.template.context_processors.request",
                "django.contrib.auth.context_processors.auth",
                "django.contrib.messages.context_processors.messages",
                "apps.core.context_processors.brand_context",
                "apps.notifications.context_processors.unread_notifications",
            ],
        },
    },
]

WSGI_APPLICATION = "config.wsgi.application"
ASGI_APPLICATION = "config.asgi.application"

# ---------------------------------------------------------------------------
# Database
# ---------------------------------------------------------------------------
# Production uses DATABASE_URL (PostgreSQL). Local development falls back to
# SQLite so the project runs with zero external services.
DATABASES = {
    "default": dj_database_url.parse(
        env("DATABASE_URL").strip() or f"sqlite:///{BASE_DIR / 'db.sqlite3'}",
        conn_max_age=env_int("DB_CONN_MAX_AGE", 600),
        conn_health_checks=True,
    )
}

DEFAULT_AUTO_FIELD = "django.db.models.BigAutoField"

# ---------------------------------------------------------------------------
# Authentication
# ---------------------------------------------------------------------------
AUTH_PASSWORD_VALIDATORS = [
    {"NAME": "django.contrib.auth.password_validation.UserAttributeSimilarityValidator"},
    {
        "NAME": "django.contrib.auth.password_validation.MinimumLengthValidator",
        "OPTIONS": {"min_length": 10},
    },
    {"NAME": "django.contrib.auth.password_validation.CommonPasswordValidator"},
    {"NAME": "django.contrib.auth.password_validation.NumericPasswordValidator"},
]

LOGIN_URL = "accounts:login"
LOGIN_REDIRECT_URL = "dashboard:home"
LOGOUT_REDIRECT_URL = "core:landing"
AUTHENTICATION_BACKENDS = ["apps.accounts.backends.EmailBackend"]

# ---------------------------------------------------------------------------
# Internationalisation
# ---------------------------------------------------------------------------
LANGUAGE_CODE = "en"
LANGUAGES = [
    ("en", "English"),
    ("hi", "हिन्दी (Hindi)"),
    ("mr", "मराठी (Marathi)"),
]
LOCALE_PATHS = [BASE_DIR / "locale"]
TIME_ZONE = env("DJANGO_TIME_ZONE", "Asia/Kolkata")
USE_I18N = True
USE_TZ = True

# ---------------------------------------------------------------------------
# Static & media
# ---------------------------------------------------------------------------
STATIC_URL = "/static/"
STATICFILES_DIRS = [BASE_DIR / "static"]
STATIC_ROOT = BASE_DIR / "staticfiles"

MEDIA_URL = "/media/"
MEDIA_ROOT = BASE_DIR / "media"

STORAGES = {
    "default": {"BACKEND": "django.core.files.storage.FileSystemStorage"},
    "staticfiles": {
        "BACKEND": "whitenoise.storage.CompressedManifestStaticFilesStorage"
        if not DEBUG
        else "django.contrib.staticfiles.storage.StaticFilesStorage"
    },
}

# Uploaded evidence is private: files are never served by a public web server,
# they are streamed through an authorisation check in `apps.scanner.views`.
AEGIS_PRIVATE_UPLOAD_DIR = "private_uploads"

# ---------------------------------------------------------------------------
# Security / cookies
# ---------------------------------------------------------------------------
AEGIS_SECURE_COOKIES = env_bool("DJANGO_SECURE_COOKIES", not DEBUG)
if AEGIS_SECURE_COOKIES:
    SESSION_COOKIE_SECURE = True
    CSRF_COOKIE_SECURE = True
    SECURE_SSL_REDIRECT = env_bool("DJANGO_SECURE_SSL_REDIRECT", True)

SESSION_COOKIE_HTTPONLY = True
SESSION_COOKIE_SAMESITE = "Lax"
CSRF_COOKIE_SAMESITE = "Lax"
SESSION_COOKIE_AGE = env_int("DJANGO_SESSION_COOKIE_AGE", 60 * 60 * 8)
SESSION_SAVE_EVERY_REQUEST = True
SESSION_EXPIRE_AT_BROWSER_CLOSE = env_bool("DJANGO_SESSION_EXPIRE_AT_BROWSER_CLOSE", False)

SECURE_CONTENT_TYPE_NOSNIFF = True
SECURE_REFERRER_POLICY = "same-origin"
X_FRAME_OPTIONS = "DENY"
SECURE_PROXY_SSL_HEADER = ("HTTP_X_FORWARDED_PROTO", "https")

if env_bool("DJANGO_HSTS_ENABLED", False):
    SECURE_HSTS_SECONDS = env_int("DJANGO_HSTS_SECONDS", 31536000)
    SECURE_HSTS_INCLUDE_SUBDOMAINS = True
    SECURE_HSTS_PRELOAD = True

# ---------------------------------------------------------------------------
# Email (optional: email is only used when SMTP is configured)
# ---------------------------------------------------------------------------
EMAIL_HOST = env("EMAIL_HOST")
EMAIL_PORT = env_int("EMAIL_PORT", 587)
EMAIL_HOST_USER = env("EMAIL_HOST_USER")
EMAIL_HOST_PASSWORD = env("EMAIL_HOST_PASSWORD")
EMAIL_USE_TLS = env_bool("EMAIL_USE_TLS", True)
DEFAULT_FROM_EMAIL = env("DEFAULT_FROM_EMAIL", "AEGIS AI <no-reply@aegis-ai.local>")
AEGIS_EMAIL_ENABLED = bool(EMAIL_HOST)
EMAIL_BACKEND = env(
    "EMAIL_BACKEND",
    "django.core.mail.backends.console.EmailBackend" if DEBUG and not EMAIL_HOST else "django.core.mail.backends.smtp.EmailBackend",
)

# ---------------------------------------------------------------------------
# AEGIS AI domain configuration
# ---------------------------------------------------------------------------
# Gemini: leave empty to run the platform with the assistant disabled.
GEMINI_API_KEY = env("GEMINI_API_KEY")
GEMINI_MODEL = env("GEMINI_MODEL", "gemini-flash-latest")
GEMINI_TIMEOUT_SECONDS = env_float("GEMINI_TIMEOUT_SECONDS", 25.0)

# Optional external reputation providers. Each degrades gracefully when unset.
GOOGLE_SAFE_BROWSING_API_KEY = env("GOOGLE_SAFE_BROWSING_API_KEY")
VIRUSTOTAL_API_KEY = env("VIRUSTOTAL_API_KEY")
URLHAUS_ENABLED = env_bool("URLHAUS_ENABLED", True)
REPUTATION_TIMEOUT_SECONDS = env_float("REPUTATION_TIMEOUT_SECONDS", 6.0)

# Speech-to-text is optional. "auto" uses faster-whisper when importable.
WHISPER_MODEL_SIZE = env("WHISPER_MODEL_SIZE", "base")
WHISPER_ENABLED = env_bool("WHISPER_ENABLED", True)

# OCR is optional. "auto" uses pytesseract / easyocr when importable.
OCR_ENGINE = env("OCR_ENGINE", "auto")
TESSERACT_CMD = env("TESSERACT_CMD")

# Central risk engine thresholds (configurable, not calibrated benchmarks).
RISK_THRESHOLDS = {
    "LOW": env_int("RISK_THRESHOLD_LOW_MAX", 19),
    "MEDIUM": env_int("RISK_THRESHOLD_MEDIUM_MAX", 44),
    "HIGH": env_int("RISK_THRESHOLD_HIGH_MAX", 69),
    # CRITICAL covers anything above HIGH_MAX.
}
RISK_MAX_SCORE = 100
# Minimum amount of usable evidence before a verdict other than NEEDS_REVIEW.
RISK_MIN_EVIDENCE_FOR_VERDICT = env_int("RISK_MIN_EVIDENCE_FOR_VERDICT", 1)

# Upload limits (bytes) and allowed types.
MAX_IMAGE_UPLOAD_SIZE = env_int("MAX_IMAGE_UPLOAD_SIZE", 8 * 1024 * 1024)
MAX_AUDIO_UPLOAD_SIZE = env_int("MAX_AUDIO_UPLOAD_SIZE", 25 * 1024 * 1024)
MAX_TEXT_INPUT_LENGTH = env_int("MAX_TEXT_INPUT_LENGTH", 20000)
ALLOWED_IMAGE_TYPES = ["image/jpeg", "image/png", "image/webp"]
ALLOWED_AUDIO_TYPES = [
    "audio/mpeg",
    "audio/mp3",
    "audio/wav",
    "audio/x-wav",
    "audio/ogg",
    "audio/webm",
    "audio/mp4",
    "audio/x-m4a",
    "audio/flac",
]
# Hard request body cap (also enforced by DATA_UPLOAD_MAX_MEMORY_SIZE).
DATA_UPLOAD_MAX_MEMORY_SIZE = env_int("DATA_UPLOAD_MAX_MEMORY_SIZE", 30 * 1024 * 1024)
FILE_UPLOAD_MAX_MEMORY_SIZE = 5 * 1024 * 1024

# Simple cache-backed rate limiting for scanner and assistant endpoints.
RATE_LIMITS = {
    "scanner_submit": env("RATE_LIMIT_SCANNER", "30/15m"),
    "assistant_message": env("RATE_LIMIT_ASSISTANT", "60/15m"),
    "contact_form": env("RATE_LIMIT_CONTACT", "5/1h"),
    "login_attempt": env("RATE_LIMIT_LOGIN", "10/15m"),
}

CACHES = {
    "default": {
        "BACKEND": env(
            "DJANGO_CACHE_BACKEND",
            "django.core.cache.backends.locmem.LocMemCache",
        ),
        "LOCATION": env("DJANGO_CACHE_LOCATION", "aegis-ai"),
    }
}

# Data retention helpers (used by the `purge_expired_data` management command).
AEGIS_UPLOAD_RETENTION_DAYS = env_int("AEGIS_UPLOAD_RETENTION_DAYS", 30)

# ---------------------------------------------------------------------------
# Machine-learning training subsystem (apps.ml)
# ---------------------------------------------------------------------------
# Trained model artifacts live OUTSIDE MEDIA_ROOT and are never committed to
# git. On Render this must point at a persistent disk mount, otherwise models
# are lost on redeploy (see AI_TRAINING_GUIDE.md).
ML_ARTIFACT_DIR = Path(env("ML_ARTIFACT_DIR", str(BASE_DIR / "ml_artifacts")))

# Upload limits for staff dataset files.
ML_MAX_DATASET_BYTES = env_int("ML_MAX_DATASET_BYTES", 50 * 1024 * 1024)
ML_MAX_DATASET_RECORDS = env_int("ML_MAX_DATASET_RECORDS", 200_000)
ML_MAX_RECORD_LENGTH = env_int("ML_MAX_RECORD_LENGTH", 20_000)

# A candidate model must reach these metrics on the held-out set before it can
# be promoted to production (override per environment as needed).
ML_ACTIVATION_THRESHOLDS = {
    "min_precision": env_float("ML_MIN_PRECISION", 0.80),
    "min_recall": env_float("ML_MIN_RECALL", 0.60),
    "min_f1": env_float("ML_MIN_F1", 0.70),
    "max_false_positive_rate": env_float("ML_MAX_FALSE_POSITIVE_RATE", 0.20),
    "min_training_rows": env_int("ML_MIN_TRAINING_ROWS", 800),
    "min_test_rows": env_int("ML_MIN_TEST_ROWS", 200),
    "min_test_samples_per_class": env_int("ML_MIN_TEST_SAMPLES_PER_CLASS", 75),
    "min_dataset_samples_per_class": env_int("ML_MIN_DATASET_SAMPLES_PER_CLASS", 500),
}

# Uncalibrated positive-class score at or above which ML evidence is surfaced.
ML_DECISION_THRESHOLD = env_float("ML_DECISION_THRESHOLD", 0.5)

REST_FRAMEWORK = {
    "DEFAULT_AUTHENTICATION_CLASSES": [
        "rest_framework.authentication.SessionAuthentication",
    ],
    "DEFAULT_PERMISSION_CLASSES": [
        "rest_framework.permissions.IsAuthenticated",
    ],
    "DEFAULT_THROTTLE_CLASSES": [
        "rest_framework.throttling.ScopedRateThrottle",
    ],
    "DEFAULT_THROTTLE_RATES": {
        "scanner": "60/hour",
        "assistant": "120/hour",
    },
    "DEFAULT_RENDERER_CLASSES": [
        "rest_framework.renderers.JSONRenderer",
    ]
    + (["rest_framework.renderers.BrowsableAPIRenderer"] if DEBUG else []),
}

# ---------------------------------------------------------------------------
# Logging (never log secrets or raw uploaded content)
# ---------------------------------------------------------------------------
LOGGING = {
    "version": 1,
    "disable_existing_loggers": False,
    "formatters": {
        "standard": {"format": "[{asctime}] {levelname} {name}: {message}", "style": "{"},
    },
    "handlers": {
        "console": {"class": "logging.StreamHandler", "formatter": "standard"},
    },
    "root": {"handlers": ["console"], "level": env("DJANGO_LOG_LEVEL", "INFO")},
    "loggers": {
        "django.request": {"handlers": ["console"], "level": "WARNING", "propagate": False},
        "aegis": {"handlers": ["console"], "level": env("AEGIS_LOG_LEVEL", "INFO"), "propagate": False},
    },
}

MESSAGE_STORAGE = "django.contrib.messages.storage.session.SessionStorage"
