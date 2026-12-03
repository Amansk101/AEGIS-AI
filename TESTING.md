# AEGIS AI — Testing

AEGIS AI ships an automated test suite that runs on Django's built-in test runner (no
extra plugins required). This document explains how to run the tests, what they cover,
and how to add new ones.

---

## 1. Running the suite

```powershell
# Activate the virtual environment first
.\.venv\Scripts\Activate.ps1

# Static analysis and configuration checks
.\.venv\Scripts\python.exe manage.py check
.\.venv\Scripts\python.exe manage.py makemigrations --check --dry-run   # expect "No changes detected"

# Run every test
.\.venv\Scripts\python.exe manage.py test

# Run one app
.\.venv\Scripts\python.exe manage.py test apps.risk_engine

# Run one test class or method
.\.venv\Scripts\python.exe manage.py test apps.scanner.tests.ScannerServiceTests
.\.venv\Scripts\python.exe manage.py test apps.core.tests.UrlSmokeTests.test_public_pages_are_reachable

# Verbose output (shows each test as it runs)
.\.venv\Scripts\python.exe manage.py test -v 2
```

The suite uses the default test database (an in-memory SQLite database is created and
destroyed automatically), so it never touches your development data.

## 2. Current results

```
Ran 185 tests
OK
```

and

```
System check identified no issues (0 silenced).
No changes detected
```

## 3. Coverage by app

| App | Tests | Focus |
| --- | ---: | --- |
| `apps.scanner` | 38 | Every detector, the orchestration service, all scanner views, SSRF guard, upload handling |
| `apps.ai_assistant` | 22 | Guardrails, evidence context, session lifecycle, fallbacks, view permissions |
| `apps.intelligence` | 22 | Verified-only lookups, indicator hashing, verification, report review (no auto-promotion) |
| `apps.risk_engine` | 18 | Determinism, de-duplication, corroboration caps, `NEEDS_REVIEW`, confidence separation |
| `apps.accounts` | 17 | Registration, login (success/failure/suspended), rate limiting, profile, password change, deletion |
| `apps.dashboard` | 17 | Chart payloads, user scoping, staff access, staff user actions, config page secret safety |
| `apps.audit` | 16 | `log_action` redaction, client IP resolution, filtering, search, CSV export |
| `apps.core` | 14 | Contact form + rate limit, error pages, landing statistics threshold, **38-page URL smoke test** |
| `apps.reports` | 11 | Report context, owner scoping, print mode, PDF path/fallback, audit logging |
| `apps.notifications` | 10 | Creation, read semantics, ownership, POST-only mutations |
| **Total** | **185** | |

> Test discovery requires an `__init__.py` in every app package. All ten apps have one;
> if an app is ever reported as having zero tests, check for a missing package marker.

## 4. What the suite deliberately proves

The tests are written to assert the product's hard invariants, not just "it renders".

### 4.1 The engine cannot be fooled

- The same evidence always produces the same score (determinism).
- Repeated evidence never inflates the score (de-duplication by `key` and by
  `(category, label)`).
- A single indicator category can never exceed `HIGH`.
- Entirely weak evidence cannot exceed `MEDIUM`.
- No evidence at all yields `NEEDS_REVIEW`.
- Score and confidence are computed by different formulas.

### 4.2 "A single keyword is never enough"

Detector tests use correlated-term fixtures so that a lone common word (e.g. "bank",
"OTP") does not raise an indicator on its own; only a topic term plus a nearby context
term does.

### 4.3 Submitted URLs are never fetched (SSRF guard)

The URL tests patch `socket.socket` and assert the platform performs no outbound
connection while analysing a submitted link — analysis is structural only.

### 4.4 User reports are never auto-promoted

`apps.intelligence.tests` includes `test_submission_alone_creates_no_indicator`, which
submits a `ThreatReport` and asserts `ThreatIndicator.objects.count() == 0`. Approval by
an administrator is the only path that creates a verified indicator.

### 4.5 Fail-closed guardrails

`apps.ai_assistant.tests` asserts that a reply requesting an OTP/PIN/password is replaced
with the safe refusal and carries a `safety_note`, and documents that the guardrail is
deliberately conservative (even well-meant wording that names a credential next to a
request verb is treated as unsafe).

### 4.6 Honest failure when integrations are missing

Assistant tests run with `GEMINI_API_KEY` unset and assert the fallback message states
the assistant is *not configured* and that the deterministic report is unaffected. A
second case overrides the key and mocks `gemini.generate` to prove the happy path.

### 4.7 No fabricated statistics

No test or template asserts a detection-accuracy percentage, a user count or a
certification. `LandingStatisticsTests` verifies that the landing page only shows
activity figures once a real, configurable threshold of scans exists, and otherwise
shows the honest notice.

### 4.8 Secrets never leak

`apps.dashboard.tests.test_configuration_page_never_leaks_secrets` asserts the
configuration page does not contain `settings.SECRET_KEY`. Audit tests assert sensitive
metadata keys are redacted to `[redacted]`.

### 4.9 Every page works

`apps.core.tests.UrlSmokeTests` is the "all navigation is connected" check, split into
five groups:

| Test | What it asserts |
| --- | --- |
| `test_public_pages_are_reachable` | 15 public routes return 200 for an anonymous visitor |
| `test_protected_pages_redirect_anonymous_users` | 8 authenticated routes redirect (302) to login |
| `test_owner_pages_render` | 24 owner-scoped URLs render for the signed-in owner |
| `test_owner_cannot_reach_administrator_pages` | 7 admin routes return 302/403 for a normal user |
| `test_administrator_pages_render` | 10 administrator routes render, including the CSV export (`text/csv`) |

The helper `_check(url, client, allowed)` fails on any 500, so a broken template or
missing context variable is caught here.

## 5. Test structure and fixtures

Tests live in each app's `tests.py`. Common patterns:

```python
from django.test import TestCase, override_settings
from django.urls import reverse

from apps.risk_engine import engine
from apps.risk_engine.constants import IndicatorCategory, ScanType
from apps.risk_engine.schema import Evidence

class SomethingTests(TestCase):
    def setUp(self):
        self.user = User.objects.create_user("analyst", password=STRONG_PASSWORD)

    def test_something(self):
        response = self.client.get(reverse("scanner:centre"))
        self.assertEqual(response.status_code, 200)
```

- **Settings overrides** use `@override_settings(...)` — for example
  `@override_settings(RATE_LIMITS={"contact_form": "1/1h"})` to exercise the 429 path
  without hitting the default limits.
- **External calls are mocked**, never performed. The assistant tests patch
  `apps.ai_assistant.gemini.generate`; URL tests patch `socket.socket`.
- **Passwords** use module constants (`STRONG_PASSWORD`, `NEW_PASSWORD`) that satisfy
  Django's validators.

## 6. Adding a test for a new scanner

1. Add pure-detector tests: feed representative text/payloads and assert the expected
   `Evidence` categories appear (and that unrelated content produces none).
2. Add a service test: call `apps.scanner.services.run_*_scan(user, ...)` and assert the
   created `Scan.status == COMPLETED`, the `ScanResult.risk_level`, and the persisted
   `Evidence` rows.
3. Add a view test: POST to the route, assert the redirect to `scanner:result`, and GET
   the result as the owner (200) and as another user (403).
4. Add the route to `apps.core.tests.UrlSmokeTests` so it is covered by the page smoke
   test.

## 7. Manual verification checklist

Some behaviour is best confirmed by hand once:

- Run a real message scan on obvious scam text (expect `HIGH`/`CRITICAL`) and on benign
  text (expect a low band with low confidence).
- Confirm a submitted URL is not fetched (watch the server log; the URL tests already
  assert this programmatically).
- Upload a screenshot and a voice clip: with the optional packages absent, confirm the
  platform returns `NEEDS_REVIEW` with a clear limitation rather than a fake verdict.
- Trigger a rate limit and confirm the custom 429 page appears.
- As an administrator, verify an indicator and confirm the action appears in `/audit/`.
