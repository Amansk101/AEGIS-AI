# AEGIS AI — AI Training Guide

This document is the operator manual for the real, end-to-end machine-learning
training subsystem that lives in `apps/ml/`. It covers how datasets are sourced
and recorded, how they are uploaded and validated, how each model is trained and
evaluated, how a trained model is versioned, activated, rolled back and served,
and the security/privacy and deployment constraints you must respect.

> **Truthfulness contract.** AEGIS AI never fabricates an AI capability. A model
> is only ever reported as "trained" after a real `scikit-learn` training run has
> completed on a labelled dataset and an artifact has been written to disk and
> checksummed. If a dependency (a vision/audio backbone, OCR, a reputation API)
> is missing, the affected path returns `NEEDS_REVIEW` with an explicit
> limitation instead of a guess. The deterministic risk engine — not the model —
> remains the final verdict authority.

---

## 1. Architecture at a glance

```
User submission
      │
      ▼
Validation & modality detection        apps/scanner/ + apps/ml/inference.SCAN_TYPE_MODALITY
      │
      ├──► Deterministic detectors ──► Evidence …            apps/scanner/detectors/*, apps/risk_engine/*
      │
      └──► Active ML model for the modality ─► Evidence      apps/ml/inference.analyse()
                                                   │
                                                   ▼
                              Central Risk Engine (final authority)   apps/risk_engine/engine.py
                                                   │
                                                   ▼
                              Gemini explanation (evidence only)      apps/ai_assistant/gemini.py
                                                   │
                                                   ▼
                              Final result (risk level, score, confidence, indicators)
```

One modality maps to one specialised model family. The orchestrator
(`SCAN_TYPE_MODALITY` in `apps/ml/inference.py`) picks the right model:

| Scan type     | Modality     | Model family                          |
| ------------- | ------------ | ------------------------------------- |
| `MESSAGE`     | `TEXT`       | TF-IDF + classifier over message text |
| `SCREENSHOT`  | `IMAGE`      | OCR-extracted text features + classifier (falls back to `TEXT`) |
| `VOICE`       | `VOICE`      | Transcript features + classifier (falls back to `TEXT`) |
| `URL`         | `URL`        | Numeric URL-structure features + classifier |
| `UPI`         | `UPI`        | Numeric UPI-handle/context features + classifier |
| `QR`          | `QR`         | Decoded-payload features (URL + UPI families) + classifier (falls back to `URL`/`TEXT`) |

The scanner picks the modality through `apps/ml/inference.SCAN_TYPE_MODALITY`,
then `apps/scanner/services._resolve_ml_route()` prefers that modality's model and
**falls back** to a related one when it is not deployed (screenshot/voice →
`TEXT`, QR → `URL` → `TEXT`) so a scan never silently loses ML evidence.

The ML prediction is contributed as **one evidence item** with source
`ML_MODEL`. It is weighed alongside every deterministic signal and never
overrides the rules on its own. Prediction, evidence, confidence and the final
risk score are distinct concepts and are surfaced separately.

---

## 2. Label schema and aliases

Uploaded datasets keep their own labels; they are mapped onto the internal
schema explicitly and the mapping is recorded (`Dataset.label_mapping`). A value
that cannot be mapped is **stored as invalid** — it is never silently coerced
into a training sample.

**Canonical labels** (`apps/ml/constants.DatasetLabel`):

`BENIGN`, `PHISHING`, `SCAM`, `FRAUD`, `MALICIOUS`, `SUSPICIOUS`, `NEEDS_REVIEW`.

**Threat (positive) classes:** `PHISHING`, `SCAM`, `FRAUD`, `MALICIOUS`,
`SUSPICIOUS`. `BENIGN` is the negative class. `NEEDS_REVIEW` records are kept
for auditing but do not train the positive class.

**Accepted aliases** (`LABEL_ALIASES`): `LEGITIMATE`, `LEGIT`, `SAFE`, `HAM`,
`NORMAL`, `0`, `FALSE` → `BENIGN`; `PHISH`/`PHISHING_URL` → `PHISHING`;
`SPAM`/`1`/`TRUE` → `SCAM`; `FRAUDULENT` → `FRAUD`; `MALWARE`/`MALICIOUS_URL` →
`MALICIOUS`; `UNKNOWN` → `SUSPICIOUS`; `REVIEW` → `NEEDS_REVIEW`.

---

## 3. Dataset formats and validation

Supported files (`apps/ml/datasets.SUPPORTED_EXTENSIONS`): `.csv`, `.json`,
`.jsonl` / `.ndjson`, `.txt`, `.zip`.

- **CSV** — a header is auto-detected. Content column is matched from `text`,
  `content`, `message`, `url`, `input`, `body`, `sample`, `data`; label column
  from `label`, `class`, `target`, `category`, `is_scam`, `y`. You may override
  both via the upload form / `--text-column` / `--label-column`.
- **JSON** — a list of objects (or `{"data": [...]}`); the same column names are
  used.
- **JSONL** — one JSON object per line.
- **TXT** — one record per line; use `LABEL<TAB>content` when a label is
  present, otherwise set a default label.
- **ZIP** — must contain a CSV/JSON/JSONL/TXT **manifest**. Path traversal
  (`..`, absolute paths) is refused. Image/audio archives without a manifest are
  stored as "awaiting a structured manifest" rather than guessed at.

Validation performed on ingest (`DatasetRecord`):

- label mappable onto the schema;
- content non-empty and within `ML_MAX_RECORD_LENGTH`;
- for `URL`, a parseable host;
- for `UPI`, a `handle@provider` shape;
- duplicate detection via SHA-256 `content_hash` (`is_duplicate`).

Every run records `stats` (total / valid / invalid / duplicate / trainable,
class distribution) and a `validation_report` (findings + unmapped labels).
Import limits: `ML_MAX_DATASET_BYTES` (default 50 MB) and `ML_MAX_DATASET_RECORDS`
(default 200,000).

---

## 4. Dataset sources and provenance (spec §15)

**Record provenance for every dataset you upload** — the upload form captures
`source`, `license`, `collection_date`, `labeling_method`, `intended_use` and
`known_limitations`. Populate them.

Legal, commonly used starting points you can licence and import:

| Modality | Illustrative sources                                                             |
| -------- | -------------------------------------------------------------------------------- |
| TEXT     | Public SMS-spam corpora (e.g. the UCI SMS Spam Collection), curated phishing e-mail datasets released under permissive licences |
| URL      | Phishing URL feeds (PhishTank, OpenPhish, URLhaus) and benign-URL lists (Tranco, Cisco Umbrella top-1M) |
| UPI      | Organisation-internal labelled tickets; **do not** use real customer PII without a lawful basis and de-identification |

When importing a third-party corpus, verify the licence permits your use, keep
the attribution, and note it in `source` / `license`. **Production models must be
trained on real, licensed data** — the bundled starter corpus (below) is for
smoke-testing only and is explicitly labelled as such.

> **Privacy rule (spec §14).** User submissions and scan history are **never**
> automatically promoted to training data. Datasets are uploaded deliberately by
> staff and training is started explicitly. There is no code path that turns a
> user's scan into a training record.

---

## 5. The AI Training Center (staff-only)

All pages require `is_staff`; anonymous or non-staff users are redirected to the
login page.

| Page                    | URL prefix (config/urls.py) | Route names                         |
| ----------------------- | --------------------------- | ----------------------------------- |
| Training overview       | `/ml/`                      | `ml:training_center`                |
| Datasets list + upload  | `/ml/datasets/`             | `ml:dataset_list`, `ml:dataset_detail` |
| Start a training run    | `/ml/train/`                | `ml:start_training`                 |
| Training jobs           | `/ml/jobs/`                 | `ml:job_list`, `ml:job_detail`      |
| Model registry          | `/ml/models/`               | `ml:model_list`, `ml:model_detail`  |
| Model evaluation        | `/ml/evaluation/`           | `ml:model_evaluation`               |

Model actions (activate / deactivate / rollback) are POST-only. Forced activation
of a model that fails thresholds is restricted to superusers.

---

## 6. Seeding a smoke-test corpus (optional)

To verify the whole pipeline without uploading anything:

```powershell
.\.venv\Scripts\python.exe manage.py seed_ml_dataset --force
```

This imports one small, hand-labelled dataset per implemented modality (TEXT,
URL, UPI, IMAGE, QR, VOICE, FILE, MULTIMODAL), combining the project's curated
starter corpus with a supplemental hand-authored sample set. URL samples use
reserved documentation ranges (RFC 5737) and fictional domains; UPI samples use
non-existent handles. IMAGE trains on OCR-style text, VOICE on transcripts, FILE
on JSON file metadata and MULTIMODAL on per-modality score vectors. It is a
demonstration corpus — **not** representative, and not for production accuracy
claims.

---

## 7. Training commands (spec §12)

Every command accepts a common argument set (`apps/ml/management/commands/_common.py`):

| Argument          | Meaning                                                       |
| ----------------- | ------------------------------------------------------------- |
| `--dataset-id N`  | Train on an existing dataset by primary key                    |
| `--dataset NAME`  | Train on the newest **READY** dataset with that name           |
| `--dataset-file P`| Import a local file first, then train (with `--name`, `--version`, `--text-column`, `--label-column`, `--default-label`) |
| `--model-type T`  | Model type (defaults per modality; see below)                  |
| `--model-name N`  | Registry name (default `{modality}-{model_type}` lowercased)   |
| `--model-version V`| Registry version (else auto-incremented `vN`)                 |
| `--test-size F`   | Held-out fraction, `0.05`–`0.5` (default `0.2`)                |
| `--seed N`        | Random seed (default `42`)                                     |
| `--param K=V`     | Hyperparameter override, repeatable (e.g. `--param C=2.0`)     |
| `--activate`      | Activate the model if it passes the evaluation thresholds      |

Provide **exactly one** of `--dataset-id`, `--dataset`, `--dataset-file`.

**Per-modality commands:**

```powershell
# Text / SMS / email scam
.\.venv\Scripts\python.exe manage.py train_text_model --dataset-id 1
.\.venv\Scripts\python.exe manage.py train_text_model --dataset-id 1 --model-type TFIDF_LINEAR_SVM --param C=2.0

# URL phishing
.\.venv\Scripts\python.exe manage.py train_url_model --dataset-id 2 --model-type GRADIENT_BOOSTING

# UPI fraud
.\.venv\Scripts\python.exe manage.py train_upi_model --dataset-id 3

# Screenshot / image scam (train on OCR-extracted text)
.\.venv\Scripts\python.exe manage.py train_image_model --dataset-id 4

# QR-code fraud (train on decoded payloads)
.\.venv\Scripts\python.exe manage.py train_qr_model --dataset-id 5

# Voice scam (train on transcripts)
.\.venv\Scripts\python.exe manage.py train_audio_model --dataset-id 6

# Malicious file metadata
.\.venv\Scripts\python.exe manage.py train_file_model --dataset-id 7

# Multimodal fusion (train on per-modality score vectors)
.\.venv\Scripts\python.exe manage.py train_multimodal_model --dataset-id 8

# Train every modality that has a READY dataset
.\.venv\Scripts\python.exe manage.py train_all_models --test-size 0.2 --seed 42 --activate
```

**Valid model types per modality** (`MODEL_TYPES_BY_MODALITY`):

| Modality     | Model types                                                          | Default          |
| ------------ | -------------------------------------------------------------------- | ---------------- |
| `TEXT`       | `TFIDF_LOGREG`, `TFIDF_LINEAR_SVM`, `MULTINOMIAL_NB`                 | `TFIDF_LOGREG`   |
| `URL`        | `RANDOM_FOREST`, `GRADIENT_BOOSTING`, `LOGREG_NUMERIC`               | `RANDOM_FOREST`  |
| `UPI`        | `RANDOM_FOREST`, `LOGREG_NUMERIC`, `GRADIENT_BOOSTING`               | `RANDOM_FOREST`  |
| `IMAGE`      | `RANDOM_FOREST`, `GRADIENT_BOOSTING`, `LOGREG_NUMERIC`               | `RANDOM_FOREST`  |
| `QR`         | `RANDOM_FOREST`, `GRADIENT_BOOSTING`, `LOGREG_NUMERIC`               | `RANDOM_FOREST`  |
| `VOICE`      | `RANDOM_FOREST`, `GRADIENT_BOOSTING`, `LOGREG_NUMERIC`               | `RANDOM_FOREST`  |
| `FILE`       | `RANDOM_FOREST`, `GRADIENT_BOOSTING`, `LOGREG_NUMERIC`               | `RANDOM_FOREST`  |
| `MULTIMODAL` | `RANDOM_FOREST`, `GRADIENT_BOOSTING`, `LOGREG_NUMERIC`               | `RANDOM_FOREST`  |

**How the non-text modalities are featurised** (`apps/ml/features.py`). These are
real supervised pipelines over dependency-light numeric feature vectors — no
optional vision/acoustic backbone is required to train them:

- `IMAGE` — features of the OCR-extracted text (amounts, credited/debited/txn
  keywords, bank names, KYC/refund lures, …).
- `VOICE` — features of the speech transcript (urgency, authority, payment, OTP,
  threat, isolation, digital-arrest terms, …).
- `QR` — features of the decoded payload, combining the URL and UPI feature
  families (scheme, high-risk TLD, lookalike, PSP validity, impersonation, …).
- `FILE` — features of JSON file metadata (double extension, executable/script/
  archive/macro type, MIME↔extension mismatch, size, entropy, …).
- `MULTIMODAL` — features of the vector of per-modality `*_score` values
  (max/mean/range, count above threshold, signal count).

The features are extracted by a single persisted transformer
(`ModalityFeatureExtractor`), so the artifacts reload cleanly from disk.

**Hyperparameter overrides** are merged onto the defaults
(`apps/ml/training.default_hyperparameters`), e.g.
`--param n_estimators=500 --param max_depth=12`.

---

## 8. Evaluation, leakage prevention and reporting (spec §16)

`apps/ml/training.evaluate()` computes real metrics from an actual held-out set:

- accuracy, precision, recall, F1, ROC-AUC, PR-AUC;
- confusion matrix, false-positive rate, false-negative rate;
- per-class metrics and support; training-set accuracy for over/underfit checks.

Leakage is prevented deliberately:

- **Deduplicate before splitting** — duplicate `content_hash` values are removed
  before the train/test split.
- **Grouped splits for URLs** — the split is grouped by registrable domain
  (`_group_key` / `GroupShuffleSplit`), so the same site never appears in both
  train and test.
- **Stratified splits** elsewhere, preserving class ratios.

Training refuses to proceed with a precise explanation when the data cannot
support it: fewer than `MIN_SAMPLES_PER_CLASS` (2) per class, a single class, or
an unimplemented modality. Metrics are never synthesised.

---

## 9. Model registry, versioning and deployment (spec §11)

The registry (`apps/ml/registry.py`) is the single source of truth.

- Each trained model is stored as an `MLModel` with name, version, modality,
  model type, dataset + dataset version, labels, feature names, training config,
  metrics, train/test row counts, trained-at timestamp, artifact path/size/SHA-256,
  status and changelog.
- **Statuses:** `CANDIDATE` (trained, not deployed), `ACTIVE` (in production),
  `RETIRED`, `FAILED`.
- **One active model per modality** is enforced by a conditional unique
  constraint (`status = ACTIVE`).
- **Activation thresholds** must be met before promotion (override per
  environment via settings/env):

  | Setting                        | Env var                       | Default |
  | ------------------------------ | ----------------------------- | ------- |
  | `ML_ACTIVATION_THRESHOLDS.min_precision` | `ML_MIN_PRECISION`   | `0.80`  |
  | `ML_ACTIVATION_THRESHOLDS.min_recall`    | `ML_MIN_RECALL`      | `0.60`  |
  | `ML_ACTIVATION_THRESHOLDS.min_f1`        | `ML_MIN_F1`          | `0.70`  |
  | `ML_ACTIVATION_THRESHOLDS.max_false_positive_rate` | `ML_MAX_FALSE_POSITIVE_RATE` | `0.20`  |

- **Activation** retires the current active model and promotes the candidate
  (audit-logged). A superuser can force activation of a model that fails
  thresholds; this is recorded with `forced=true` in the audit trail.
- **Deactivation** retires a model without a replacement.
- **Rollback** retires the current model and promotes the most recently trained
  non-failed, non-active model for that modality (audit-logged).

All registry actions write audit entries (`MODEL_ACTIVATED`, `MODEL_DEACTIVATED`,
`MODEL_ROLLED_BACK`).

---

## 10. Model artifacts and deployment (spec §13)

- **Location.** Artifacts live under `ML_ARTIFACT_DIR` (default
  `BASE_DIR/ml_artifacts`), **outside** `MEDIA_ROOT` and outside the public web
  root. Layout: `models/<modality>/<name>_<version>.joblib`.
- **Integrity.** Every artifact is checksummed (SHA-256) at write time. The
  registry verifies the digest before loading; a missing or tampered artifact is
  reported and skipped rather than silently used.
- **Caching.** Loaded pipelines are cached in-process, keyed by model id + digest.
- **Git.** `ml_artifacts/` is git-ignored — trained artifacts must never be
  committed.
- **Render.** The default `render.yaml` uses an ephemeral filesystem, so models
  are lost on redeploy. For any instance that trains or serves models in
  production, attach a **persistent disk** and point `ML_ARTIFACT_DIR` at its
  mount path. Budget RAM for training: tree ensembles (Random Forest / Gradient
  Boosting) and large TF-IDF vocabularies are the most memory-hungry; keep
  `max_features`/`n_estimators` modest on small instances and prefer training on
  a machine with more headroom, then deploy the artifact.

Relevant environment variables (see `.env.example` / `config/settings.py`):

| Variable                   | Purpose                                              |
| -------------------------- | ---------------------------------------------------- |
| `ML_ARTIFACT_DIR`          | Artifact storage root (point at a persistent disk)   |
| `ML_MAX_DATASET_BYTES`     | Max upload size in bytes (default 50 MB)             |
| `ML_MAX_DATASET_RECORDS`   | Max records parsed from one dataset                  |
| `ML_MAX_RECORD_LENGTH`     | Max characters per record                            |
| `ML_DECISION_THRESHOLD`    | Probability at/above which ML evidence is raised     |
| `ML_MIN_*` / `ML_MAX_FALSE_POSITIVE_RATE` | Activation thresholds                  |

---

## 11. Security and privacy (spec §14)

- Dataset upload, training and every registry action are **staff-only**
  (`user_passes_test(is_staff)`), and audit-logged.
- Uploads are size- and type-limited; ZIP traversal is refused; unstructured
  archives are rejected rather than guessed at.
- Datasets are stored via the private media storage; they are not publicly served.
- Artifacts are stored outside the web root and integrity-checked before load.
- **No auto-training on user data.** Nothing in `apps/scanner/`,
  `apps/intelligence/` or `apps/ml/` promotes a scan or an unverified user report
  into a training dataset. Threat-intelligence promotion remains a manual,
  administrator-only, audit-logged action.
- The ML layer never breaks a scan: inference failures are caught, recorded as a
  limitation, and the deterministic engine proceeds.

---

## 12. Scanner integration and graceful fallback (spec §17)

`apps/scanner/services._finalise()` calls `apps/ml/inference.analyse()` for the
modality derived from the scan type. Before that, `_resolve_ml_route()` picks the
first *deployed* model from an ordered preference list, so a scan degrades
gracefully when its primary model is not trained:

- **Screenshot** prefers `IMAGE`, then falls back to `TEXT`.
- **Voice** prefers `VOICE`, then falls back to `TEXT`.
- **QR** prefers `QR`, then `URL` (for decoded links), then `TEXT`.

Then, for the chosen modality:

- **Model active + artifact valid** → one `ML_MODEL` evidence item (a threat
  prediction is `LOW`/`MEDIUM`/`HIGH` by probability; a benign prediction is
  `INFO`), plus `ml_prediction` metadata surfaced in the result page's ML panel.
- **No active model** → no ML evidence; the result page states plainly that no
  trained model was available and that deterministic rules were used. No
  fabricated "AI confidence" is ever shown.
- **Active model fails to execute** → recorded as a limitation, rules proceed.

---

## 13. Reproducing and testing

```powershell
# System check + migrations
.\.venv\Scripts\python.exe manage.py check
.\.venv\Scripts\python.exe manage.py makemigrations --check --dry-run   # → No changes detected
.\.venv\Scripts\python.exe manage.py migrate

# Full pipeline smoke test
.\.venv\Scripts\python.exe manage.py seed_ml_dataset --force
.\.venv\Scripts\python.exe manage.py train_all_models
.\.venv\Scripts\python.exe manage.py train_text_model --dataset-id 1 --activate

# ML subsystem test suite (real training, no mocks)
.\.venv\Scripts\python.exe manage.py test apps.ml -v 2

# Whole project suite
.\.venv\Scripts\python.exe manage.py test
```

The `apps.ml` test suite (`apps/ml/tests.py`) exercises label mapping, dataset
ingestion and file import (including traversal and oversized-file rejection),
leak-free splitting, real training, artifact integrity (including tamper
detection), the registry, activation/rollback rules, inference and fallback, the
scanner integration, staff permissions and the audit trail.

---

## 14. Dependencies

The training pipeline requires `scikit-learn`, `numpy`, `scipy` and `joblib`
(pinned in `requirements.txt`). Pipelines serialise custom transformers
(`TextNormalizer`, `UrlFeatureExtractor`, `UpiFeatureExtractor`,
`ModalityFeatureExtractor`) defined at module level so the artifacts reload
cleanly from disk. `ModalityFeatureExtractor` serves IMAGE, QR, VOICE, FILE and
MULTIMODAL, so training and inference for those modalities need **no** extra
dependency — only the numeric feature extractors in `apps/ml/features.py`.

Optional (used at *scan* time to produce the text/metadata the models consume,
not required to train the models):

- OCR (screenshot): `pytesseract` + Tesseract, or `easyocr`.
- QR: `opencv-python-headless` / `pyzbar`.
- Speech-to-text (voice): `faster-whisper` or `whisper`.
- A dedicated image/audio backbone (PyTorch/TensorFlow) is optional; the shipped
  pipelines train on OCR text / transcripts instead.

When a needed option is absent the scanner degrades to `NEEDS_REVIEW`; no
capability is claimed that is not actually present.

---

## 15. Model status: implemented vs trained vs deployed (spec §18)

These three words mean different things and are never conflated:

- **Implemented** — the training pipeline exists and can run
  (`apps/ml/training.build_pipeline` supports the modality/type).
- **Trained** — a real `scikit-learn` run completed on a dataset and a
  checksummed artifact was written to `ML_ARTIFACT_DIR` (an `MLModel` row exists).
- **Deployed** — a trained model is `ACTIVE` **and** its artifact passes the
  SHA-256 integrity check, so the scanner actually uses it for evidence.

Current verified state (after `seed_ml_dataset` + `train_all_models --activate`):

| Modality | Implemented | Trained | Deployed (`ACTIVE`) | Notes |
| -------- | ----------- | ------- | ------------------- | ----- |
| `TEXT` (SMS / email / chat) | ✅ | ✅ `text-tfidf_logreg v4` | ✅ | Serves `MESSAGE` scans. |
| `URL` phishing | ✅ | ✅ `url-random_forest v4` | ✅ | Serves `URL` scans (verified end-to-end). |
| `UPI` fraud | ✅ | ✅ `upi-random_forest v4` | ❌ `CANDIDATE` | Starter corpus too small to clear the activation thresholds; `/scanner/upi/` falls back to rules with an explicit "no trained model" notice. |
| `IMAGE` (screenshot, OCR-text) | ✅ | ✅ `image-random_forest v1` | ✅ | Serves `SCREENSHOT` scans; falls back to the `TEXT` model when not deployed. |
| `QR` (decoded payload) | ✅ | ✅ `qr-random_forest v1` | ❌ `CANDIDATE` | Serves `QR` scans; falls back to `URL` → `TEXT`. Small starter corpus did not clear thresholds. |
| `VOICE` (transcript) | ✅ | ✅ `voice-random_forest v1` | ✅ | Serves `VOICE` scans; falls back to the `TEXT` model when not deployed. |
| `FILE` (malicious metadata) | ✅ | ✅ `file-random_forest v1` | ❌ `CANDIDATE` | Trains on JSON metadata; not yet wired to a scanner (no file-scan entry point). Small starter corpus did not clear thresholds. |
| `MULTIMODAL` (fusion) | ✅ | ✅ `multimodal-random_forest v1` | ✅ | Trains on per-modality score vectors; advisory evidence only, not yet wired to a scanner. |

> **Deployment is gated on real metrics.** A model that does not clear the
> activation thresholds stays `CANDIDATE` and is **not** served. On the tiny
> curated corpus several modalities (UPI, QR, FILE) reach perfect *training*
> accuracy but miss on the 1–2 held-out samples, so they are honestly reported as
> candidates. Nothing is force-activated to inflate the "deployed" column.

The `TEXT`, `URL` and `UPI` models above are trained on the **curated
smoke-test corpus**, not a licensed production dataset; their metrics are real
but not representative. Re-train on real, licensed data (§4) before relying on
ML evidence in production.
