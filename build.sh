#!/usr/bin/env bash
# AEGIS AI — production build script for Render.
set -euo pipefail

echo "==> Installing Python dependencies"
python -m pip install --upgrade pip
python -m pip install -r requirements.txt

echo "==> Running Django deploy checks"
python manage.py check --deploy || true

echo "==> Compiling locale catalogs"
python manage.py compile_locales

echo "==> Applying database migrations"
python manage.py migrate --noinput

echo "==> Seeding starter threat dataset (idempotent)"
python manage.py seed_dataset

# Render has an ephemeral build filesystem. The build recreates model artifacts
# from eligible database-backed production datasets so they are present at runtime.
echo "==> Seeding demo-only ML datasets (never eligible for production)"
python manage.py seed_ml_dataset || echo "WARNING: ML dataset seeding failed; ML evidence will fall back to rules"

# train_all_models excludes demo datasets. It rebuilds deploy-local artifacts
# only from staff-uploaded, licensed production datasets stored in the database.
echo "==> Training ML models"
python manage.py train_all_models --activate || echo "WARNING: ML training failed; ML evidence will fall back to rules"

if [ -n "${DJANGO_SUPERUSER_USERNAME:-}" ] && [ -n "${DJANGO_SUPERUSER_PASSWORD:-}" ]; then
  echo "==> Ensuring initial superuser exists"
  python manage.py createsuperuser --noinput || true
fi

echo "==> Collecting static files"
python manage.py collectstatic --noinput

echo "==> Build complete"
