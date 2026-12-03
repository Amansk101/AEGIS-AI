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

if [ -n "${DJANGO_SUPERUSER_USERNAME:-}" ] && [ -n "${DJANGO_SUPERUSER_PASSWORD:-}" ]; then
  echo "==> Ensuring initial superuser exists"
  python manage.py createsuperuser --noinput || true
fi

echo "==> Collecting static files"
python manage.py collectstatic --noinput

echo "==> Build complete"
