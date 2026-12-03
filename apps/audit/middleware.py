"""Attaches a request id and records request-level security context.

Kept intentionally cheap: no database writes happen here. Authentication and
business events write their own audit entries through ``apps.audit.services``.
"""

from __future__ import annotations

import uuid


class AuditRequestMiddleware:
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        request.request_id = uuid.uuid4().hex[:16]
        response = self.get_response(request)
        response.headers.setdefault("X-Request-ID", request.request_id)
        return response
