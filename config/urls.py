"""Root URL configuration for AEGIS AI."""

from django.conf import settings
from django.conf.urls.static import static
from django.contrib import admin
from django.urls import include, path

from apps.core import views as core_views

urlpatterns = [
    path("admin/", admin.site.urls),
    path("", include("apps.core.urls")),
    path("accounts/", include("apps.accounts.urls")),
    path("dashboard/", include("apps.dashboard.urls")),
    path("scanner/", include("apps.scanner.urls")),
    path("reports/", include("apps.reports.urls")),
    path("notifications/", include("apps.notifications.urls")),
    path("intelligence/", include("apps.intelligence.urls")),
    path("assistant/", include("apps.ai_assistant.urls")),
    path("audit/", include("apps.audit.urls")),
    path("cases/", include("apps.cases.urls")),
    path("ml/", include("apps.ml.urls")),
]

handler400 = "apps.core.views.custom_400"
handler403 = "apps.core.views.custom_403"
handler404 = "apps.core.views.custom_404"
handler429 = "apps.core.views.custom_429"
handler500 = "apps.core.views.custom_500"

if settings.DEBUG:
    urlpatterns += static(settings.STATIC_URL, document_root=settings.STATIC_ROOT)
