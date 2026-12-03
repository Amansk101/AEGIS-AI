from django.urls import path

from . import views

app_name = "reports"

urlpatterns = [
    path("", views.index, name="index"),
    path("<str:reference_id>/", views.report_view, name="view"),
    path("<str:reference_id>/print/", views.report_print, name="print"),
    path("<str:reference_id>/pdf/", views.report_pdf, name="pdf"),
    path("<str:reference_id>/csv/", views.report_csv, name="csv"),
    path("<str:reference_id>/json/", views.report_json, name="json"),
]
