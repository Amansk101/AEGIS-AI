from django.urls import path

from . import views

app_name = "cases"

urlpatterns = [
    path("", views.case_list, name="list"),
    path("new/", views.case_create, name="create"),
    path("from-scan/<str:reference_id>/", views.create_from_scan, name="from_scan"),
    path("<str:reference_id>/", views.case_detail, name="detail"),
    path("<str:reference_id>/update/", views.case_update, name="update"),
    path("<str:reference_id>/notes/add/", views.case_add_note, name="add_note"),
    path("<str:reference_id>/export.json", views.case_export_json, name="export_json"),
    path("<str:reference_id>/print/", views.case_print, name="print"),
]
