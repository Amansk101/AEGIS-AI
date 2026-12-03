from django.urls import path

from . import views

app_name = "intelligence"

urlpatterns = [
    # user
    path("reports/", views.my_reports, name="my_reports"),
    path("reports/submit/", views.submit_report, name="submit_report"),
    path("graph/", views.threat_graph, name="graph"),
    path("graph/data/", views.threat_graph_data, name="graph_data"),
    # administrator
    path("indicators/", views.indicator_list, name="indicator_list"),
    path("indicators/new/", views.indicator_create, name="indicator_create"),
    path("indicators/<int:pk>/edit/", views.indicator_edit, name="indicator_edit"),
    path("indicators/<int:pk>/status/", views.indicator_set_status, name="indicator_set_status"),
    path("reports/queue/", views.report_queue, name="report_queue"),
    path("reports/queue/<int:pk>/", views.report_detail, name="report_detail"),
    path("reports/queue/<int:pk>/review/", views.report_review, name="report_review"),
    path("dataset/", views.dataset_list, name="dataset_list"),
    path("dataset/seed/", views.dataset_seed, name="dataset_seed"),
    path("dataset/<int:pk>/verify/", views.dataset_verify, name="dataset_verify"),
    path("dataset/export.jsonl", views.dataset_export_jsonl, name="dataset_export"),
    path("evaluation/", views.evaluation_dashboard, name="evaluation"),
    path("evaluation/run/", views.evaluation_run, name="evaluation_run"),
]
