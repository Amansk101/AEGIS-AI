from django.urls import path

from . import views

app_name = "scanner"

urlpatterns = [
    path("", views.centre, name="centre"),
    path("history/", views.history, name="history"),
    path("message/", views.message_scan, name="message"),
    path("url/", views.url_scan, name="url"),
    path("screenshot/", views.screenshot_scan, name="screenshot"),
    path("upi/", views.upi_scan, name="upi"),
    path("qr/", views.qr_scan, name="qr"),
    path("voice/", views.voice_scan, name="voice"),
    path("report/<str:reference_id>/", views.result, name="result"),
    path("report/<str:reference_id>/reanalyse/", views.reanalyse, name="reanalyse"),
    path("report/<str:reference_id>/feedback/", views.submit_feedback, name="feedback"),
    path("report/<str:reference_id>/explain/", views.explain_scan, name="explain"),
    path("report/<str:reference_id>/delete/", views.delete_scan, name="delete"),
    path("report/<str:reference_id>/status/", views.scan_status_api, name="status"),
    path("upload/<int:pk>/", views.serve_upload, name="upload"),
]
