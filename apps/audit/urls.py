from django.urls import path

from . import views

app_name = "audit"

urlpatterns = [
    path("", views.log_list, name="list"),
    path("export/", views.export_csv, name="export"),
    path("<int:pk>/", views.log_detail, name="detail"),
]
