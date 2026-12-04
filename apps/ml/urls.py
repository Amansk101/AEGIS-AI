"""URL configuration for the staff AI Training Center."""

from django.urls import path

from . import views

app_name = "ml"

urlpatterns = [
    path("", views.training_center, name="training_center"),
    path("datasets/", views.dataset_list, name="dataset_list"),
    path("datasets/<int:pk>/", views.dataset_detail, name="dataset_detail"),
    path("datasets/<int:pk>/reimport/", views.dataset_reimport, name="dataset_reimport"),
    path("datasets/<int:pk>/archive/", views.dataset_archive, name="dataset_archive"),
    path("train/", views.start_training, name="start_training"),
    path("jobs/", views.job_list, name="job_list"),
    path("jobs/<int:pk>/", views.job_detail, name="job_detail"),
    path("models/", views.model_list, name="model_list"),
    path("models/<int:pk>/", views.model_detail, name="model_detail"),
    path("models/<int:pk>/activate/", views.model_activate, name="model_activate"),
    path("models/<int:pk>/deactivate/", views.model_deactivate, name="model_deactivate"),
    path("models/<int:pk>/rollback/", views.model_rollback, name="model_rollback"),
    path("evaluation/", views.model_evaluation, name="model_evaluation"),
]
