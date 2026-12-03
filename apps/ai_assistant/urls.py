from django.urls import path

from . import views

app_name = "ai_assistant"

urlpatterns = [
    path("", views.home, name="home"),
    path("sessions/", views.sessions, name="sessions"),
    path("sessions/<int:pk>/", views.session_detail, name="session"),
    path("sessions/<int:pk>/archive/", views.archive, name="archive"),
    path("sessions/<int:pk>/delete/", views.delete, name="delete"),
]
