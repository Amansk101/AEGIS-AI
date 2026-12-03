from django.urls import path

from . import views

app_name = "dashboard"

urlpatterns = [
    path("", views.home, name="home"),
    path("admin/", views.staff_home, name="staff_home"),
    path("admin/analytics/", views.staff_analytics, name="staff_analytics"),
    path("admin/users/", views.staff_users, name="staff_users"),
    path("admin/users/<int:user_id>/action/", views.staff_user_action, name="staff_user_action"),
    path("admin/configuration/", views.staff_config, name="staff_config"),
]
