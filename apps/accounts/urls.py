from django.urls import path

from . import views

app_name = "accounts"

urlpatterns = [
    path("register/", views.register, name="register"),
    path("login/", views.AegisLoginView.as_view(), name="login"),
    path("logout/", views.AegisLogoutView.as_view(), name="logout"),
    path("profile/", views.profile, name="profile"),
    path("language/", views.set_language, name="set_language"),
    path("security/", views.security, name="security"),
    path("security/password/", views.AegisPasswordChangeView.as_view(), name="password_change"),
    path("security/delete/", views.delete_account, name="delete_account"),
    path("password-reset/", views.AegisPasswordResetView.as_view(), name="password_reset"),
    path("password-reset/sent/", views.AegisPasswordResetDoneView.as_view(), name="password_reset_done"),
    path(
        "password-reset/<uidb64>/<token>/",
        views.AegisPasswordResetConfirmView.as_view(),
        name="password_reset_confirm",
    ),
    path(
        "password-reset/complete/",
        views.AegisPasswordResetCompleteView.as_view(),
        name="password_reset_complete",
    ),
]
