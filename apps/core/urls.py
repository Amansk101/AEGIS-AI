from django.urls import path

from . import views

app_name = "core"

urlpatterns = [
    path("", views.landing, name="landing"),
    path("about/", views.about, name="about"),
    path("features/", views.features, name="features"),
    path("how-it-works/", views.how_it_works, name="how_it_works"),
    path("security/", views.security, name="security"),
    path("responsible-ai/", views.responsible_ai, name="responsible_ai"),
    path("faq/", views.faq, name="faq"),
    path("contact/", views.contact, name="contact"),
    path("legal/privacy/", views.privacy, name="privacy"),
    path("legal/terms/", views.terms, name="terms"),
]
