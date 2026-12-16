from django.urls import path

from apps.dashboard import views as dashboard_views

from . import views

app_name = "core"

urlpatterns = [
    path("", dashboard_views.home, name="home"),
    path("healthz", views.healthz, name="healthz"),
]
