from django.urls import path

from . import views

app_name = "dashboard"

urlpatterns = [
    path("refresh/", views.refresh, name="refresh"),
]
