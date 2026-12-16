from django.urls import path

from . import views

app_name = "cloud_findings"

urlpatterns = [
    path("", views.cloud_findings, name="list"),
    path("export.csv", views.cloud_findings_csv, name="export"),
    path("<path:alert_id>/", views.cloud_finding_detail, name="detail"),
]
