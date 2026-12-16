from django.urls import path

from . import server_views as views

app_name = "server_findings"

urlpatterns = [
    path("", views.server_findings, name="list"),
    path("export.csv", views.server_findings_csv, name="export"),
    path("hosts/", views.hosts, name="hosts"),
    path("hosts/<int:pk>/match/", views.host_match, name="host_match"),
    path("<int:pk>/", views.server_finding_detail, name="detail"),
]
