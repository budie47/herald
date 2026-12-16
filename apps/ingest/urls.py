from django.urls import path

from . import views

app_name = "ingest"

urlpatterns = [
    path("", views.import_list, name="list"),
    path("<int:pk>/", views.import_detail, name="detail"),
    path("<int:pk>/status/", views.import_status, name="status"),
    path("<int:pk>/apply/", views.import_apply, name="apply"),
    path("<int:pk>/discard/", views.import_discard, name="discard"),
    path("<int:pk>/rejected.csv", views.import_rejected_csv, name="rejected_csv"),
]
