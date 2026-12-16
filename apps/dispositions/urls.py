from django.urls import path

from . import views

app_name = "dispositions"

urlpatterns = [
    path("", views.disposition_list, name="list"),
    path("new/", views.disposition_new, name="new"),
    path("export.csv", views.disposition_export, name="export"),
    path("evidence/<int:pk>/", views.evidence, name="evidence"),
    path("<int:pk>/", views.disposition_detail, name="detail"),
    path("<int:pk>/<str:action>/", views.disposition_action, name="action"),
]
