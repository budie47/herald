from django.urls import path

from . import views

app_name = "applications"

urlpatterns = [
    path("", views.app_list, name="list"),
    path("new/", views.app_create, name="create"),
    path("lookup/", views.app_lookup, name="lookup"),
    path("import/", views.app_import, name="import"),
    path("import/apply/", views.app_import_apply, name="import_apply"),
    path("import/template.<str:fmt>", views.app_import_template, name="import_template"),
    path("<str:app_id>/", views.app_detail, name="detail"),
    path("<str:app_id>/edit/", views.app_edit, name="edit"),
    path("<str:app_id>/delete/", views.app_delete, name="delete"),
]
