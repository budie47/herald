from django.urls import path

from . import views

app_name = "applications"

urlpatterns = [
    path("", views.app_list, name="list"),
    path("new/", views.app_create, name="create"),
    path("lookup/", views.app_lookup, name="lookup"),
    path("<str:app_id>/", views.app_detail, name="detail"),
    path("<str:app_id>/edit/", views.app_edit, name="edit"),
    path("<str:app_id>/delete/", views.app_delete, name="delete"),
    path("<str:app_id>/contacts/add/", views.contact_add, name="contact_add"),
    path("<str:app_id>/contacts/<int:pk>/remove/", views.contact_remove, name="contact_remove"),
]
