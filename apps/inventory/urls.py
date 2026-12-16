from django.urls import path

from . import views

app_name = "inventory"

urlpatterns = [
    path("", views.servers, name="list"),
    path("lookup/", views.server_lookup, name="lookup"),
    path("<int:pk>/", views.server_detail, name="detail"),
    path("<int:pk>/assign/", views.server_assign, name="assign"),
]
