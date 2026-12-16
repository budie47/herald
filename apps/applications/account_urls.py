from django.urls import path

from . import account_views as views

app_name = "cloud_accounts"

urlpatterns = [
    path("", views.account_list, name="list"),
    path("new/", views.account_create, name="create"),
    path("<int:pk>/", views.account_detail, name="detail"),
    path("<int:pk>/assign/", views.account_assign, name="assign"),
]
