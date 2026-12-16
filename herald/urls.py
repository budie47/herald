from django.urls import include, path

from apps.api.api import api

urlpatterns = [
    path("", include("apps.core.urls")),
    path("accounts/", include("apps.accounts.urls")),
    path("settings/", include("apps.core.settings_urls")),
    path("api/v1/", api.urls),
]
