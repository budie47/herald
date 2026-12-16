from django.urls import include, path

from apps.api.api import api

urlpatterns = [
    path("", include("apps.core.urls")),
    path("accounts/", include("apps.accounts.urls")),
    # Single sign-on: /oidc/authenticate/ and /oidc/callback/ (404 unless configured).
    path("oidc/", include("mozilla_django_oidc.urls")),
    path("settings/", include("apps.core.settings_urls")),
    path("applications/", include("apps.applications.urls")),
    path("cloud-accounts/", include("apps.applications.account_urls")),
    path("servers/", include("apps.inventory.urls")),
    path("cloud-findings/", include("apps.findings.urls")),
    path("server-findings/", include("apps.findings.server_urls")),
    path("imports/", include("apps.ingest.urls")),
    path("dashboard/", include("apps.dashboard.urls")),
    path("notifications/", include("apps.notifications.urls")),
    path("teams/", include("apps.teams.urls")),
    path("false-positives/", include("apps.dispositions.urls")),
    path("api/v1/", api.urls),
]
