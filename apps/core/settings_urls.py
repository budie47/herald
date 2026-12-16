from django.urls import path

from apps.accounts import user_views
from apps.api import views as api_views

from . import views

app_name = "settings"

urlpatterns = [
    path("", views.settings_home, name="home"),
    path("policy/", views.policy_settings, name="policy"),
    path("email/", views.email_settings, name="email"),
    path("email/test/", views.send_test_email, name="email_test"),
    path("users/", user_views.user_list, name="users"),
    path("users/new/", user_views.user_create, name="user_create"),
    path("users/<int:pk>/", user_views.user_edit, name="user_edit"),
    path("users/<int:pk>/password/", user_views.user_set_password, name="user_set_password"),
    path("users/<int:pk>/reset-link/", user_views.user_send_reset_link, name="user_send_reset_link"),
    path("roles/", user_views.roles, name="roles"),
    path("api-tokens/", api_views.token_list, name="api_tokens"),
    path("api-tokens/<int:pk>/revoke/", api_views.token_revoke, name="api_token_revoke"),
    path("audit/", views.audit_log, name="audit"),
]
