from django.urls import path
from django.views.generic import RedirectView

from apps.accounts import user_views
from apps.api import views as api_views
from apps.webhooks import views as webhook_views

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
    path("service-accounts/", api_views.account_list, name="service_accounts"),
    path("service-accounts/<int:pk>/", api_views.account_detail, name="service_account"),
    path("service-accounts/<int:pk>/toggle/", api_views.account_toggle, name="service_account_toggle"),
    path("service-accounts/<int:pk>/tokens/", api_views.token_create, name="api_token_create"),
    path("api-tokens/<int:pk>/revoke/", api_views.token_revoke, name="api_token_revoke"),
    # Before Phase 6, tokens had a page of their own.
    path("api-tokens/", RedirectView.as_view(pattern_name="settings:service_accounts"), name="api_tokens"),
    path("webhooks/", webhook_views.webhook_list, name="webhooks"),
    path("webhooks/<int:pk>/", webhook_views.webhook_detail, name="webhook"),
    path("webhooks/<int:pk>/rotate/", webhook_views.webhook_rotate, name="webhook_rotate"),
    path("webhooks/<int:pk>/test/", webhook_views.webhook_test, name="webhook_test"),
    path("webhooks/<int:pk>/delete/", webhook_views.webhook_delete, name="webhook_delete"),
    path("webhooks/deliveries/<int:pk>/", webhook_views.delivery_detail, name="webhook_delivery"),
    path(
        "webhooks/deliveries/<int:pk>/redeliver/", webhook_views.delivery_redeliver, name="webhook_redeliver"
    ),
    path("audit/", views.audit_log, name="audit"),
    path("purge/", views.purge_data, name="purge"),
]
