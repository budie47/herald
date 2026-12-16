from django.urls import path

from . import views

app_name = "teams"

urlpatterns = [
    path("", views.team_list, name="list"),
    path("new/", views.team_form, name="new"),
    path("hand-over/", views.hand_over, name="hand_over"),
    path("rules/", views.rule_list, name="rules"),
    path("rules/new/", views.rule_form, name="rule_new"),
    path("rules/<int:pk>/", views.rule_form, name="rule_edit"),
    path("rules/<int:pk>/<str:action>/", views.rule_action, name="rule_action"),
    path("<int:pk>/", views.team_detail, name="detail"),
    path("<int:pk>/edit/", views.team_form, name="edit"),
    path("<int:pk>/delete/", views.team_delete, name="delete"),
    path("<int:pk>/notify/", views.team_notify, name="notify"),
]
