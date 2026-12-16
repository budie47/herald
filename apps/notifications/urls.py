from django.urls import path

from . import views

app_name = "notifications"

urlpatterns = [
    path("", views.follow_ups, name="follow_ups"),
    path("follow-ups/<int:pk>/", views.follow_up_detail, name="follow_up"),
    path("follow-ups/<int:pk>/remind/", views.follow_up_remind, name="remind"),
    path("follow-ups/<int:pk>/escalate/", views.follow_up_escalate, name="escalate"),
    path("follow-ups/<int:pk>/respond/", views.follow_up_respond, name="respond"),
    path("follow-ups/<int:pk>/remark/", views.follow_up_remark, name="remark"),
    path("follow-ups/<int:pk>/close/", views.follow_up_close, name="close"),
    path("send/", views.send, name="send"),
    path("notify/<str:app_id>/", views.notify_app, name="notify_app"),
    path("batches/", views.batches, name="batches"),
    path("batches/<int:pk>/", views.batch_detail, name="batch"),
    path("batches/<int:pk>/pause/", views.batch_pause, name="batch_pause"),
    path("batches/<int:pk>/resume/", views.batch_resume, name="batch_resume"),
    path("batches/<int:pk>/cancel/", views.batch_cancel, name="batch_cancel"),
    path("emails/", views.email_log, name="log"),
]
