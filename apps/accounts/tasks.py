"""Background jobs for accounts.

The job carries only the user's id. The reset link is made when the email is sent, so it never sits in the job
table or the worker's log.
"""

import logging

from django.conf import settings
from django.contrib.auth.tokens import default_token_generator
from django.template.loader import render_to_string
from django.utils.encoding import force_bytes
from django.utils.http import urlsafe_base64_encode
from procrastinate.contrib.django import app

from apps.core.email import send_email

from .models import User

log = logging.getLogger(__name__)


@app.task(queue="email", retry=3)
def send_password_reset_email(user_id):
    user = User.objects.filter(pk=user_id, is_active=True).first()
    if user is None or not user.has_usable_password():
        log.info("Password reset email skipped: user %s is inactive or gone", user_id)
        return
    context = {
        "user": user,
        "uid": urlsafe_base64_encode(force_bytes(user.pk)),
        "token": default_token_generator.make_token(user),
        "site_url": settings.HERALD_SITE_URL,
    }
    send_email(
        to=[user.email],
        subject="".join(render_to_string("emails/password_reset_subject.txt", context).splitlines()),
        text=render_to_string("emails/password_reset.txt", context),
        html=render_to_string("emails/password_reset.html", context),
    )
    log.info("Password reset email sent to user %s", user_id)
