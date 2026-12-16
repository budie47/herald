"""Sending email through the SMTP server configured in Settings > Email."""

from django.conf import settings
from django.core.mail import EmailMultiAlternatives, get_connection

from .models import SiteSettings, SmtpSecurity


class EmailNotConfigured(Exception):
    pass


def smtp_connection(site=None):
    site = site or SiteSettings.load()
    if not site.email_configured:
        raise EmailNotConfigured("Set the SMTP server and sender in Settings > Email first.")
    return get_connection(
        backend=settings.EMAIL_BACKEND,
        host=site.smtp_host,
        port=site.smtp_port,
        username=site.smtp_username or None,
        password=site.get_smtp_password() or None,
        use_tls=site.smtp_security == SmtpSecurity.STARTTLS,
        use_ssl=site.smtp_security == SmtpSecurity.SSL,
        timeout=site.smtp_timeout,
    )


def send_email(*, to, subject, text, html=None, cc=None, reply_to=None, attachments=None):
    """Send one message right away. Raises on failure, so callers decide how to report it."""
    site = SiteSettings.load()
    message = EmailMultiAlternatives(
        subject=subject,
        body=text,
        from_email=site.smtp_sender,
        to=list(to),
        cc=list(cc or []),
        reply_to=list(reply_to or []),
        connection=smtp_connection(site),
    )
    if html:
        message.attach_alternative(html, "text/html")
    for name, content, mimetype in attachments or []:
        message.attach(name, content, mimetype)
    message.send()
