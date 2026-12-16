from django import forms
from django.contrib.auth.forms import (
    AuthenticationForm,
    PasswordChangeForm,
    PasswordResetForm,
    SetPasswordForm,
)
from django.utils import timezone

from apps.core.forms import StyledFormMixin

from .roles import Role


class LoginForm(StyledFormMixin, AuthenticationForm):
    username = forms.EmailField(
        label="Email", widget=forms.EmailInput(attrs={"autofocus": True, "autocomplete": "email"})
    )
    error_messages = {
        "invalid_login": "Email or password is incorrect.",
        "inactive": "Email or password is incorrect.",
    }


class _ClearsTemporaryPassword:
    def save(self, commit=True):
        user = super().save(commit=False)
        user.must_change_password = False
        user.password_changed_at = timezone.now()
        if commit:
            user.save()
        return user


class ChangePasswordForm(StyledFormMixin, _ClearsTemporaryPassword, PasswordChangeForm):
    def clean_new_password1(self):
        new = self.cleaned_data.get("new_password1")
        if new and self.user.check_password(new):
            raise forms.ValidationError("Choose a password different from your current one.")
        return new


class ResetPasswordForm(StyledFormMixin, _ClearsTemporaryPassword, SetPasswordForm):
    pass


class HeraldPasswordResetForm(StyledFormMixin, PasswordResetForm):
    """Emails a reset link to an existing, active account only, from the background worker.

    Sending in the background also means the page answers equally fast whether or not the account exists.
    """

    email = forms.EmailField(
        label="Email",
        max_length=254,
        widget=forms.EmailInput(attrs={"autocomplete": "email", "autofocus": True}),
    )

    def send_mail(self, subject_template_name, email_template_name, context, *args, **kwargs):
        # Django calls this once per matching account. Queue the email; the worker makes the link.
        from apps.core import audit

        from .tasks import send_password_reset_email

        user = context["user"]
        send_password_reset_email.defer(user_id=user.pk)
        audit.record("auth.password_reset_link_sent", target=user, actor_label="system")

    def save(self, **kwargs):
        kwargs.setdefault("subject_template_name", "emails/password_reset_subject.txt")
        kwargs.setdefault("email_template_name", "emails/password_reset.txt")
        kwargs.setdefault("html_email_template_name", "emails/password_reset.html")
        return super().save(**kwargs)


ROLE_HELP = "What this person can see and do. See Settings > Roles."
TEMP_PASSWORD_HELP = "They must choose their own password at first sign-in. Share it with them privately."  # noqa: S105


class UserCreateForm(StyledFormMixin, forms.Form):
    email = forms.EmailField(widget=forms.EmailInput(attrs={"autocomplete": "off"}))
    full_name = forms.CharField(label="Name", max_length=150, required=False)
    role = forms.ChoiceField(choices=Role.choices, initial=Role.USER, help_text=ROLE_HELP)
    temporary_password = forms.CharField(
        widget=forms.PasswordInput(attrs={"autocomplete": "new-password"}), help_text=TEMP_PASSWORD_HELP
    )


class UserEditForm(StyledFormMixin, forms.Form):
    full_name = forms.CharField(label="Name", max_length=150, required=False)
    role = forms.ChoiceField(choices=Role.choices, help_text=ROLE_HELP)
    is_active = forms.BooleanField(
        label="Active", required=False, help_text="Inactive users can't sign in. Their history is kept."
    )


class TemporaryPasswordForm(StyledFormMixin, forms.Form):
    temporary_password = forms.CharField(
        widget=forms.PasswordInput(attrs={"autocomplete": "new-password"}), help_text=TEMP_PASSWORD_HELP
    )
