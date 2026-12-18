from django import forms

from .forms import StyledFormMixin
from .models import CopyAs, SiteSettings, split_emails


class EmailSettingsForm(StyledFormMixin, forms.ModelForm):
    smtp_password = forms.CharField(
        label="password",
        required=False,
        widget=forms.PasswordInput(attrs={"autocomplete": "new-password"}),
        help_text="Leave empty to keep the stored password. It is stored encrypted and never shown.",
    )
    clear_password = forms.BooleanField(label="Remove the stored password", required=False)

    class Meta:
        model = SiteSettings
        fields = [
            "smtp_host",
            "smtp_port",
            "smtp_security",
            "smtp_username",
            "smtp_sender",
            "smtp_timeout",
            "emails_per_minute",
            "max_attachment_mb",
            "copy_emails",
            "copy_as",
        ]
        widgets = {
            "copy_emails": forms.Textarea(attrs={"rows": 3, "placeholder": "security.reports@example.com"})
        }

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields["copy_as"].required = False

    def clean_copy_as(self):
        return self.cleaned_data.get("copy_as") or CopyAs.BCC

    def clean_copy_emails(self):
        emails = split_emails(self.cleaned_data["copy_emails"])
        field = forms.EmailField()
        for email in emails:
            try:
                field.clean(email)
            except forms.ValidationError as exc:
                raise forms.ValidationError(f"{email} isn't an email address.") from exc
        if len(emails) > 20:
            raise forms.ValidationError("Enter at most 20 addresses. Use a mailing list for more.")
        return "\n".join(emails)

    def clean(self):
        data = super().clean()
        for field, top in (("emails_per_minute", 600), ("max_attachment_mb", 50)):
            value = data.get(field)
            if value is not None and not 1 <= value <= top:
                self.add_error(field, f"Enter a number from 1 to {top}.")
        return data

    def save(self, commit=True):
        site = super().save(commit=False)
        if self.cleaned_data.get("clear_password"):
            site.set_smtp_password("")
        elif self.cleaned_data.get("smtp_password"):
            site.set_smtp_password(self.cleaned_data["smtp_password"])
        if commit:
            site.save()
        return site


class TestEmailForm(StyledFormMixin, forms.Form):
    recipient = forms.EmailField()


class PolicySettingsForm(StyledFormMixin, forms.ModelForm):
    class Meta:
        model = SiteSettings
        fields = [
            "slo_critical_days",
            "slo_high_days",
            "slo_medium_days",
            "slo_low_days",
            "not_seen_days",
            "follow_up_overdue_days",
            "show_handed_over",
            "auto_assign_accounts",
            "auto_assign_min_alerts",
        ]
        widgets = {
            **{f: forms.NumberInput(attrs={"min": 1, "max": 3650}) for f in fields if f.endswith("_days")},
            "auto_assign_min_alerts": forms.NumberInput(attrs={"min": 1, "max": 1000}),
        }

    def clean(self):
        data = super().clean()
        for field in (f for f in self.Meta.fields if f.endswith("_days")):
            value = data.get(field)
            if value is not None and not 1 <= value <= 3650:
                self.add_error(field, "Enter a number of days from 1 to 3650.")
        value = data.get("auto_assign_min_alerts")
        if value is not None and not 1 <= value <= 1000:
            self.add_error("auto_assign_min_alerts", "Enter a number of alerts from 1 to 1000.")
        return data


class PurgeForm(StyledFormMixin, forms.Form):
    """Purge all data: type the phrase, tick the backup box and, for a password account, enter the password."""

    confirm = forms.CharField(
        label="type the phrase to confirm",
        widget=forms.TextInput(
            attrs={"autocomplete": "off", "spellcheck": "false", "autocapitalize": "characters"}
        ),
    )
    backup = forms.BooleanField(label="I have a recent backup of Herald, or I don't need one")
    password = forms.CharField(
        label="your password",
        strip=False,
        widget=forms.PasswordInput(attrs={"autocomplete": "current-password"}),
    )

    # When the page was loaded (signed): a second click on Purge doesn't purge again. See purge.purge_all.
    token = forms.CharField(widget=forms.HiddenInput)

    def __init__(self, *args, user, **kwargs):
        super().__init__(*args, **kwargs)
        self.user = user
        # Single sign-on users have no Herald password to enter again.
        if not user.has_usable_password():
            del self.fields["password"]
        if not self.is_bound:
            from .purge import page_token

            self.initial["token"] = page_token()

    def clean_token(self):
        from django.core import signing

        from .purge import page_loaded_at

        try:
            return page_loaded_at(self.cleaned_data["token"])
        except (signing.BadSignature, ValueError) as exc:
            raise forms.ValidationError("This page is out of date. Load it again and start over.") from exc

    def clean_confirm(self):
        from .purge import CONFIRM_PHRASE

        value = self.cleaned_data["confirm"].strip()
        if value != CONFIRM_PHRASE:
            raise forms.ValidationError(f"Type {CONFIRM_PHRASE} exactly, in capitals.")
        return value

    def clean_password(self):
        password = self.cleaned_data["password"]
        if not self.user.check_password(password):
            raise forms.ValidationError("That isn't your password.", code="wrong_password")
        return password
