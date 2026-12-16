from django import forms

from .forms import StyledFormMixin
from .models import SiteSettings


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
        ]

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
        ]
        widgets = {f: forms.NumberInput(attrs={"min": 1, "max": 3650}) for f in fields if f.endswith("_days")}

    def clean(self):
        data = super().clean()
        for field in (f for f in self.Meta.fields if f.endswith("_days")):
            value = data.get(field)
            if value is not None and not 1 <= value <= 3650:
                self.add_error(field, "Enter a number of days from 1 to 3650.")
        return data
