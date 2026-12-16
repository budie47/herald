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
        fields = ["smtp_host", "smtp_port", "smtp_security", "smtp_username", "smtp_sender", "smtp_timeout"]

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
