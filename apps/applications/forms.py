from django import forms

from apps.core.forms import StyledFormMixin

from .models import Application, ContactRole, Provider


class ApplicationForm(StyledFormMixin, forms.ModelForm):
    class Meta:
        model = Application
        fields = ["app_id", "name", "service", "portfolio", "service_area", "data_classification", "notes"]
        widgets = {"notes": forms.Textarea(attrs={"rows": 3})}

    def __init__(self, *args, editing=False, **kwargs):
        super().__init__(*args, **kwargs)
        if editing:
            del self.fields["app_id"]

    def validate_unique(self):
        # Uniqueness (ignoring capitals) is checked by the service, with a clearer message.
        pass


class ContactForm(StyledFormMixin, forms.Form):
    role = forms.ChoiceField(choices=ContactRole.choices)
    email = forms.EmailField()
    name = forms.CharField(max_length=150, required=False)


class CloudAccountForm(StyledFormMixin, forms.Form):
    provider = forms.ChoiceField(choices=Provider.choices)
    account_id = forms.CharField(label="Account or subscription ID", max_length=100)
    name = forms.CharField(max_length=200, required=False)
    environment = forms.CharField(max_length=50, required=False)
    notes = forms.CharField(widget=forms.Textarea(attrs={"rows": 2}), required=False)


class AssignForm(StyledFormMixin, forms.Form):
    app_id = forms.CharField(
        label="App ID",
        max_length=64,
        required=False,
        help_text="Leave empty to remove the App ID.",
        widget=forms.TextInput(attrs={"list": "app-id-options", "autocomplete": "off"}),
    )
