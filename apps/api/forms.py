from django import forms

from apps.core.forms import StyledFormMixin

from .models import Scope, ServiceAccount

VALIDITY_CHOICES = [
    ("30", "30 days"),
    ("90", "90 days"),
    ("180", "180 days"),
    ("365", "1 year"),
    ("", "Never expires"),
]


class ServiceAccountForm(StyledFormMixin, forms.ModelForm):
    oauth_scopes = forms.MultipleChoiceField(
        choices=Scope.choices,
        widget=forms.CheckboxSelectMultiple,
        required=False,
        label="Scopes for identity provider tokens",
    )

    class Meta:
        model = ServiceAccount
        fields = ["name", "description", "owner_email", "rate_limit", "oauth_client_id", "oauth_scopes"]
        widgets = {"description": forms.Textarea(attrs={"rows": 2})}

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields["oauth_scopes"].widget.attrs.pop("class", None)

    def clean_oauth_client_id(self):
        return self.cleaned_data["oauth_client_id"].strip()

    def clean_oauth_scopes(self):
        return sorted(self.cleaned_data["oauth_scopes"])


class TokenCreateForm(StyledFormMixin, forms.Form):
    name = forms.CharField(max_length=100, help_text="Where it is used, for example 'production sync'.")
    scopes = forms.MultipleChoiceField(
        choices=Scope.choices,
        initial=[Scope.APPLICATIONS, Scope.SERVERS, Scope.FINDINGS],
        widget=forms.CheckboxSelectMultiple,
        help_text="All read-only. Give only what the system needs.",
        error_messages={"required": "Choose at least one scope."},
    )
    valid_for = forms.ChoiceField(choices=VALIDITY_CHOICES, initial="90", required=False, label="Valid for")

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        # The mixin styles every widget as a text box; checkboxes are styled in the template.
        self.fields["scopes"].widget.attrs.pop("class", None)
