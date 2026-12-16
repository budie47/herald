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
    class Meta:
        model = ServiceAccount
        fields = ["name", "description", "owner_email", "rate_limit"]
        widgets = {"description": forms.Textarea(attrs={"rows": 2})}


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
