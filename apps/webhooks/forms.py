from django import forms

from apps.core.forms import StyledFormMixin

from .models import Event, Webhook


class WebhookForm(StyledFormMixin, forms.ModelForm):
    url = forms.URLField(
        label="URL",
        max_length=500,
        assume_scheme="https",
        help_text="Where Herald POSTs the events. Must be https://.",
    )
    events = forms.MultipleChoiceField(
        choices=Event.choices,
        widget=forms.CheckboxSelectMultiple,
        error_messages={"required": "Choose at least one event."},
    )

    class Meta:
        model = Webhook
        fields = ["name", "url", "events", "is_active"]

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        # The mixin styles every widget as a text box; checkboxes are styled in the template.
        self.fields["events"].widget.attrs.pop("class", None)
