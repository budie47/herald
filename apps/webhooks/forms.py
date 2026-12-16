from django import forms

from apps.core.forms import StyledFormMixin

from .models import Event, Webhook


class WebhookForm(StyledFormMixin, forms.ModelForm):
    # A plain text box: Django's URL check refuses single-label hosts such as http://eol-service/hook, common on
    # internal networks. services.check_url decides what is allowed.
    url = forms.CharField(
        label="URL", max_length=500, help_text="Where Herald POSTs the events. Must be https://."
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
