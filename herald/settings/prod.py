"""Production and test hosts: secrets are required and debug is always off."""

from .base import *  # noqa: F403
from .base import SECRET_KEY, require_secret_key

DEBUG = False
require_secret_key(SECRET_KEY)
