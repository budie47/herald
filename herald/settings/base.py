"""Settings shared by every environment. Values that differ per install come from environment variables."""

import os
from datetime import timedelta
from pathlib import Path

from django.core.exceptions import ImproperlyConfigured

BASE_DIR = Path(__file__).resolve().parent.parent.parent


def env(name, default=None):
    return os.environ.get(name, default)


def env_bool(name, default=False):
    value = os.environ.get(name)
    if value is None or value == "":
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def env_int(name, default):
    value = os.environ.get(name)
    return int(value) if value not in (None, "") else default


def env_list(name, default=""):
    return [item.strip() for item in os.environ.get(name, default).split(",") if item.strip()]


# Published defaults that must never protect a real install.
INSECURE_SECRET_KEYS = {"", "change-me", "changeme", "build"}

SECRET_KEY = env("DJANGO_SECRET_KEY", "")
DEBUG = False
ALLOWED_HOSTS = env_list("DJANGO_ALLOWED_HOSTS", "localhost,127.0.0.1")
CSRF_TRUSTED_ORIGINS = env_list("DJANGO_CSRF_TRUSTED_ORIGINS", "")

# Used in emails (password reset links and later notifications), never taken from the request.
HERALD_SITE_URL = env("HERALD_SITE_URL", "http://localhost:8000").rstrip("/")
# Optional Fernet key for stored secrets (SMTP password). Derived from SECRET_KEY when empty.
HERALD_ENCRYPTION_KEY = env("HERALD_ENCRYPTION_KEY", "")

INSTALLED_APPS = [
    "django.contrib.auth",
    "django.contrib.contenttypes",
    "django.contrib.sessions",
    "django.contrib.messages",
    "django.contrib.staticfiles",
    "django.contrib.humanize",
    "django.contrib.postgres",
    "procrastinate.contrib.django",
    "axes",
    "csp",
    "ninja",
    "apps.core",
    "apps.accounts",
    "apps.api",
    "apps.applications",
    "apps.inventory",
    "apps.findings",
    "apps.ingest",
    "apps.dashboard",
    "apps.notifications",
    "apps.webhooks",
    "apps.teams",
    "apps.dispositions",
]

MIDDLEWARE = [
    "django.middleware.security.SecurityMiddleware",
    "whitenoise.middleware.WhiteNoiseMiddleware",
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.common.CommonMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "django.contrib.messages.middleware.MessageMiddleware",
    "django.middleware.clickjacking.XFrameOptionsMiddleware",
    "csp.middleware.CSPMiddleware",
    "apps.accounts.middleware.LoginRequiredMiddleware",
    "apps.accounts.middleware.ForcePasswordChangeMiddleware",
    # Axes must be last.
    "axes.middleware.AxesMiddleware",
]

ROOT_URLCONF = "herald.urls"
WSGI_APPLICATION = "herald.wsgi.application"

TEMPLATES = [
    {
        "BACKEND": "django.template.backends.django.DjangoTemplates",
        "DIRS": [BASE_DIR / "templates"],
        "APP_DIRS": True,
        "OPTIONS": {
            "context_processors": [
                "django.template.context_processors.request",
                "django.contrib.auth.context_processors.auth",
                "django.contrib.messages.context_processors.messages",
                "apps.accounts.context_processors.permissions",
                "apps.ingest.context_processors.open_imports",
                "apps.dispositions.context_processors.pending",
                "apps.core.context_processors.nav_counts",
            ],
        },
    },
]

DATABASES = {
    "default": {
        "ENGINE": "django.db.backends.postgresql",
        "HOST": env("POSTGRES_HOST", "localhost"),
        "PORT": env("POSTGRES_PORT", "5432"),
        "NAME": env("POSTGRES_DB", "herald"),
        "USER": env("POSTGRES_USER", "herald"),
        "PASSWORD": env("POSTGRES_PASSWORD", ""),
        "CONN_MAX_AGE": 60,
        "CONN_HEALTH_CHECKS": True,
    }
}
DEFAULT_AUTO_FIELD = "django.db.models.BigAutoField"

# --- Authentication -------------------------------------------------------
AUTH_USER_MODEL = "accounts.User"
AUTHENTICATION_BACKENDS = [
    "axes.backends.AxesStandaloneBackend",
    "django.contrib.auth.backends.ModelBackend",
    # Does nothing unless single sign-on is configured (below).
    "apps.accounts.sso.HeraldOIDCBackend",
]
LOGIN_URL = "accounts:login"
LOGIN_REDIRECT_URL = "core:home"
LOGOUT_REDIRECT_URL = "accounts:login"
PASSWORD_RESET_TIMEOUT = 60 * 60  # reset links work for one hour
AUTH_PASSWORD_VALIDATORS = [
    {"NAME": "django.contrib.auth.password_validation.UserAttributeSimilarityValidator"},
    {"NAME": "django.contrib.auth.password_validation.MinimumLengthValidator", "OPTIONS": {"min_length": 12}},
    {"NAME": "django.contrib.auth.password_validation.CommonPasswordValidator"},
    {"NAME": "django.contrib.auth.password_validation.NumericPasswordValidator"},
]

# Sign-in limits: 5 failures for one email from one address locks that pair for 15 minutes.
AXES_FAILURE_LIMIT = env_int("HERALD_LOGIN_FAILURE_LIMIT", 5)
AXES_COOLOFF_TIME = timedelta(minutes=env_int("HERALD_LOGIN_LOCKOUT_MINUTES", 15))
AXES_LOCKOUT_PARAMETERS = [["username", "ip_address"]]
AXES_RESET_ON_SUCCESS = True
AXES_LOCKOUT_TEMPLATE = "accounts/locked_out.html"
AXES_ENABLE_ADMIN = False
AXES_VERBOSE = False
AXES_CLIENT_IP_CALLABLE = "apps.core.net.axes_client_ip"
AXES_USERNAME_CALLABLE = "apps.accounts.auth.axes_username"
# The sign-in form posts the email as "username" (Axes would otherwise look for "email").
AXES_USERNAME_FORM_FIELD = "username"
# Behind a reverse proxy that sets X-Real-IP to the browser's address (and is the only way in).
HERALD_TRUST_X_REAL_IP = env_bool("HERALD_TRUST_X_REAL_IP")

# --- Single sign-on (OpenID Connect). Off unless HERALD_OIDC_CLIENT_ID is set. See README. -------
HERALD_OIDC_ENABLED = bool(env("HERALD_OIDC_CLIENT_ID"))
# Shown on the button: "Sign in with <name>".
HERALD_OIDC_PROVIDER_NAME = env("HERALD_OIDC_PROVIDER_NAME", "company sign-in")
# Off: only people who already have a Herald user can sign in. On: others get a new User-role account.
HERALD_OIDC_CREATE_USERS = env_bool("HERALD_OIDC_CREATE_USERS")
OIDC_RP_CLIENT_ID = env("HERALD_OIDC_CLIENT_ID", "")
OIDC_RP_CLIENT_SECRET = env("HERALD_OIDC_CLIENT_SECRET", "")
OIDC_OP_AUTHORIZATION_ENDPOINT = env("HERALD_OIDC_AUTHORIZATION_ENDPOINT", "")
OIDC_OP_TOKEN_ENDPOINT = env("HERALD_OIDC_TOKEN_ENDPOINT", "")
OIDC_OP_USER_ENDPOINT = env("HERALD_OIDC_USERINFO_ENDPOINT", "")
OIDC_OP_JWKS_ENDPOINT = env("HERALD_OIDC_JWKS_ENDPOINT", "")
OIDC_RP_SIGN_ALGO = env("HERALD_OIDC_SIGN_ALGO", "RS256")
OIDC_RP_SCOPES = "openid email profile"
OIDC_USE_PKCE = True
OIDC_CREATE_USER = HERALD_OIDC_CREATE_USERS
OIDC_TIMEOUT = 10
OIDC_AUTHENTICATE_CLASS = "apps.accounts.sso.SignInView"
OIDC_CALLBACK_CLASS = "apps.accounts.sso.CallbackView"
LOGIN_REDIRECT_URL_FAILURE = "/accounts/login/"
if HERALD_OIDC_ENABLED:
    missing = [
        name
        for name, value in {
            "HERALD_OIDC_CLIENT_SECRET": OIDC_RP_CLIENT_SECRET,
            "HERALD_OIDC_AUTHORIZATION_ENDPOINT": OIDC_OP_AUTHORIZATION_ENDPOINT,
            "HERALD_OIDC_TOKEN_ENDPOINT": OIDC_OP_TOKEN_ENDPOINT,
            "HERALD_OIDC_USERINFO_ENDPOINT": OIDC_OP_USER_ENDPOINT,
            "HERALD_OIDC_JWKS_ENDPOINT": OIDC_OP_JWKS_ENDPOINT,
        }.items()
        if not value
    ]
    if missing:
        raise ImproperlyConfigured(f"Single sign-on needs {', '.join(missing)} (see README).")

SESSION_COOKIE_AGE = 60 * 60 * 8
SESSION_COOKIE_HTTPONLY = True
SESSION_COOKIE_SAMESITE = "Lax"
CSRF_COOKIE_SAMESITE = "Lax"

# --- HTTPS (switch on behind a TLS reverse proxy) -------------------------
if env_bool("DJANGO_SECURE_PROXY_SSL_HEADER"):
    SECURE_PROXY_SSL_HEADER = ("HTTP_X_FORWARDED_PROTO", "https")
SESSION_COOKIE_SECURE = env_bool("DJANGO_SESSION_COOKIE_SECURE")
CSRF_COOKIE_SECURE = env_bool("DJANGO_CSRF_COOKIE_SECURE")
SECURE_SSL_REDIRECT = env_bool("DJANGO_SECURE_SSL_REDIRECT")
SECURE_HSTS_SECONDS = env_int("DJANGO_SECURE_HSTS_SECONDS", 0)
SECURE_HSTS_INCLUDE_SUBDOMAINS = env_bool("DJANGO_SECURE_HSTS_INCLUDE_SUBDOMAINS")
SECURE_HSTS_PRELOAD = env_bool("DJANGO_SECURE_HSTS_PRELOAD")
SECURE_CONTENT_TYPE_NOSNIFF = True
SECURE_REFERRER_POLICY = "same-origin"
X_FRAME_OPTIONS = "DENY"

# --- Content Security Policy: no inline scripts or styles anywhere --------
CONTENT_SECURITY_POLICY = {
    "DIRECTIVES": {
        "default-src": ["'self'"],
        "script-src": ["'self'"],
        "style-src": ["'self'"],
        "img-src": ["'self'", "data:"],
        "font-src": ["'self'"],
        "connect-src": ["'self'"],
        "object-src": ["'none'"],
        "base-uri": ["'self'"],
        "form-action": ["'self'"],
        "frame-ancestors": ["'none'"],
    }
}

# --- Static files ---------------------------------------------------------
STATIC_URL = "/static/"
STATIC_ROOT = BASE_DIR / "staticfiles"
STATICFILES_DIRS = [BASE_DIR / "static"]
STORAGES = {
    "default": {"BACKEND": "django.core.files.storage.FileSystemStorage"},
    "staticfiles": {"BACKEND": "whitenoise.storage.CompressedManifestStaticFilesStorage"},
}

# --- Uploaded files (imports). Never served over HTTP. ---------------------
MEDIA_ROOT = env("HERALD_UPLOAD_DIR", str(BASE_DIR / "uploads"))
HERALD_MAX_UPLOAD_MB = env_int("HERALD_MAX_UPLOAD_MB", 200)
FILE_UPLOAD_PERMISSIONS = 0o640

# --- Email ----------------------------------------------------------------
# The SMTP server itself is configured in Settings > Email and stored in the database.
EMAIL_BACKEND = "django.core.mail.backends.smtp.EmailBackend"
# Pre-fills Settings > Email on first start only.
HERALD_SMTP_DEFAULTS = {
    "host": env("HERALD_SMTP_HOST", ""),
    "port": env_int("HERALD_SMTP_PORT", 25),
    "security": env("HERALD_SMTP_SECURITY", "none"),
    "sender": env("HERALD_SMTP_SENDER", ""),
}

# --- OAuth2 client credentials for the API (identity provider tokens). Off unless both are set. ---
# Accepted issuers (the token's `iss`), comma separated, e.g. https://login.microsoftonline.com/<tenant>/v2.0
HERALD_OAUTH_ISSUER = env_list("HERALD_OAUTH_ISSUER")
HERALD_OAUTH_JWKS_URL = env("HERALD_OAUTH_JWKS_URL", "")
# Leave empty for providers whose client credentials tokens have no `aud` (Cognito).
HERALD_OAUTH_AUDIENCE = env("HERALD_OAUTH_AUDIENCE", "")
HERALD_OAUTH_ALGORITHMS = env_list("HERALD_OAUTH_ALGORITHMS", "RS256")
# The first of these claims that is present is the client ID (Entra v2 azp, Cognito client_id, Entra v1 appid).
HERALD_OAUTH_CLIENT_ID_CLAIMS = env_list("HERALD_OAUTH_CLIENT_ID_CLAIMS", "azp,client_id,appid")

# --- Webhooks ---------------------------------------------------------------
# Webhook URLs must be https:// unless this is on (development only, e.g. a receiver on the same machine).
HERALD_WEBHOOK_ALLOW_HTTP = env_bool("HERALD_WEBHOOK_ALLOW_HTTP")

# --- Background jobs --------------------------------------------------------
PROCRASTINATE_ON_APP_READY = None

# --- Localisation -----------------------------------------------------------
LANGUAGE_CODE = "en-gb"
TIME_ZONE = env("HERALD_TIME_ZONE", "Asia/Kuala_Lumpur")
USE_I18N = False
USE_TZ = True

LOGGING = {
    "version": 1,
    "disable_existing_loggers": False,
    "formatters": {"plain": {"format": "%(asctime)s %(levelname)s %(name)s %(message)s"}},
    "handlers": {"console": {"class": "logging.StreamHandler", "formatter": "plain"}},
    "root": {"handlers": ["console"], "level": env("HERALD_LOG_LEVEL", "INFO")},
    # Procrastinate logs every job's arguments at INFO. Keep job contents out of the logs.
    "loggers": {"procrastinate": {"level": "WARNING"}},
}


def require_secret_key(secret_key):
    if secret_key.strip().lower() in INSECURE_SECRET_KEYS or len(secret_key) < 32:
        raise ImproperlyConfigured(
            "Set DJANGO_SECRET_KEY to a random value of at least 32 characters (see .env.example)."
        )
