import os
from app.core.severity import HIGH_MIN

AI_MODE = os.getenv("AI_MODE", "demo")          # "demo" (built-in reports) or "ollama" (local LLM)
OLLAMA_URL = os.getenv("OLLAMA_URL", "http://127.0.0.1:11434/api/generate")
OLLAMA_MODEL = os.getenv("OLLAMA_MODEL", "mistral:latest")
DB_PATH = os.getenv("DB_PATH", "cybersentinel.db")
CORS_ORIGINS = os.getenv("CORS_ORIGINS", "http://localhost:3000,http://127.0.0.1:3000").split(",")

# Secret used to sign login tokens. If empty, one is generated once and kept in the database.
JWT_SECRET = os.getenv("JWT_SECRET", "")
TOKEN_HOURS = int(os.getenv("TOKEN_HOURS", "8"))

# Key the log agent sends (X-Ingest-Key header) to submit events. If empty, only admins can ingest.
INGEST_KEY = os.getenv("INGEST_KEY", "")

# AbuseIPDB key for real IP reputation. If empty, only a small built-in demo list is used.
ABUSEIPDB_KEY = os.getenv("ABUSEIPDB_KEY", "")

# Delete events, reports, alert history and CLOSED incidents older than this many days. 0 (default) keeps everything.
RETENTION_DAYS = int(os.getenv("RETENTION_DAYS") or "0")

# --- Alerts: a message to your phone or inbox when something dangerous happens -------------------
# Telegram: create a bot with @BotFather, then message it once and read your chat id from the bot's getUpdates.
TELEGRAM_BOT_TOKEN = os.getenv("TELEGRAM_BOT_TOKEN", "")
TELEGRAM_CHAT_ID = os.getenv("TELEGRAM_CHAT_ID", "")
# Email (any SMTP server, e.g. Gmail with an app password). Port 465 uses SSL, anything else uses STARTTLS.
SMTP_HOST = os.getenv("SMTP_HOST", "")
SMTP_PORT = int(os.getenv("SMTP_PORT", "587"))
SMTP_USER = os.getenv("SMTP_USER", "")
SMTP_PASSWORD = os.getenv("SMTP_PASSWORD", "")
ALERT_EMAIL_FROM = os.getenv("ALERT_EMAIL_FROM", "") or SMTP_USER
ALERT_EMAIL_TO = os.getenv("ALERT_EMAIL_TO", "")          # comma-separated
ALERT_MIN_RISK = int(os.getenv("ALERT_MIN_RISK", str(HIGH_MIN)))     # only events scoring this or higher send an alert
ALERT_COOLDOWN_SECONDS = int(os.getenv("ALERT_COOLDOWN_SECONDS", "600"))   # one alert per IP and attack type
PUBLIC_URL = os.getenv("PUBLIC_URL", "").rstrip("/")       # e.g. https://soc.example.com, used for links in alerts

# --- Accounts created automatically at startup (for hosts where you have no command line) ---------
# If ADMIN_USERNAME and ADMIN_PASSWORD are set, that admin account is created on start when it does not exist yet.
# An existing account is never changed. Passwords must be 10+ characters.
ADMIN_USERNAME = os.getenv("ADMIN_USERNAME", "")
ADMIN_PASSWORD = os.getenv("ADMIN_PASSWORD", "")

# --- Public demo mode ---------------------------------------------------------------------------
# DEMO_MODE=1: sample events are created on start if the database is empty, the dashboard shows a "demo" banner,
# and read-only analysts may also use the "Simulate an attack" buttons (so visitors can try it).
# The demo analyst login is shown on the sign-in page ON PURPOSE: never use a real password for it.
DEMO_MODE = os.getenv("DEMO_MODE", "").strip().lower() in ("1", "true", "yes")
DEMO_ANALYST_USERNAME = os.getenv("DEMO_ANALYST_USERNAME", "")
DEMO_ANALYST_PASSWORD = os.getenv("DEMO_ANALYST_PASSWORD", "")

# One-container hosting (e.g. Hugging Face Spaces): folder with the built dashboard. When set, the server also serves
# the website at "/" and everything else (the API) keeps working on the same address.
STATIC_DIR = os.getenv("STATIC_DIR", "")
