import os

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
ALERT_MIN_RISK = int(os.getenv("ALERT_MIN_RISK", "70"))     # only events scoring this or higher send an alert
ALERT_COOLDOWN_SECONDS = int(os.getenv("ALERT_COOLDOWN_SECONDS", "600"))   # one alert per IP and attack type
PUBLIC_URL = os.getenv("PUBLIC_URL", "").rstrip("/")       # e.g. https://soc.example.com, used for links in alerts
