#!/usr/bin/env bash
# Installs the CyberSentinel agent as a service on a Linux server. It starts at boot and restarts if it crashes.
#
#   sudo bash agent/install.sh --url https://soc.example.com/api --key YOUR_INGEST_KEY
#   sudo bash agent/install.sh --url ... --key ... --log /var/log/secure     # RHEL / CentOS / Fedora
set -euo pipefail

URL=""; KEY=""; LOG="/var/log/auth.log"
while [ $# -gt 0 ]; do
  case "$1" in
    --url) URL="${2:-}"; shift 2 ;;
    --key) KEY="${2:-}"; shift 2 ;;
    --log) LOG="${2:-}"; shift 2 ;;
    *) echo "Unknown option: $1" >&2; exit 1 ;;
  esac
done

[ "$(id -u)" -eq 0 ] || { echo "Please run with sudo." >&2; exit 1; }
{ [ -n "$URL" ] && [ -n "$KEY" ]; } || { echo "Usage: sudo bash agent/install.sh --url https://your-domain/api --key INGEST_KEY [--log FILE]" >&2; exit 1; }
[ -r "$LOG" ] || { echo "Cannot read $LOG. On RHEL/CentOS use --log /var/log/secure." >&2; exit 1; }
command -v python3 >/dev/null || { echo "python3 is required." >&2; exit 1; }
command -v systemctl >/dev/null || { echo "This installer needs systemd." >&2; exit 1; }

SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DEST=/opt/cybersentinel-agent
mkdir -p "$DEST"
rm -rf "$DEST/agent"
cp -r "$SRC/agent" "$DEST/agent"
python3 -m venv "$DEST/venv" || { echo "Could not create a venv. On Debian/Ubuntu run: apt install python3-venv" >&2; exit 1; }
"$DEST/venv/bin/pip" install -q requests

# The key goes in a file only root can read, not on the command line where other users could see it.
umask 077
printf 'INGEST_KEY=%s\n' "$KEY" > /etc/cybersentinel-agent.env
umask 022

cat > /etc/systemd/system/cybersentinel-agent.service <<UNIT
[Unit]
Description=CyberSentinel log agent
After=network-online.target
Wants=network-online.target

[Service]
WorkingDirectory=$DEST
EnvironmentFile=/etc/cybersentinel-agent.env
ExecStart=$DEST/venv/bin/python -m agent.main $LOG --url $URL
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
UNIT

systemctl daemon-reload
systemctl enable --now cybersentinel-agent
echo
echo "Agent installed and running. Check it with:  systemctl status cybersentinel-agent"
echo "Watch its log with:                           journalctl -u cybersentinel-agent -f"
