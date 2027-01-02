# CyberSentinel AI

A small security operations platform. Events go through detection, correlation, risk scoring and incident
creation, then an AI analyst writes a report. React frontend, FastAPI backend, SQLite storage.

> **Status: working prototype (beta).** It runs end to end on real SSH logs and has automated tests. The demo data in screenshots is simulated. It is not yet hardened for production: see *Security notes* for what is still missing.

**Pages:** Landing, Dashboard, Event console, Event detail, Incidents, Detections, AI reports, Users (admin)

## Pipeline
Ingest → Detect (6 rules) → Correlate (5-minute window per IP, counts failed attempts across events) → Enrich (threat intel) → Score 0-100 → Incident → AI report

## Run it locally
```bash
# 1. Backend (project root)
python -m venv venv && source venv/bin/activate      # Windows: venv\Scripts\activate
pip install -r requirements.txt
uvicorn app.main:app --reload                        # http://127.0.0.1:8000/docs

# 2. Frontend (second terminal, needs Node 22.12+)
cd soc-dashboard
npm install
npm start                                            # http://localhost:3000
```

## Try it on real attack logs
`data/OpenSSH_2k.log` holds 2,000 real SSH log lines from the public [loghub](https://github.com/logpai/loghub) dataset
(an internet-facing server being attacked). The replay tool groups failed logins per IP into 5-minute windows and sends them through the pipeline:
```bash
python tools/ssh_log_replay.py data/OpenSSH_2k.log --dry-run      # just summarise
python tools/ssh_log_replay.py data/OpenSSH_2k.log --key YOUR_INGEST_KEY   # send to the running backend
```
Result on this file: 519 failed logins from 24 IPs become 32 events, 10 of which trigger the brute-force rule.
Use your own `/var/log/auth.log` the same way. Timestamps use the time of replay, not the log time.

## AI modes
| `AI_MODE` | What happens |
|---|---|
| `demo` (default) | Built-in analyst writes the report. Works anywhere, no model needed. |
| `ollama` | Uses a local model. Run `ollama pull mistral`, then `AI_MODE=ollama uvicorn app.main:app` |

## Settings (environment variables)
`AI_MODE`, `OLLAMA_URL`, `OLLAMA_MODEL`, `DB_PATH`, `RETENTION_DAYS` (delete old events, reports, alert history and closed incidents; 0 = keep everything), `CORS_ORIGINS` (comma-separated site URLs), `JWT_SECRET`, `INGEST_KEY`, the alert settings in `.env.example`, and for the
frontend `REACT_APP_API_URL`.

## Live log agent
`agent/` watches a log file and sends new SSH login results to the backend as they happen (like `tail -f`).
It combines failed logins per IP into one event with the real attempt count, remembers its position across restarts,
survives file rotation, and queues events if the backend is briefly down (nothing is lost, nothing is sent twice
after a clean delivery).
```bash
python -m agent.main /var/log/auth.log --key YOUR_INGEST_KEY   # on a Linux server: only new lines
python -m agent.main live.log --from-start --interval 5     # read an existing file first, then follow it
```
To watch it work on a laptop, replay real recorded lines into a file in a second terminal. This is a **simulated feed**:
the lines are real, but nothing is attacking your machine.
```bash
python tools/live_feed.py data/OpenSSH_2k.log live.log --rate 5
python -m agent.main live.log --from-start --interval 3
```

## Real IP reputation (AbuseIPDB)
Get a free key at abuseipdb.com (Account > My API > Keys), then set it as an environment variable. Never put it in the code.
```bash
set ABUSEIPDB_KEY=your-key-here          # Windows (use export on Mac/Linux)
uvicorn app.main:app --reload
```
Every public source IP is then checked against AbuseIPDB: abuse score 25 or higher is "suspicious" and raises the risk score
(75 or higher raises it more). Results are cached for 24 hours, lookups stop at 900 a day, private addresses are never sent out,
and any failure falls back to "unknown" instead of breaking the pipeline. Without a key, only a small demo list is used and
every other IP shows "unknown" (never "clean", because it was not checked).

## Tests
```bash
pip install -r requirements-dev.txt
python -m pytest tests -q          # 180+ tests, no network or keys needed
```

## How scoring treats slow attacks
Failed logins are counted by **attempts**, not by events. Eight failed logins score the same (risk 65, HIGH, phone alert) whether they arrive in one
event or spread over several within 5 minutes. The bar is the same number everywhere (`BRUTE_FORCE_ATTEMPTS` in `app/detection/engine.py`).
Fewer than that spread over events (for example three mistyped passwords) stays MEDIUM and sends no alert.

## Incident status
A new incident is OPEN. An admin can mark it ACKNOWLEDGED (someone is on it) or CLOSED. New events from the same source keep joining an OPEN or
ACKNOWLEDGED incident for 15 minutes; once it is CLOSED, the next attack from that source opens a fresh incident. The dashboard's "Open incidents"
counts everything that is not closed.

## Login and roles
Nobody can use the dashboard or the API without an account. Accounts are created by an admin (there is no public signup).

1. Create the first admin (asks for a password of 10+ characters, never stored in plain text):
   ```bash
   python -m app.create_admin yourname
   ```
2. Start the backend and the frontend, open the site and sign in. Admins add more users on the **Users** page.

| | Admin | Analyst |
|---|---|---|
| View dashboard, events, incidents, reports | yes | yes |
| Run simulated attacks, send test events, reset data | yes | no |
| Acknowledge, close or reopen incidents | yes | no |
| Manage users | yes | no |

The log agent does not log in as a person. It sends a shared secret instead. Set the same value on both sides:
```powershell
$env:INGEST_KEY="a-long-random-string"      # backend terminal, before starting uvicorn
$env:INGEST_KEY="a-long-random-string"      # agent terminal (or pass --key)
```
Without `INGEST_KEY` on the backend, only a logged-in admin can submit events.

Optional settings: `JWT_SECRET` (signing secret; if unset one is generated once and stored in the database) and `TOKEN_HOURS` (login lifetime, default 8).

## Security notes
- Passwords are hashed with scrypt and a random salt per user. Login tokens are signed (JWT) and expire.
- After 5 wrong passwords from one address for one username, that pair is locked for 5 minutes. A missing user and a wrong password give the same error.
- Roles are checked on the server for every request. A deleted user is locked out immediately, even with an old token. Changing a password ends all older sessions.
- `DELETE /reset` is admin only and clears events, incidents and reports but keeps user accounts.
- Incoming events are validated (real IP address, known fields must be numbers, size limits) and bad input returns `422`.
- Event text is treated as untrusted input in the AI prompt.
- Without `ABUSEIPDB_KEY`, threat intel is only a small demo list.
- Logins, failed logins, user and password changes, incident status changes and data resets are written to an audit log (admin page **Audit log**, or `GET /auth/audit`). It survives `DELETE /reset`, but it lives in the same database, so it is not tamper-proof.
- Not done yet: password reset by email. HTTPS comes with the Docker Compose setup below.

## Deploy
- **Backend:** Render, Railway or Fly.io using the included `Dockerfile`. Set `CORS_ORIGINS` to your site URL.
- **Frontend:** `cd soc-dashboard && REACT_APP_API_URL=https://your-api npm run build`, then upload `build/` to
  Vercel or Netlify. The site uses hash routing, so no rewrite rules are needed.
- Free hosts reset the disk on restart, so the SQLite history may clear. Use a paid disk or a hosted database for
  permanent data.

## Add a detection rule
Add an entry to `RULES` and a check in `detect_event` in `app/detection/engine.py`.

## API
`POST /ingest`, `POST /simulate/{scenario}`, `GET /events`, `GET /events/{id}`, `GET /incidents`, `PATCH /incidents/{id}` (admin, status OPEN / ACKNOWLEDGED / CLOSED),
`GET /rules`, `GET /reports`, `GET /ai-analysis/{id}`, `GET /stats`, `DELETE /reset`, and `POST /auth/login`, `GET /auth/me`, `/auth/users` (admin)

## Alerts (Telegram and email)
When an event scores `ALERT_MIN_RISK` (default 65, the start of HIGH) or higher, you get a message with the attack, the source IP, why it was
flagged, and a link to the AI report. One alert per IP and attack type every 10 minutes, so a 500-attempt brute force is one
message, not 500. Set Telegram (`TELEGRAM_BOT_TOKEN`, `TELEGRAM_CHAT_ID`), email (`SMTP_*`, `ALERT_EMAIL_TO`), or both in `.env`.
Admins can check the setup with `POST /alerts/test`; `GET /alerts/channels` and `/alerts/history` show what is configured and sent.

## Deploy with Docker (HTTPS)
On a server with Docker, and a domain whose DNS points at it:
```bash
cp .env.example .env            # fill in DOMAIN, PUBLIC_URL, CORS_ORIGINS, INGEST_KEY (+ alerts)
docker compose up -d --build
docker compose exec api python -m app.create_admin yourname      # first admin account
```
Open `https://your-domain`. Caddy gets and renews the HTTPS certificate by itself. The API is not exposed directly:
the dashboard reaches it at `/api`, and agents use `https://your-domain/api`. Data lives in the `data` Docker volume,
so back it up (`docker run --rm -v cybersentinel-site_data:/d -v $PWD:/b alpine tar czf /b/backup.tgz -C /d .`).

## Install the agent on a server
Copy the `agent/` folder to the server you want to watch, then:
```bash
sudo bash agent/install.sh --url https://your-domain/api --key YOUR_INGEST_KEY
```
This sets it up as a systemd service that starts at boot and restarts if it crashes. Use `--log /var/log/secure` on
RHEL/CentOS. Check it with `systemctl status cybersentinel-agent`.

## Free public demo on Render (one service)
Render dashboard, **New > Web Service**, pick this repository, Language **Docker**, Dockerfile Path `./Dockerfile.allinone`,
Instance type **Free**, then add `ADMIN_USERNAME` and `ADMIN_PASSWORD` as environment variables. The container serves the
dashboard and the API on one address, in `DEMO_MODE`: sample events are created on every start, visitors sign in with the
read-only demo login shown on the sign-in page, and they can run simulated attacks. Free services sleep after 15 idle minutes
(about a minute to wake) and lose their data on restart. This is a demo, not production hosting. Creating it through
**New > Blueprint** (`render.yaml`) may ask for a payment card to verify your identity; the Web Service route may not.
## Screenshots

### 1. Security Operations Dashboard

Overview of processed events, high-risk events, open incidents, and AI reports.

![CyberSentinel Dashboard](dashboard.png)

### 2. Slow Attack Detection Through Event Correlation

Slow attack caught by correlation: no single event crossed the threshold.

![Slow Attack Correlation](slow-attack-correlation.png)

### 3. Incident Management

Security events grouped into incidents for investigation and response.

![CyberSentinel Incidents](incidents.png)
