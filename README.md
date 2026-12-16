# SENTINEL — Login Activity & Intrusion Detection System

**Authentication Monitoring & Intrusion Detection**

Sentinel is a Python security monitoring application that records every sign-in attempt, analyses the authentication log with a rule-based detection engine, and raises alerts for brute-force attacks, password spraying, credential compromise and other suspicious login patterns. Analysts investigate and close alerts from a SOC-style dashboard built in Streamlit, and MySQL 8 stores everything.

> Sentinel is an **application-level** authentication monitor built as an academic project. It is not a network IDS or an enterprise SIEM. It only sees attempts that reach its own login form, plus simulated activity that is clearly labelled.

---

## Contents

1. [Features](#features)
2. [Technology stack](#technology-stack)
3. [Project structure](#project-structure)
4. [Installation (Windows 11)](#installation-windows-11)
5. [Running the application](#running-the-application)
6. [Demonstration walkthrough](#demonstration-walkthrough)
7. [Intrusion detection engine](#intrusion-detection-engine)
8. [Database design](#database-design)
9. [Password recovery and email](#password-recovery-and-email)
10. [Testing](#testing)
11. [Troubleshooting](#troubleshooting)
12. [Security notes](#security-notes)
13. [Limitations](#limitations)

---

## Features

| Area | What it does |
|---|---|
| **Authentication** | bcrypt password hashing, administrator and security analyst roles, session idle timeout, sign out, accounts re-checked on every page load (disabling a user ends their session) |
| **Login monitoring** | Every attempt on the Sentinel login form is stored with username, IP, timestamp, status, failure reason (invalid username, invalid password, account disabled), user agent, risk level and detection status |
| **Detection engine** | Five configurable rules run automatically after each new event. Manual full re-analysis is also available. Duplicate alerts are suppressed and a continuing attack updates its open alert. |
| **Dashboard** | Six live statistics cards, six Plotly charts and a filterable recent-activity table |
| **Security alerts** | Filter by severity, status, IP or username. The investigation view shows rule, evidence, related events, a status workflow (New, Investigating, Resolved, False Positive), notes and who changed what. |
| **IP analysis** | Per-IP totals, success and failure counts, usernames tried, alerts and a behaviour-based assessment, with a drill-down for each IP |
| **Reports** | Date-range reports covering activity, failed logins, brute-force, alerts, targeted accounts and active IPs, plus CSV export of logs, alerts and statistics |
| **Administration** | User management, detection rule thresholds, demo data generation and clean-up, audit log viewer |
| **Simulation lab** | Admin-only generator for successful logins, failed logins, repeated failures and full attack scenarios. Everything is stored as `is_simulated = 1` and shown as **SIMULATED**. |
| **Account recovery** | "Forgot Password?" flow with single-use, 15-minute, hashed reset tokens. Links go by SMTP email, or are shown on screen in development only. Users can also change their password from their profile. |
| **Audit trail** | Sign-ins, sign-outs, user changes, rule changes, alert updates, password resets and simulations are all written to `audit_logs` |

## Technology stack

- **Frontend:** Streamlit with custom CSS (dark SOC theme) and Plotly charts
- **Backend:** Python 3.10+, pandas, a modular architecture (business logic is kept apart from the UI)
- **Database:** MySQL 8 through `mysql-connector-python`, with a connection pool and parameterised queries throughout
- **Security:** bcrypt, environment-based configuration (`python-dotenv`), role-based access control
- **Tests:** pytest (unit tests with mocked database access, plus optional MySQL integration tests)

## Project structure

```
sentinel/
├── app.py                      # Streamlit entry point: navigation, sidebar, auth gate
├── config.py                   # Settings from environment variables / .env
├── requirements.txt
├── .env.example                # Template for your local .env (never commit .env)
├── docker-compose.yml          # Optional MySQL 8 container
├── pytest.ini
├── .streamlit/config.toml      # Dark theme
├── assets/                     # Logo and wordmark (SVG)
├── database/
│   ├── connection.py           # Connection pool, query helpers, friendly errors
│   ├── schema.sql              # Full MySQL schema
│   └── initialize_db.py        # Creates DB, tables, default rules, first admin
├── modules/                    # Business logic (no Streamlit code)
│   ├── authentication.py       # Hashing, sign-in, users, password reset
│   ├── login_monitor.py        # Recording and querying login events
│   ├── detection_engine.py     # Detection rules, de-duplication, persistence
│   ├── alert_manager.py        # Alert queries, status workflow, rule settings
│   ├── ip_analysis.py          # Per-IP behaviour
│   ├── reports.py              # Aggregations and exports
│   ├── notifications.py        # SMTP email
│   └── audit.py                # Audit trail
├── pages/                      # Streamlit views (one render() per page)
│   ├── auth.py                 # Sign in, forgot password, reset password
│   ├── dashboard.py
│   ├── login_activity.py       # Event log + simulation lab
│   ├── security_alerts.py
│   ├── ip_analysis.py
│   ├── reports.py
│   ├── user_management.py      # Administration
│   ├── profile.py              # Change password
│   └── components.py           # Shared UI pieces
├── utils/
│   ├── helpers.py              # Validation, formatting
│   ├── styling.py              # CSS, cards, badges, chart theme
│   ├── session.py              # Session state, client IP, role checks
│   └── sample_data.py          # Demo dataset and simulations
└── tests/
    ├── test_authentication.py
    ├── test_detection_engine.py
    ├── test_alert_manager.py
    └── test_database.py        # includes optional MySQL integration tests
```

---

## Installation (Windows 11)

All commands are for **Windows PowerShell**, run from the project folder (for example in the VS Code terminal: *Terminal → New Terminal*).

### 1. Install Python 3.10 or newer

1. Download Python from <https://www.python.org/downloads/windows/>.
2. Run the installer and **tick "Add python.exe to PATH"**.
3. Check it in a new terminal:

```powershell
python --version
```

### 2. Install MySQL 8

Choose **one** of the two options.

#### Option A: MySQL Installer (recommended)

1. Download **MySQL Installer for Windows** from <https://dev.mysql.com/downloads/installer/>.
2. Choose **Server only** (or *Custom*: MySQL Server 8.x plus MySQL Workbench).
3. Keep the defaults: *Development Computer*, port **3306**, *Strong Password Encryption*.
4. Set a **root password** and remember it.
5. Keep "Configure MySQL Server as a Windows Service" ticked so it starts automatically.
6. Check that the service is running:

```powershell
Get-Service MySQL*
```

#### Option B: Docker Desktop

If you already use Docker Desktop, fill in `.env` first (step 5) and then run:

```powershell
docker compose up -d
```

This creates a MySQL 8 container with the database and the application user from your `.env`. Skip step 3 if you use this option.

### 3. Create a dedicated MySQL user (Option A only)

Open **MySQL Workbench** (or the *MySQL 8.0 Command Line Client*), connect as `root`, and run the following. Choose your own password.

```sql
CREATE DATABASE IF NOT EXISTS sentinel_db CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
CREATE USER IF NOT EXISTS 'sentinel_app'@'localhost' IDENTIFIED BY 'Choose-A-Strong-Password1!';
GRANT ALL PRIVILEGES ON sentinel_db.* TO 'sentinel_app'@'localhost';
FLUSH PRIVILEGES;
```

> You can use `root` in `.env` for a quick local demo, but a dedicated user that can only reach `sentinel_db` is safer.

### 4. Get the code and create a virtual environment

```powershell
git clone <your-repository-url> sentinel
cd sentinel
python -m venv .venv
.\.venv\Scripts\Activate.ps1
```

If PowerShell says *running scripts is disabled on this system*, allow local scripts once and activate again:

```powershell
Set-ExecutionPolicy -Scope CurrentUser RemoteSigned
```

Your prompt now starts with `(.venv)`. Install the dependencies:

```powershell
python -m pip install --upgrade pip
pip install -r requirements.txt
```

### 5. Configure credentials

```powershell
Copy-Item .env.example .env
code .env
```

Set at least `DB_HOST`, `DB_PORT`, `DB_USER`, `DB_PASSWORD` and `DB_NAME` to match step 2 and step 3. `.env` is listed in `.gitignore`, so it is never committed.

### 6. Initialise the database

```powershell
python -m database.initialize_db
```

This creates `sentinel_db` (if it does not exist yet), all tables, indexes and foreign keys, and the five default detection rules. It is safe to run again at any time. The app also creates missing tables automatically when it starts.

### 7. Create the first administrator

No administrator password is stored anywhere in the code. Create the account yourself:

```powershell
python -m database.initialize_db --create-admin
```

You will be asked for a username, full name, email and password (typed without echo). The password must have at least 8 characters with upper- and lowercase letters, a number and a special character.

*Non-interactive alternative:* set `SENTINEL_ADMIN_USERNAME`, `SENTINEL_ADMIN_EMAIL`, `SENTINEL_ADMIN_NAME` and `SENTINEL_ADMIN_PASSWORD` in `.env`, run the same command, then **delete the password line from `.env`**.

Analyst accounts are created later from **Administration → User management**.

## Running the application

```powershell
.\.venv\Scripts\Activate.ps1
streamlit run app.py
```

The browser opens at <http://localhost:8501>. Sign in with the administrator account from step 7.

---

## Demonstration walkthrough

A suggested flow for a presentation:

1. **Sign in** as the administrator. Your own sign-in already appears under *Login Activity* as a **LIVE** event.
2. **Dashboard → Demonstration data → Generate Demo Data.** This loads one week of office-hours activity for ten users, plus one instance of each attack scenario placed at night. Detection runs over the whole dataset.
3. The **Dashboard** now shows statistics, charts and five alerts (one per rule). An orange banner points out that the view includes simulated data, and the sidebar toggle hides it.
4. **Security Alerts.** Open the brute-force alert, look at the related events, move it to *Investigating* with a note, then *Resolve* it. The investigation history records who did what.
5. **IP Analysis.** Select `203.0.113.45` to see the attacker's usernames, alerts and timeline.
6. **Login Activity → Simulation lab.** Run a scenario live (for example *One IP targeting many usernames*) and watch the new alert appear right away.
7. **Live detection without simulation.** Sign out and type a wrong password 5 times within 2 minutes, then sign in correctly. Sentinel raises a real brute-force alert **and** a "successful login after failed attempts" alert for your own IP address.
8. **Reports.** Pick a date range and export logs, alerts and statistics as CSV.
9. **Forgot Password?** on the login page shows the reset flow (see below).
10. **Administration → Demonstration data → Clear Demo Data** removes every simulated event and its alerts. Users, rule settings and real activity are kept.

| Demo scenario | Pattern | Rule it triggers |
|---|---|---|
| Normal activity | 10 users, office hours, the odd single typo | none |
| A few failed attempts | 2 typos then success (`jthomas`) | none (below threshold) |
| Brute force | 9 failures in ~2 min from `203.0.113.45` | **BF-001** |
| Success after failures | 4 failures then success on `pnair` from `198.51.100.23` | **SS-002** |
| Password spraying | 7 usernames from `192.0.2.77`, one every 40 s | **MA-003** |
| Distributed attack | 6 failures on `finance01` from 4 IPs | **DF-005** |
| High frequency | 12 attempts in 4 min on `svc.reporting` | **HF-004** |

Simulated attacker addresses come from the RFC 5737 documentation ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`), which are reserved for examples and never belong to real hosts.

---

## Intrusion detection engine

`modules/detection_engine.py` works in two layers.

**1. Pure analysis.** `analyze_events(events, rules)` turns a list of authentication events into *findings*. Each rule groups events (by IP or by account) and slides a time window over them in time order. Windows that meet the rule's condition are merged when they overlap, so one continuous attack produces **one** finding rather than one per event. This layer never touches the database, which keeps every rule unit-testable.

**2. Persistence with de-duplication.** `persist_findings()` turns findings into alerts:

- Every finding has a **dedup key**, the rule plus the entity (for example `BF-001|ip=203.0.113.45`).
- If all of its events already belong to an alert with that key, it is a **duplicate and is skipped**. This happens on every re-analysis.
- If an **open** alert (New or Investigating) with that key has activity within the rule's window, the new events are **merged** into it: the event count, window and usernames are updated.
- Otherwise a **new alert** is created. This includes new activity after an earlier alert for the same pattern was resolved, in which case only the new events are attached.
- Contributing events are linked through `alert_events`, marked `FLAGGED`, and their risk level is raised to the alert severity.

**When it runs**

- **Automatically.** After every recorded login attempt, it analyses the recent window (`DETECTION_LOOKBACK_MINUTES`, padded by the longest rule window).
- **Manually.** *Security Alerts → Re-run detection* re-analyses every stored event.
- A process-wide lock stops two simultaneous runs from opening the same alert twice.

**Rules and default thresholds** (editable under *Administration → Detection rules*):

| Rule ID | Name | Condition (default) | Severity |
|---|---|---|---|
| **BF-001** | Brute Force Detection | ≥ **5 failed** logins from **one IP** within **2 minutes** | HIGH |
| **SS-002** | Suspicious Successful Login | ≥ **3 failed** logins on one account followed by a **success** within **5 minutes** | HIGH |
| **MA-003** | Multiple Accounts Targeted | one IP tries ≥ **5 distinct usernames** within **5 minutes** (enumeration or password spraying) | HIGH |
| **HF-004** | Unusual Login Frequency | ≥ **10 attempts** on one account within **5 minutes** | MEDIUM |
| **DF-005** | Repeated Failures Across Multiple IPs | ≥ **5 failed** logins on one account from ≥ **3 distinct IPs** within **10 minutes** | MEDIUM |

Each alert stores the rule ID, title, severity, source IP, affected usernames, description, event count, first and last event time, detection time, status, last updater and links to every contributing event.

When an event is stored it also gets a quick **risk estimate** (LOW, MEDIUM or HIGH) based on recent failures from the same IP or against the same account. The engine raises it later if the event becomes part of an alert.

---

## Database design

Database **`sentinel_db`** (InnoDB, utf8mb4). The full DDL is in [`database/schema.sql`](database/schema.sql).

| Table | Purpose | Key relationships |
|---|---|---|
| `users` | Sentinel accounts: username, email, full name, **bcrypt hash**, role (`ADMIN`/`ANALYST`), active flag, timestamps | `created_by` → `users` |
| `detection_rules` | Rule ID, name, severity, threshold, window, secondary threshold, enabled flag | `updated_by` → `users` |
| `login_activity` | One row per authentication attempt: username as typed, IP, millisecond timestamp, status, event type, failure reason, user agent, risk level, detection status, `is_simulated` | `user_id` → `users` (NULL for unknown usernames) |
| `security_alerts` | Alerts with severity, status, source IP, usernames, description, event window, dedup key, `involves_simulated` | `rule_id` → `detection_rules`, `last_updated_by` → `users` |
| `alert_events` | Many-to-many link between alerts and the events that caused them | → `security_alerts`, → `login_activity` (cascade) |
| `alert_investigations` | Status changes and notes with analyst and time | → `security_alerts` (cascade), → `users` |
| `password_reset_tokens` | **SHA-256 hash** of each reset token, expiry, used time, requesting IP | → `users` (cascade) |
| `audit_logs` | Who did what, when, from where | → `users` |

Indexes cover the common query paths: `(ip_address, event_time)`, `(username, event_time)`, `(status, event_time)`, `event_time`, `(dedup_key, status)`, alert status, severity and detection time. Usernames and emails are unique.

---

## Password recovery and email

1. **Forgot Password?** on the login page asks for the registered email address.
2. If an **active** account has that email, Sentinel creates a random 256-bit token (`secrets.token_urlsafe(32)`) and stores **only its SHA-256 hash**, valid for **15 minutes** (`RESET_TOKEN_MINUTES`). Older unused tokens for that user are invalidated. The reply is the same whether or not the account exists, which prevents email enumeration. Requests are limited to 3 per account per window.
3. The link `APP_BASE_URL/?reset_token=...` is delivered:
   - **by email** when `SMTP_HOST` and `SMTP_FROM` are set, or
   - **on screen in a box labelled "DEVELOPMENT / DEMONSTRATION MODE"** when SMTP is not configured, `APP_ENV` is not `production` and `SHOW_DEV_RESET_LINK=true`. With `APP_ENV=production` a token is **never** displayed.
4. The reset page checks the token (invalid, expired and already-used tokens each get a clear message). It then requires a new password plus confirmation that meet the strength policy, and marks the token used inside a locked transaction so it cannot be replayed.
5. The user is signed out and must sign in with the new password. Requests, rejections and completions are written to `audit_logs`.

Signed-in users can change their password under **My Profile**. They must enter the current password, and they are signed out afterwards. Existing passwords are never shown or recoverable, because only hashes are stored.

**SMTP example (Gmail):** turn on 2-step verification, create an *App Password*, then set in `.env`:

```
SMTP_HOST=smtp.gmail.com
SMTP_PORT=587
SMTP_USE_TLS=true
SMTP_USERNAME=your.address@gmail.com
SMTP_PASSWORD=your-16-character-app-password
SMTP_FROM=your.address@gmail.com
```

---

## Testing

Unit tests need no database. They use mocked database calls and test the detection rules directly:

```powershell
pytest -v
```

They cover password hashing and verification, password policy, successful sign-in, logging of failed sign-ins (invalid password, unknown user, disabled account), reset-token states, brute-force detection, suspicious successful login, multiple-account targeting, unusual frequency, distributed failures, configurable thresholds, duplicate alert prevention, merging of continuing attacks, alert status updates and notes, and schema integrity. One test checks that the demo dataset triggers **each rule exactly once** across several random seeds.

### Integration tests against MySQL

These create a throw-away database, run the real flow and drop it again. They cover sign-in, brute-force and suspicious-success alerts, re-analysis without duplicates, alert resolution, the full password reset flow, and demo data load and clear. They use the credentials in your `.env`, and the MySQL user needs permission to create and drop that database (root works for a local test).

```powershell
$env:SENTINEL_INTEGRATION_DB = "sentinel_test"
pytest -m integration -v
Remove-Item Env:SENTINEL_INTEGRATION_DB
```

---

## Troubleshooting

| Message / symptom | Fix |
|---|---|
| `Database credentials are not configured` | `.env` is missing or `DB_USER` is empty. Run `Copy-Item .env.example .env` and fill it in. |
| `Cannot reach MySQL at localhost:3306` (error 2003) | MySQL is not running or the port is wrong. Run `Get-Service MySQL*` and start it with `Start-Service MySQL80` (from an administrator PowerShell). Check `DB_PORT`; some installs use 3307. For Docker, run `docker compose ps`. |
| `MySQL rejected the login` (error 1045) | Wrong `DB_USER` or `DB_PASSWORD`. Test them in MySQL Workbench. |
| `Database 'sentinel_db' does not exist` (error 1049) | Run `python -m database.initialize_db`. |
| `User has no access to database` (error 1044) | Run the `GRANT` statement from installation step 3. |
| `Authentication plugin 'caching_sha2_password' is not supported` | Upgrade the driver: `pip install --upgrade mysql-connector-python`. |
| `Activate.ps1 cannot be loaded because running scripts is disabled` | `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned` |
| `streamlit : The term 'streamlit' is not recognized` | Activate the virtual environment first (`.\.venv\Scripts\Activate.ps1`), or use `python -m streamlit run app.py`. |
| `ModuleNotFoundError` | Run commands from the project folder with the venv active, then `pip install -r requirements.txt`. |
| Login page says no administrator exists | Run `python -m database.initialize_db --create-admin`. |
| Reset link opens the wrong address | Set `APP_BASE_URL` to the address you use (for example `http://localhost:8501`). |
| Port 8501 in use | `streamlit run app.py --server.port 8502` and update `APP_BASE_URL`. |

---

## Security notes

- Passwords are hashed with **bcrypt** (cost 12). Reset tokens are stored as **SHA-256 hashes**. No plain-text secret is stored.
- All SQL uses **bound parameters** (`%s`). Dynamic parts are limited to fixed column names and generated placeholder lists.
- Credentials come from **environment variables** only. `.env` is git-ignored.
- **Role checks** run on every page load against the database, so a disabled account or a role change applies at once.
- Sign-in errors are generic ("Invalid username or password"). Unknown usernames take the same bcrypt time as real ones, so response time does not reveal which accounts exist.
- All user-supplied text shown in custom HTML is escaped. Tables render through Streamlit's safe components.
- Simulated data is always flagged and can be excluded from every view and export.
- Sentinel is purely defensive. It generates no network traffic toward other hosts, and the simulator only writes rows into its own database.

## Limitations

- **Scope:** Sentinel monitors its *own* login form. It does not ingest logs from other systems (Windows Event Log, SSH, web servers), although `login_monitor.record_events()` could be fed from such a source.
- **Client IP:** Streamlit reports the address of the direct peer. Locally this is `127.0.0.1`/`::1`. Behind a reverse proxy, set `TRUST_PROXY_HEADERS=true` only if the proxy sets `X-Forwarded-For` reliably.
- **No geolocation or threat intelligence:** IP assessments ("Active alert", "Needs review", "Normal") are based only on behaviour Sentinel observed. Sentinel never calls an address malicious just because a login failed.
- **Rule-based detection:** thresholds are fixed per rule (configurable, but not adaptive or machine-learned). A slow attack that stays under every threshold is not detected.
- **No automatic blocking:** Sentinel alerts and supports investigation. It does not lock accounts or block IPs.
- **Single-node:** the detection lock and connection pool work per process, which suits a single Streamlit server, the intended deployment for this project.
- **Timestamps** use the application server's local time.
