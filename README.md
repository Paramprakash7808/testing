# Booking

A Django 6.1.4 project implementing user authentication flows with environment-driven production configuration, rotating file logs, security hardening, a health-check endpoint, and GitHub Actions CI.

## Features

- **Flexible Sign-In (`/login/`):** Authenticates by **username or case-insensitive email**, validates empty inputs (`400`), preserves the entered identifier on error, supports **Keep me signed in** session persistence (`set_expiry(None)` vs browser-close `0`), and guards against open redirects using `url_has_allowed_host_and_scheme`.
- **Registration (`/register/`):** Validates required fields, email format (`validate_email`), case-insensitive username/email uniqueness, password confirmation, and Django's password validators (including `UserAttributeSimilarityValidator`). Creates the account, signs the user in, and redirects to `/`.
- **Password Change (`/password/change/`):** Protected by `@login_required`; verifies the current password, blocks reusing the same password, enforces Django password validators, saves the new password, and keeps the session active via `update_session_auth_hash`.
- **Authenticated Home (`/`) & Logout (`/logout/`):** Protected landing page with a time-based greeting and a POST-only logout action (`GET /logout/` returns `405`).
- **Health Check (`/health/`):** Verifies database connectivity and returns JSON `200` (`{"status": "ok", "database": "ok"}`) or `503` (`{"status": "error", "database": "unavailable"}`).
- **Production Readiness:**
  - Zero-dependency `.env` loader (`load_dotenv`, `env_bool`, `env_list`) in `Booking/settings.py` (real OS environment variables always take precedence).
  - Rotating file logs (`logs/booking.log` and error-only `logs/errors.log`, 5 MB × 5 backups) plus console output; auth audit logs omit passwords.
  - Strict production defaults (`DJANGO_DEBUG=False` requires `DJANGO_SECRET_KEY`, enables SSL redirect, secure cookies, HSTS, and defaults email to SMTP).
  - Always-on hardening headers (`SECURE_CONTENT_TYPE_NOSNIFF`, `X_FRAME_OPTIONS = 'DENY'`, `REFERRER_POLICY = 'same-origin'`, `SESSION_COOKIE_HTTPONLY`).
  - Optional PostgreSQL configuration via environment variables (SQLite by default).
  - GitHub Actions workflow (`.github/workflows/ci.yml`) running `check`, `check --deploy --fail-level WARNING`, and `test`.

## Routes

| Path | Name | Methods | Auth Required | Purpose |
| --- | --- | --- | --- | --- |
| `/` | `home` | `GET` | Yes | Greeting page with Sign Out and Change Password links |
| `/login/` | `login` | `GET`, `POST` | No | Sign in with username or email |
| `/register/` | `register` | `GET`, `POST` | No | Create a new user account and sign in |
| `/password/change/` | `change_password` | `GET`, `POST` | Yes | Update password without ending the session |
| `/logout/` | `logout` | `POST` | No | End the current session and redirect to `/login/` |
| `/health/` | `health` | `GET` | No | JSON readiness check for app and database |
| `/admin/` | — | — | Staff | Django admin interface |

### JSON API (`/api/v1/`)

Session-cookie and CSRF-protected endpoints are defined in `bookapp/api_views.py` and documented in `openapi.yaml`. Call `GET /api/v1/auth/csrf/` first to receive the `csrftoken` cookie and send its value in the `X-CSRFToken` header on all `POST` requests.

| Path | Name | Methods | Auth | Purpose |
| --- | --- | --- | --- | --- |
| `/api/v1/health/` | `api_health` | `GET` | No | JSON readiness check (`200` / `503`) |
| `/api/v1/auth/csrf/` | `api_csrf` | `GET` | No | Issue `csrftoken` cookie and `csrfToken` JSON |
| `/api/v1/auth/login/` | `api_login` | `POST` | CSRF | Sign in with `identifier`, `password`, optional `remember_me` (`bool`) |
| `/api/v1/auth/register/` | `api_register` | `POST` | CSRF | Register and start a session (`201`, or `409` on duplicate) |
| `/api/v1/auth/me/` | `api_me` | `GET` | Session | Current user profile (`401` when unauthenticated) |
| `/api/v1/auth/password/change/` | `api_password_change` | `POST` | Session + CSRF | Update password while keeping the session active |
| `/api/v1/auth/logout/` | `api_logout` | `POST` | CSRF | Clear the active session (`405` on `GET`) |

## Project Structure

```text
Booking/
├── .github/workflows/ci.yml   # GitHub Actions PR & push checks
├── Booking/
│   ├── asgi.py
│   ├── settings.py            # Env loading, security, DB, logging config
│   ├── urls.py                # Root URL routing
│   └── wsgi.py
├── bookapp/
│   ├── templates/bookapp/
│   │   ├── change_password.html
│   │   ├── home.html
│   │   ├── login.html
│   │   └── register.html
│   ├── api_views.py           # /api/v1/ JSON auth & CSRF endpoints
│   ├── tests.py               # Login, auth, API, and production tests (32)
│   ├── urls.py                # App & API routes
│   └── views.py               # HTML views, shared auth helpers, audit logging, /health/
├── logs/.gitkeep              # Keeps logs/ directory; *.log* files are gitignored
├── .env.example               # Template for environment variables
├── .gitignore
├── manage.py
├── openapi.yaml               # OpenAPI 3.1 contract for /api/v1/ endpoints
├── Procfile                   # WSGI start command (gunicorn)
└── requirements.txt
```

## Local Setup

1. **Create and activate a virtual environment** (Python 3.13):
   ```powershell
   python -m venv .venv
   .venv\Scripts\Activate.ps1
   ```
   *(If you already use the sibling `..\gitenv` environment, run commands with `..\gitenv\Scripts\python.exe`.)*

2. **Install dependencies:**
   ```powershell
   pip install -r requirements.txt
   ```

3. **Create `.env` from the template** (never commit `.env`):
   ```powershell
   Copy-Item .env.example .env
   ```
   For local HTTP development, set `DJANGO_DEBUG=True` and `DJANGO_ALLOWED_HOSTS=localhost,127.0.0.1` in `.env`.

4. **Apply migrations and start the server:**
   ```powershell
   python manage.py migrate
   python manage.py runserver
   ```

   Open `http://127.0.0.1:8000/login/` (or `/register/` to create an account).

## Environment Variables

Defined in `.env.example` and read in `Booking/settings.py`:

| Variable | Default | Notes |
| --- | --- | --- |
| `DJANGO_DEBUG` | `False` | Set `True` only in local development |
| `DJANGO_SECRET_KEY` | *(dev fallback only if `DEBUG=True`)* | Required (50+ random chars) when `DJANGO_DEBUG=False` |
| `DJANGO_ALLOWED_HOSTS` | `localhost,127.0.0.1` in dev; `[]` in prod | Comma-separated hostnames |
| `DJANGO_CSRF_TRUSTED_ORIGINS` | `[]` | Comma-separated origins (e.g. `https://your-domain.example`) |
| `DJANGO_LOG_LEVEL` | `INFO` | Standard Python log level |
| `DJANGO_LOG_DIR` | `logs` | Directory for `booking.log` and `errors.log` |
| `DJANGO_STATIC_ROOT` | `staticfiles` | Target directory for `collectstatic` |
| `DJANGO_EMAIL_BACKEND` | `console` in dev; `smtp` in prod | Dotted Django email backend path |
| `DJANGO_SECURE_SSL_REDIRECT` | `True` (when `DEBUG=False`) | Redirect HTTP to HTTPS |
| `DJANGO_SESSION_COOKIE_SECURE` | `True` (when `DEBUG=False`) | Send session cookie over HTTPS only |
| `DJANGO_CSRF_COOKIE_SECURE` | `True` (when `DEBUG=False`) | Send CSRF cookie over HTTPS only |
| `DJANGO_SECURE_HSTS_SECONDS` | `31536000` (when `DEBUG=False`) | HSTS max-age in seconds |
| `DJANGO_DB_ENGINE` | `django.db.backends.sqlite3` | Set to `django.db.backends.postgresql` for Postgres |
| `DJANGO_DB_NAME` | `db.sqlite3` | Database name or SQLite file path |
| `DJANGO_DB_USER` | `""` | Used for non-SQLite engines |
| `DJANGO_DB_PASSWORD` | `""` | Used for non-SQLite engines |
| `DJANGO_DB_HOST` | `localhost` | Used for non-SQLite engines |
| `DJANGO_DB_PORT` | `5432` | Used for non-SQLite engines |
| `DJANGO_DB_CONN_MAX_AGE` | `60` | Persistent DB connection lifetime (seconds) |

## Logging

- `logs/booking.log` — application and Django logs at `DJANGO_LOG_LEVEL` (rotates at 5 MB, 5 backups).
- `logs/errors.log` — `ERROR` and above only (rotates at 5 MB, 5 backups).
- Console handler — outputs formatted logs to stdout/stderr for containers and PaaS log drains.
- Log files (`logs/*.log*`) are ignored by Git; `logs/.gitkeep` preserves the directory.

## Testing & Verification

```powershell
python manage.py check
python manage.py test -v 2
```

To verify Django's production deployment checks locally:

```powershell
$env:DJANGO_DEBUG='False'
$env:DJANGO_SECRET_KEY='replace-with-a-50-plus-character-random-secret-key-123456'
$env:DJANGO_ALLOWED_HOSTS='example.com'
python manage.py check --deploy --fail-level WARNING
```

The test suite (`bookapp/tests.py`) includes 32 tests across:
- `LoginFlowTests` (10): form rendering, username/email login, validation, inactive users, remember-me expiry, safe `next` redirect, auth guards, POST-only logout.
- `AuthenticationFlowTests` (10): registration, email normalization, duplicate username/email checks, password validators, protected password change, session preservation.
- `ProductionReadinessTests` (3): `/health/` OK & DB failure (`503`), rotating log handler configuration without password leakage, `.env` / bool / list parsing.
- `ApiAuthenticationTests` (9): CSRF issuance & enforcement, `/api/v1/health/`, JSON login (username/email/remember-me/malformed/401), `/api/v1/auth/me/`, register (`201`/`409`/`400`), password change, and POST-only logout.

## Deployment Notes

- Collect static assets before serving: `python manage.py collectstatic --noinput`
- Run database migrations on release: `python manage.py migrate --noinput`
- `Procfile` uses Gunicorn (`web: gunicorn Booking.wsgi:application --log-file -`) for Linux/macOS hosts. Uncomment `gunicorn` (or `waitress` on Windows) and `psycopg[binary]` (for PostgreSQL) in `requirements.txt` as needed for your target environment.

## Git Workflow

Branches follow **`feature/*` → `develop` → `master`** via GitHub Pull Requests:

1. Create a branch from `develop`: `git switch -c feature/<name>`
2. Commit and push only source/config files (`.env`, `logs/*.log*`, `__pycache__/`, and `*.sqlite3` are gitignored).
3. Open a PR into `develop` (`.github/workflows/ci.yml` runs automatically on PRs targeting `develop` and `master`).
4. After merging and verifying in `develop`, open a PR from `develop` into `master`.
