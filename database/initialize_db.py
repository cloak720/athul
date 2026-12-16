"""
Database initialisation and first administrator setup.

Usage (from the project folder, with the virtual environment active):

    python -m database.initialize_db                 # create database, tables, rules
    python -m database.initialize_db --create-admin  # also create an administrator

The administrator is taken from SENTINEL_ADMIN_USERNAME / _EMAIL / _PASSWORD
/ _NAME if they are set, otherwise you are prompted (the password is typed
without echo). No password is ever written into the source code.
"""

from __future__ import annotations

import argparse
import getpass
import os
import re
import sys
from pathlib import Path

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from config import get_db_config  # noqa: E402
from database import connection as db  # noqa: E402

SCHEMA_PATH = Path(__file__).resolve().parent / "schema.sql"
REQUIRED_TABLES = [
    "users", "detection_rules", "login_activity", "security_alerts", "alert_events",
    "alert_investigations", "password_reset_tokens", "audit_logs",
]
_DB_NAME_PATTERN = re.compile(r"^[A-Za-z0-9_]{1,64}$")


def load_schema_statements(path: Path = SCHEMA_PATH) -> list[str]:
    """Split schema.sql into statements, dropping comments and the
    CREATE DATABASE / USE lines (the database name comes from DB_NAME)."""
    lines = []
    for line in path.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("--"):
            continue
        lines.append(line)
    statements = [s.strip() for s in "\n".join(lines).split(";") if s.strip()]
    return [
        s for s in statements
        if not re.match(r"^(CREATE\s+DATABASE|USE\s)", s, flags=re.IGNORECASE)
        and not re.match(r"^CHARACTER\s+SET", s, flags=re.IGNORECASE)
    ]


def create_database() -> None:
    name = get_db_config().name
    if not _DB_NAME_PATTERN.match(name):
        raise db.DatabaseError("DB_NAME may only contain letters, numbers and underscores.")
    conn = db.open_server_connection()
    try:
        cursor = conn.cursor()
        # Identifiers cannot be bound as parameters; the name is validated above.
        cursor.execute(
            f"CREATE DATABASE IF NOT EXISTS `{name}` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci"
        )
        cursor.close()
    except Exception as exc:  # mysql.connector.Error
        raise db.DatabaseError(db.describe_error(exc)) from exc
    finally:
        conn.close()


def create_tables() -> None:
    with db.get_connection() as conn:
        cursor = conn.cursor()
        try:
            for statement in load_schema_statements():
                cursor.execute(statement)
        except Exception as exc:
            raise db.DatabaseError(db.describe_error(exc)) from exc
        finally:
            cursor.close()


def seed_detection_rules() -> int:
    from modules.detection_engine import DEFAULT_RULES

    rows = [
        (r.rule_id, r.name, r.description, r.severity, r.threshold, r.window_seconds,
         r.secondary_threshold, int(r.enabled))
        for r in DEFAULT_RULES.values()
    ]
    # INSERT IGNORE keeps thresholds an administrator has already tuned.
    return db.execute_many(
        "INSERT IGNORE INTO detection_rules (rule_id, rule_name, description, severity, threshold, "
        "window_seconds, secondary_threshold, is_enabled) VALUES (%s, %s, %s, %s, %s, %s, %s, %s)",
        rows,
    )


def missing_tables() -> list[str]:
    rows = db.fetch_all(
        "SELECT table_name AS name FROM information_schema.tables WHERE table_schema = %s",
        (get_db_config().name,),
    )
    present = {r["name"].lower() for r in rows}
    return [t for t in REQUIRED_TABLES if t not in present]


def initialize(create_db: bool = True) -> None:
    """Create the database (if allowed), all tables and the default rules.
    Safe to run any number of times."""
    if create_db:
        create_database()
        db.reset_pool()
    create_tables()
    seed_detection_rules()


def ensure_schema() -> None:
    """Called by the app at start-up: build anything that is missing."""
    try:
        if missing_tables():
            create_tables()
        seed_detection_rules()
    except db.DatabaseError as exc:
        if "does not exist" in str(exc):
            initialize(create_db=True)
        else:
            raise


def _prompt_admin() -> dict:
    print("\nCreate the first SENTINEL administrator")
    print("-" * 40)
    username = input("Username: ").strip()
    full_name = input("Full name: ").strip()
    email = input("Email: ").strip()
    while True:
        password = getpass.getpass("Password: ")
        confirm = getpass.getpass("Confirm password: ")
        if password == confirm:
            break
        print("Passwords do not match, try again.")
    return {"username": username, "full_name": full_name, "email": email, "password": password}


def create_admin_from_env_or_prompt(interactive: bool = True) -> bool:
    from modules.authentication import create_user

    values = {
        "username": os.getenv("SENTINEL_ADMIN_USERNAME", "").strip(),
        "email": os.getenv("SENTINEL_ADMIN_EMAIL", "").strip(),
        "full_name": os.getenv("SENTINEL_ADMIN_NAME", "").strip() or "Sentinel Administrator",
        "password": os.getenv("SENTINEL_ADMIN_PASSWORD", ""),
    }
    if not (values["username"] and values["email"] and values["password"]):
        if not interactive:
            print("SENTINEL_ADMIN_* variables are not set; skipping administrator creation.")
            return False
        values = _prompt_admin()

    ok, message = create_user(
        values["username"], values["email"], values["full_name"], "ADMIN", values["password"]
    )
    print(("OK: " if ok else "Could not create administrator: ") + message)
    if ok and os.getenv("SENTINEL_ADMIN_PASSWORD"):
        print("Tip: remove SENTINEL_ADMIN_PASSWORD from your .env now that the account exists.")
    return ok


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Initialise the SENTINEL MySQL database.")
    parser.add_argument("--create-admin", action="store_true",
                        help="create an administrator account (from SENTINEL_ADMIN_* or a prompt)")
    parser.add_argument("--no-create-db", action="store_true",
                        help="do not run CREATE DATABASE (when the database already exists)")
    args = parser.parse_args(argv)

    cfg = get_db_config()
    print(f"Connecting to MySQL at {cfg.host}:{cfg.port} as '{cfg.user}' (database '{cfg.name}')...")
    try:
        initialize(create_db=not args.no_create_db)
        print("OK: database, tables and detection rules are ready.")

        from modules.authentication import admin_exists

        if args.create_admin:
            create_admin_from_env_or_prompt(interactive=sys.stdin.isatty())
        elif not admin_exists():
            if os.getenv("SENTINEL_ADMIN_USERNAME") and os.getenv("SENTINEL_ADMIN_PASSWORD"):
                create_admin_from_env_or_prompt(interactive=False)
            else:
                print("\nNo administrator exists yet. Run:")
                print("  python -m database.initialize_db --create-admin")
    except db.DatabaseError as exc:
        print(f"ERROR: {exc}")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
