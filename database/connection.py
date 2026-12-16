"""
MySQL connection handling.

A single connection pool is created lazily per process and shared by every
module. All helpers take a query string with `%s` placeholders and a separate
parameter tuple, so values are always bound by the driver and never pasted
into SQL text.
"""

from __future__ import annotations

import logging
import threading
from contextlib import contextmanager
from typing import Any, Iterable, Iterator, Sequence

import mysql.connector
from mysql.connector import errorcode, pooling

from config import get_db_config

logger = logging.getLogger(__name__)

_pool: pooling.MySQLConnectionPool | None = None
_pool_lock = threading.Lock()


class DatabaseError(Exception):
    """Raised for any database failure, with a message safe to show in the UI."""


def describe_error(exc: Exception) -> str:
    """Turn a driver exception into an actionable, human readable message."""
    cfg = get_db_config()
    errno = getattr(exc, "errno", None)
    if errno == errorcode.ER_ACCESS_DENIED_ERROR:
        return (
            f"MySQL rejected the login for user '{cfg.user}'. "
            "Check DB_USER and DB_PASSWORD in your .env file."
        )
    if errno == errorcode.ER_BAD_DB_ERROR:
        return (
            f"Database '{cfg.name}' does not exist yet. "
            "Run: python -m database.initialize_db"
        )
    if errno == errorcode.ER_DBACCESS_DENIED_ERROR:
        return (
            f"User '{cfg.user}' has no access to database '{cfg.name}'. "
            "Grant privileges as shown in the README."
        )
    if errno in (2003, 2005, 2013):
        return (
            f"Cannot reach MySQL at {cfg.host}:{cfg.port}. "
            "Make sure the MySQL service is running and DB_HOST/DB_PORT are correct."
        )
    if errno == errorcode.ER_NO_SUCH_TABLE:
        return "A required table is missing. Run: python -m database.initialize_db"
    return f"Database error: {exc}"


def connection_kwargs(include_database: bool = True) -> dict[str, Any]:
    cfg = get_db_config()
    if not cfg.user:
        raise DatabaseError(
            "Database credentials are not configured. Copy .env.example to .env "
            "and fill in DB_USER and DB_PASSWORD."
        )
    kwargs: dict[str, Any] = {
        "host": cfg.host,
        "port": cfg.port,
        "user": cfg.user,
        "password": cfg.password,
        "connection_timeout": cfg.connect_timeout,
        "autocommit": True,
        "charset": "utf8mb4",
        "collation": "utf8mb4_unicode_ci",
        "use_pure": True,
    }
    if include_database:
        kwargs["database"] = cfg.name
    return kwargs


def get_pool() -> pooling.MySQLConnectionPool:
    global _pool
    if _pool is None:
        with _pool_lock:
            if _pool is None:
                cfg = get_db_config()
                try:
                    _pool = pooling.MySQLConnectionPool(
                        pool_name="sentinel_pool",
                        pool_size=cfg.pool_size,
                        pool_reset_session=True,
                        **connection_kwargs(),
                    )
                except mysql.connector.Error as exc:
                    logger.error("Could not create MySQL pool: %s", exc)
                    raise DatabaseError(describe_error(exc)) from exc
    return _pool


def reset_pool() -> None:
    """Forget the current pool so the next call builds a fresh one."""
    global _pool
    with _pool_lock:
        _pool = None


def open_server_connection():
    """Plain connection without a default database (used to CREATE DATABASE)."""
    try:
        return mysql.connector.connect(**connection_kwargs(include_database=False))
    except mysql.connector.Error as exc:
        raise DatabaseError(describe_error(exc)) from exc


@contextmanager
def get_connection() -> Iterator[Any]:
    try:
        conn = get_pool().get_connection()
    except pooling.PoolError as exc:
        raise DatabaseError("All database connections are busy. Please retry.") from exc
    except mysql.connector.Error as exc:
        raise DatabaseError(describe_error(exc)) from exc
    try:
        yield conn
    finally:
        try:
            conn.close()  # returns the connection to the pool
        except mysql.connector.Error:
            logger.warning("Failed to return connection to pool", exc_info=True)


@contextmanager
def transaction() -> Iterator[Any]:
    """Yield a dictionary cursor inside an explicit transaction."""
    with get_connection() as conn:
        cursor = conn.cursor(dictionary=True)
        try:
            conn.start_transaction()
            yield cursor
            conn.commit()
        except mysql.connector.Error as exc:
            conn.rollback()
            raise DatabaseError(describe_error(exc)) from exc
        except Exception:
            conn.rollback()
            raise
        finally:
            cursor.close()


def fetch_all(query: str, params: Sequence[Any] | None = None) -> list[dict[str, Any]]:
    with get_connection() as conn:
        cursor = conn.cursor(dictionary=True)
        try:
            cursor.execute(query, tuple(params or ()))
            return list(cursor.fetchall())
        except mysql.connector.Error as exc:
            raise DatabaseError(describe_error(exc)) from exc
        finally:
            cursor.close()


def fetch_one(query: str, params: Sequence[Any] | None = None) -> dict[str, Any] | None:
    rows = fetch_all(query, params)
    return rows[0] if rows else None


def fetch_value(query: str, params: Sequence[Any] | None = None, default: Any = None) -> Any:
    row = fetch_one(query, params)
    if not row:
        return default
    value = next(iter(row.values()))
    return default if value is None else value


def execute(query: str, params: Sequence[Any] | None = None) -> int:
    """Run an INSERT/UPDATE/DELETE. Returns lastrowid for inserts, else rowcount."""
    with get_connection() as conn:
        cursor = conn.cursor()
        try:
            cursor.execute(query, tuple(params or ()))
            return cursor.lastrowid or cursor.rowcount
        except mysql.connector.Error as exc:
            raise DatabaseError(describe_error(exc)) from exc
        finally:
            cursor.close()


def execute_many(query: str, rows: Iterable[Sequence[Any]]) -> int:
    rows = [tuple(r) for r in rows]
    if not rows:
        return 0
    with get_connection() as conn:
        cursor = conn.cursor()
        try:
            conn.start_transaction()
            cursor.executemany(query, rows)
            conn.commit()
            return cursor.rowcount
        except mysql.connector.Error as exc:
            conn.rollback()
            raise DatabaseError(describe_error(exc)) from exc
        finally:
            cursor.close()


def placeholders(count: int) -> str:
    """Return '%s, %s, ...' for IN (...) clauses. Only placeholders are
    generated here; the values themselves are still bound by the driver."""
    if count < 1:
        raise ValueError("placeholders() needs at least one value")
    return ", ".join(["%s"] * count)


def check_connection() -> tuple[bool, str]:
    try:
        fetch_value("SELECT 1")
        return True, "Connected"
    except DatabaseError as exc:
        return False, str(exc)
