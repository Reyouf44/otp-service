"""SQLite storage. A new connection per operation keeps threads independent."""

from __future__ import annotations

import sqlite3
from contextlib import contextmanager
from typing import Iterator

SCHEMA = """
CREATE TABLE IF NOT EXISTS otp_requests (
    id          TEXT PRIMARY KEY,
    phone       TEXT    NOT NULL,
    code_hash   TEXT    NOT NULL,
    created_at  REAL    NOT NULL,
    expires_at  REAL    NOT NULL,
    attempts    INTEGER NOT NULL DEFAULT 0,
    status      TEXT    NOT NULL DEFAULT 'pending'
                CHECK (status IN ('pending', 'verified', 'locked', 'superseded')),
    client_ip   TEXT
);
"""

INDEXES = """
CREATE INDEX IF NOT EXISTS idx_otp_phone_created ON otp_requests (phone, created_at);
CREATE INDEX IF NOT EXISTS idx_otp_ip_created ON otp_requests (client_ip, created_at);
CREATE INDEX IF NOT EXISTS idx_otp_created ON otp_requests (created_at);
"""


def connect(db_path: str) -> sqlite3.Connection:
    # isolation_level=None: we issue BEGIN IMMEDIATE ourselves.
    conn = sqlite3.connect(db_path, isolation_level=None, timeout=10)
    conn.row_factory = sqlite3.Row
    return conn


def init_db(db_path: str) -> None:
    conn = connect(db_path)
    try:
        conn.executescript(SCHEMA)
        # Upgrade databases created before client_ip existed.
        columns = {row["name"] for row in conn.execute("PRAGMA table_info(otp_requests)")}
        if "client_ip" not in columns:
            conn.execute("ALTER TABLE otp_requests ADD COLUMN client_ip TEXT")
        conn.executescript(INDEXES)
    finally:
        conn.close()


@contextmanager
def write_transaction(db_path: str) -> Iterator[sqlite3.Connection]:
    """BEGIN IMMEDIATE takes the write lock up front, so check-then-update
    sequences (rate limit, attempt counting) cannot race."""
    conn = connect(db_path)
    try:
        conn.execute("BEGIN IMMEDIATE")
        try:
            yield conn
        except BaseException:
            conn.execute("ROLLBACK")
            raise
        else:
            conn.execute("COMMIT")
    finally:
        conn.close()
