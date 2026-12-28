"""Local SQLite storage: cached lookups and team notes."""
import json
import os
import sqlite3
import time
from contextlib import contextmanager

# The database file. Set the DB_PATH environment variable to use a different one.
DB_PATH = os.getenv("DB_PATH") or os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "Address_Lookup.db")

# cache: saved answers, so the same question is not asked twice.
# notes: what your team wrote about an address.
SCHEMA = """
CREATE TABLE IF NOT EXISTS cache (key TEXT PRIMARY KEY, data TEXT, at REAL);
CREATE TABLE IF NOT EXISTS notes (id INTEGER PRIMARY KEY, ip TEXT, at REAL, mark TEXT, text TEXT);
"""


@contextmanager
def connect():
    """Opens the database, creates missing tables, saves the changes and closes it."""
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    connection = sqlite3.connect(DB_PATH, timeout=10)
    connection.row_factory = sqlite3.Row  # lets us read columns by name
    try:
        with connection:  # saves on success, undoes on error
            connection.executescript(SCHEMA)
            yield connection
    finally:
        connection.close()


def cache_get(cache_key, max_age_seconds):
    """The saved answer if it is new enough, otherwise None."""
    with connect() as connection:
        row = connection.execute("SELECT data, at FROM cache WHERE key = ?", (cache_key,)).fetchone()
    if row and time.time() - row["at"] < max_age_seconds:
        return json.loads(row["data"])
    return None


def cache_put(cache_key, data):
    """Saves an answer with the current time."""
    with connect() as connection:
        connection.execute("INSERT OR REPLACE INTO cache VALUES (?, ?, ?)",
                           (cache_key, json.dumps(data), time.time()))


def add_note(ip, mark, note_text):
    with connect() as connection:
        connection.execute("INSERT INTO notes (ip, at, mark, text) VALUES (?, ?, ?, ?)",
                           (ip, time.time(), mark, note_text))


def get_notes(ip):
    """All notes for one address, newest first."""
    with connect() as connection:
        rows = connection.execute("SELECT * FROM notes WHERE ip = ? ORDER BY id DESC", (ip,))
        return [dict(row) for row in rows]


def delete_note(note_id):
    with connect() as connection:
        connection.execute("DELETE FROM notes WHERE id = ?", (note_id,))
