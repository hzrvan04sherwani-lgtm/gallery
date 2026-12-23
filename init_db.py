import os
import sqlite3
from datetime import date, timedelta

from cryptography.fernet import Fernet
from dotenv import load_dotenv
from werkzeug.security import generate_password_hash

BASE_DIR = os.path.dirname(os.path.abspath(__file__))


def init_db(path, data_key):
    fernet = Fernet(data_key)
    connection = sqlite3.connect(path)
    connection.executescript("""
        DROP TABLE IF EXISTS users;
        DROP TABLE IF EXISTS rooms;
        DROP TABLE IF EXISTS bookings;
        CREATE TABLE users (username TEXT PRIMARY KEY, password_hash TEXT NOT NULL, role TEXT NOT NULL);
        CREATE TABLE rooms (id INTEGER PRIMARY KEY, name TEXT UNIQUE NOT NULL, capacity INTEGER NOT NULL);
        CREATE TABLE bookings (id INTEGER PRIMARY KEY, username TEXT NOT NULL,
            room_id INTEGER NOT NULL, slot TEXT NOT NULL, note BLOB NOT NULL);
    """)
    users = [("alice", "AlicePass123", "visitor"),
             ("bob", "BobPass1234", "visitor"),
             ("sara", "SaraStaff123", "staff")]
    for username, password, role in users:
        password_hash = generate_password_hash(password, method="pbkdf2:sha256")
        connection.execute("INSERT INTO users VALUES (?, ?, ?)", (username, password_hash, role))
    for name, capacity in [("Modern Art", 10), ("Sculpture Hall", 8), ("Photography", 5)]:
        connection.execute("INSERT INTO rooms (name, capacity) VALUES (?, ?)", (name, capacity))
    next_week = (date.today() + timedelta(days=7)).isoformat()
    bookings = [("alice", 1, next_week + " 10:00", "Alice needs a wheelchair"),
                ("bob", 2, next_week + " 14:00", "Bob brings two friends")]
    for username, room_id, slot, note in bookings:
        connection.execute("INSERT INTO bookings (username, room_id, slot, note) VALUES (?, ?, ?, ?)",
                           (username, room_id, slot, fernet.encrypt(note.encode())))
    connection.commit()
    connection.close()


if __name__ == "__main__":
    load_dotenv(os.path.join(BASE_DIR, ".env"))
    key = os.environ.get("PORTAL_DATA_KEY")
    if not key:
        raise SystemExit("Missing key in .env: PORTAL_DATA_KEY")
    init_db(os.path.join(BASE_DIR, "gallery.db"), key)
    print("Database created.")
