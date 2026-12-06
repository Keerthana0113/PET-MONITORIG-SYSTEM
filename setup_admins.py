
import sqlite3
import os
from werkzeug.security import generate_password_hash

DB = os.path.join(os.path.dirname(__file__), "save_pet.db")

# All six admin accounts are predefined here
ADMIN_ACCOUNTS = [
    {
        "name": "Keerthana",
        "username": "keerthana",
        "password": "Keerthana@SAVE2026"
    },
    {
        "name": "Amulya",
        "username": "amulya",
        "password": "Amulya@SAVE2026"
    },
    {
        "name": "Navya",
        "username": "navya",
        "password": "Navya@SAVE2026"
    },
    {
        "name": "Ganesh",
        "username": "ganesh",
        "password": "Ganesh@SAVE2026"
    },
    {
        "name": "Lokeshwar",
        "username": "lokeshwar",
        "password": "Lokeshwar@SAVE2026"
    },
    {
        "name": "Ravi",
        "username": "ravi",
        "password": "Ravi@SAVE2026"
    }
]


def create_admins():
    connection = sqlite3.connect(DB)

    connection.execute("""
        CREATE TABLE IF NOT EXISTS admins (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            active INTEGER DEFAULT 1
        )
    """)

    existing = connection.execute(
        "SELECT COUNT(*) FROM admins"
    ).fetchone()[0]

    if existing > 0:
        print("Admin accounts already exist.")
        print("No duplicate accounts created.")
        connection.close()
        return

    for admin in ADMIN_ACCOUNTS:
        password_hash = generate_password_hash(admin["password"])

        connection.execute(
            """
            INSERT INTO admins
            (name, username, password_hash, active)
            VALUES (?, ?, ?, 1)
            """,
            (
                admin["name"],
                admin["username"],
                password_hash
            )
        )

    connection.commit()
    connection.close()

    print("\nAll six SAVE PET admin accounts created!\n")

    for admin in ADMIN_ACCOUNTS:
        print(f"Name: {admin['name']}")
        print(f"Username: {admin['username']}")
        print(f"Password: {admin['password']}")
        print("-----------------------------")


if __name__ == "__main__":
    create_admins()
