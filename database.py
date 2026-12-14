
import sqlite3

from config import DATABASE_NAME


def initialize_database():

    conn = sqlite3.connect(DATABASE_NAME)

    conn.execute("""
        CREATE TABLE IF NOT EXISTS findings (

            id INTEGER PRIMARY KEY AUTOINCREMENT,

            vulnerability TEXT,

            severity TEXT,

            url TEXT,

            description TEXT,

            evidence TEXT

        )
    """)

    conn.commit()

    conn.close()


def save_findings(findings):

    conn = sqlite3.connect(DATABASE_NAME)

    for item in findings:

        conn.execute("""

            INSERT INTO findings (

                vulnerability,
                severity,
                url,
                description,
                evidence

            )

            VALUES (?, ?, ?, ?, ?)

        """, (

            item["vulnerability"],
            item["severity"],
            item["url"],
            item["description"],
            item["evidence"]

        ))

    conn.commit()

    conn.close()


def get_findings():

    conn = sqlite3.connect(DATABASE_NAME)

    conn.row_factory = sqlite3.Row

    rows = conn.execute(

        "SELECT * FROM findings ORDER BY id DESC"

    ).fetchall()

    results = [dict(row) for row in rows]

    conn.close()

    return results
