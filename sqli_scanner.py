import requests

from config import TIMEOUT, USER_AGENT


SQL_ERRORS = [
    "sql syntax",
    "mysql_fetch",
    "sqlite error",
    "postgresql error",
    "odbc error"
]


def test_sqli(url):

    findings = []

    try:

        response = requests.get(

            url,

            params={"vapt_test": "'"},

            headers={"User-Agent": USER_AGENT},

            timeout=TIMEOUT

        )

        body = response.text.lower()

        for error in SQL_ERRORS:

            if error in body:

                findings.append({

                    "vulnerability": "Possible SQL Injection",

                    "severity": "Medium",

                    "url": url,

                    "description": (
                        "Database error indicator detected."
                    ),

                    "evidence": error

                })

                break

    except requests.RequestException:

        pass

    return findings
