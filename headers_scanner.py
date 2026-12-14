

SECURITY_HEADERS = [
    "Content-Security-Policy",
    "X-Frame-Options",
    "X-Content-Type-Options",
    "Strict-Transport-Security",
    "Referrer-Policy",
    "Permissions-Policy"
]


def scan_headers(headers, url):

    findings = []

    for header in SECURITY_HEADERS:

        value = headers.get(header)

        findings.append({

            "vulnerability": "Security Header Check",

            "severity": "Info" if value else "Low",

            "url": url,

            "description": (
                f"{header}: "
                f"{'Present' if value else 'Missing'}"
            ),

            "evidence": value or "Header not found"

        })

    return findings
