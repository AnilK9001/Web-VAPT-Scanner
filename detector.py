
def create_finding(
    vulnerability,
    severity,
    url,
    description,
    evidence
):

    return {

        "vulnerability": vulnerability,

        "severity": severity,

        "url": url,

        "description": description,

        "evidence": evidence

    }


def detect_server_information(scan_data):

    findings = []

    server = scan_data.get("server", "Unknown")

    if server != "Unknown":

        findings.append(
            create_finding(

                "Server Information Disclosure",

                "Info",

                scan_data["url"],

                "Server header reveals server information.",

                server
            )
        )

    return findings


def remove_duplicates(findings):

    unique = []

    seen = set()

    for finding in findings:

        key = (
            finding["vulnerability"],
            finding["url"],
            finding["evidence"]
        )

        if key not in seen:

            seen.add(key)

            unique.append(finding)

    return unique
