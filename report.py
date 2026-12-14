
import os
import json

from html import escape

from config import REPORT_DIRECTORY


def generate_report(findings):

    os.makedirs(
        REPORT_DIRECTORY,
        exist_ok=True
    )


    json_path = os.path.join(
        REPORT_DIRECTORY,
        "scan_report.json"
    )

    with open(
        json_path,
        "w",
        encoding="utf-8"
    ) as file:

        json.dump(
            findings,
            file,
            indent=4
        )


    rows = ""

    for item in findings:

        rows += f"""
        <tr>
            <td>{escape(str(item['vulnerability']))}</td>
            <td>{escape(str(item['severity']))}</td>
            <td>{escape(str(item['url']))}</td>
            <td>{escape(str(item['description']))}</td>
            <td>{escape(str(item['evidence']))}</td>
        </tr>
        """

    html = f"""
    <html>
    <head>
        <title>VAPT Security Report</title>
    </head>

    <body>

        <h1>Web VAPT Scanner Report</h1>

        <h3>Total Findings: {len(findings)}</h3>

        <table border="1" cellpadding="10">

            <tr>
                <th>Vulnerability</th>
                <th>Severity</th>
                <th>URL</th>
                <th>Description</th>
                <th>Evidence</th>
            </tr>

            {rows}

        </table>

    </body>
    </html>
    """

    html_path = os.path.join(
        REPORT_DIRECTORY,
        "scan_report.html"
    )

    with open(
        html_path,
        "w",
        encoding="utf-8"
    ) as file:

        file.write(html)

    return html_path, json_path
