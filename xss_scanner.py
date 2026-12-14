import requests

from urllib.parse import urlparse, parse_qsl, urlencode, urlunparse

from config import TIMEOUT, USER_AGENT


def test_xss(url):

    marker = "VAPT_REFLECTION_12345"

    parsed = urlparse(url)

    params = dict(parse_qsl(parsed.query))

    if not params:

        return []

    first_parameter = next(iter(params))

    params[first_parameter] = marker

    test_url = urlunparse(

        parsed._replace(
            query=urlencode(params)
        )

    )

    findings = []

    try:

        response = requests.get(

            test_url,

            headers={"User-Agent": USER_AGENT},

            timeout=TIMEOUT

        )

        if marker in response.text:

            findings.append({

                "vulnerability": "Input Reflection Detected",

                "severity": "Info",

                "url": url,

                "description": (
                    "User input marker reflected in response."
                ),

                "evidence": marker

            })

    except requests.RequestException:

        pass

    return findings
