

import requests
from bs4 import BeautifulSoup

from config import TIMEOUT, USER_AGENT


class WebScanner:

    def __init__(self, url):

        self.url = url

        self.session = requests.Session()

        self.session.headers.update({
            "User-Agent": USER_AGENT
        })

    def scan(self):

        try:

            response = self.session.get(
                self.url,
                timeout=TIMEOUT,
                allow_redirects=True
            )

            soup = BeautifulSoup(
                response.text,
                "html.parser"
            )

            title = (
                soup.title.get_text(strip=True)
                if soup.title else "No title"
            )

            result = {

                "url": response.url,

                "status_code": response.status_code,

                "server": response.headers.get(
                    "Server", "Unknown"
                ),

                "title": title,

                "response_time": (
                    response.elapsed.total_seconds()
                ),

                "content_type": response.headers.get(
                    "Content-Type", "Unknown"
                ),

                "headers": dict(response.headers)

            }

            return result

        except requests.RequestException as error:

            return {
                "error": str(error)
            }
