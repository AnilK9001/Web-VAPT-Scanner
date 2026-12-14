

import requests
import time

from bs4 import BeautifulSoup
from urllib.parse import urljoin, urlparse

from config import (
    TIMEOUT,
    MAX_PAGES,
    USER_AGENT,
    REQUEST_DELAY
)


def crawl_website(start_url):

    visited = set()
    queue = [start_url]

    start = urlparse(start_url)

    allowed_domain = (
        start.scheme,
        start.hostname,
        start.port
    )

    session = requests.Session()

    session.headers.update({
        "User-Agent": USER_AGENT
    })

    while queue and len(visited) < MAX_PAGES:

        current_url = queue.pop(0)

        if current_url in visited:
            continue

        try:

            response = session.get(
                current_url,
                timeout=TIMEOUT
            )

            final = urlparse(response.url)

            final_domain = (
                final.scheme,
                final.hostname,
                final.port
            )

            if final_domain != allowed_domain:
                continue

            if "text/html" not in response.headers.get(
                "Content-Type", ""
            ):
                continue

            visited.add(response.url)

            soup = BeautifulSoup(
                response.text,
                "html.parser"
            )

            for link in soup.find_all("a", href=True):

                new_url = urljoin(
                    response.url,
                    link["href"]
                )

                parsed = urlparse(new_url)

                new_domain = (
                    parsed.scheme,
                    parsed.hostname,
                    parsed.port
                )

                if (
                    new_domain == allowed_domain
                    and new_url not in visited
                    and new_url not in queue
                ):

                    queue.append(new_url)

            time.sleep(REQUEST_DELAY)

        except requests.RequestException:

            continue

    return list(visited)
