

import ssl
import socket

from urllib.parse import urlparse


def scan_ssl(url):

    parsed = urlparse(url)

    if parsed.scheme != "https":

        return {
            "status": "HTTPS not enabled",
            "findings": [{
                "vulnerability": "HTTPS Not Enabled",
                "severity": "Medium",
                "url": url,
                "description": "Target URL uses HTTP instead of HTTPS.",
                "evidence": parsed.scheme
            }]
        }

    hostname = parsed.hostname
    port = parsed.port or 443

    try:

        context = ssl.create_default_context()

        with socket.create_connection(
            (hostname, port),
            timeout=5
        ) as sock:

            with context.wrap_socket(
                sock,
                server_hostname=hostname
            ) as secure_sock:

                certificate = secure_sock.getpeercert()

                return {
                    "status": "Certificate verified",
                    "tls_version": secure_sock.version(),
                    "certificate": certificate,
                    "findings": []
                }

    except (OSError, ssl.SSLError) as error:

        return {
            "status": "Certificate verification failed",
            "error": str(error),
            "findings": [{
                "vulnerability": "TLS Verification Failure",
                "severity": "Medium",
                "url": url,
                "description": "TLS connection or certificate verification failed.",
                "evidence": str(error)
            }]
        }
