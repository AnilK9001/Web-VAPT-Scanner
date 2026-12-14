
import argparse
import time

from urllib.parse import urlparse

from colorama import Fore, Style, init

from scanner import WebScanner
from crawler import crawl_website

from headers_scanner import scan_headers
from ssl_scanner import scan_ssl

from detector import (
    detect_server_information,
    remove_duplicates
)

from database import (
    initialize_database,
    save_findings
)

from report import generate_report

from config import (
    REQUEST_DELAY,
    ENABLE_SQLI_TEST,
    ENABLE_XSS_TEST
)

init(autoreset=True)


def validate_url(url):

    parsed = urlparse(url)

    if (
        parsed.scheme not in ("http", "https")
        or not parsed.hostname
        or parsed.username
        or parsed.password
    ):

        return False

    return True


def main():

    parser = argparse.ArgumentParser(
        description="Web Application VAPT Scanner"
    )

    parser.add_argument(
        "-u",
        "--url",
        required=True,
        help="Authorized target URL"
    )

    args = parser.parse_args()

    target = args.url.rstrip("/")

    if not validate_url(target):

        print(Fore.RED + "Invalid URL")

        return

    print(Fore.CYAN + "\n================================")

    print(Fore.GREEN + "   WEB APPLICATION VAPT SCANNER")

    print(Fore.CYAN + "================================\n")

    print("[+] Target:", target)


    initialize_database()

    findings = []


    print(Fore.YELLOW + "\n[1] HTTP SCANNING")

    scanner = WebScanner(target)

    scan_data = scanner.scan()

    if "error" in scan_data:

        print(Fore.RED + scan_data["error"])

        return

    print("[+] Status:", scan_data["status_code"])

    print("[+] Title:", scan_data["title"])

    print("[+] Server:", scan_data["server"])

    findings.extend(
        detect_server_information(scan_data)
    )


    print(Fore.YELLOW + "\n[2] HEADER SCANNING")

    header_findings = scan_headers(
        scan_data["headers"],
        scan_data["url"]
    )

    findings.extend(header_findings)

    for item in header_findings:

        print(
            "[+]",
            item["description"]
        )


    print(Fore.YELLOW + "\n[3] SSL SCANNING")

    ssl_result = scan_ssl(target)

    print("[+] SSL:", ssl_result["status"])

    findings.extend(
        ssl_result.get("findings", [])
    )


    print(Fore.YELLOW + "\n[4] WEBSITE CRAWLING")

    pages = crawl_website(target)

    print("[+] Pages discovered:", len(pages))


    if ENABLE_SQLI_TEST or ENABLE_XSS_TEST:

        from urllib.parse import urlparse

        if urlparse(target).hostname not in (
            "127.0.0.1",
            "localhost",
            "::1"
        ):

            print(
                Fore.RED +
                "Lab tests blocked: use localhost lab only."
            )

            return

    for page in pages:

        time.sleep(REQUEST_DELAY)

        if ENABLE_SQLI_TEST:

            from sqli_scanner import test_sqli

            findings.extend(
                test_sqli(page)
            )

        if ENABLE_XSS_TEST:

            from xss_scanner import test_xss

            findings.extend(
                test_xss(page)
            )


    findings = remove_duplicates(findings)


    print(Fore.YELLOW + "\n[5] SAVING RESULTS")

    save_findings(findings)


    html_report, json_report = generate_report(
        findings
    )


    print(Fore.GREEN + "\n================================")

    print("          SCAN COMPLETED")

    print("================================")

    print("Pages scanned:", len(pages))

    print("Total findings:", len(findings))

    print("HTML Report:", html_report)

    print("JSON Report:", json_report)

    print(Fore.GREEN + "\nProject completed successfully!")


if __name__ == "__main__":

    main()
