
# Web Application VAPT Scanner

## About

A Python-based command-line web application
security assessment tool.

## Features

- HTTP scanning
- Website crawling
- Security headers analysis
- SSL/TLS verification
- SQLi lab indicator testing
- XSS reflection testing
- SQLite database
- HTML and JSON reports

## Installation

```bash
git clone YOUR_REPOSITORY_URL
cd Web_VAPT_Scanner

python3 -m venv venv
source venv/bin/activate

pip install -r requirements.txt
```

## Usage

```bash
python3 main.py -u http://127.0.0.1:3000
```

## Reports

Reports are generated inside the reports folder.

## Disclaimer

Use only on applications that you own
or have explicit authorization to test.
