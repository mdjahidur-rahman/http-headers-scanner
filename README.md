# HTTP Headers Scanner

A beginner-friendly Python command-line tool that checks the security
response headers of a website and gives it a score out of 100 with an
A-F grade.

It sends one ordinary GET request, like a browser, and reads the
response headers the server sends back. It does not crawl the site,
send many requests, or try to bypass any protection.

## Headers checked

| Header | Severity | Protects against |
| --- | --- | --- |
| Strict-Transport-Security (HSTS) | High | SSL stripping / protocol downgrade |
| Content-Security-Policy | High | Cross-site scripting (XSS) impact |
| X-Frame-Options | Medium | Clickjacking |
| X-Content-Type-Options | Medium | MIME sniffing |
| Referrer-Policy | Low | Full URLs leaking to other sites |
| Permissions-Policy | Low | Camera, microphone, and geolocation abuse |

Each header is graded `ok`, `weak`, or `missing`, with a plain-words
explanation and a recommendation header line to add or fix.

If X-Frame-Options is missing but Content-Security-Policy has a
restrictive `frame-ancestors` directive, framing is still counted as
protected.

## Scoring

- High severity headers: 30 points each
- Medium severity headers: 15 points each
- Low severity headers: 5 points each
- `ok` earns full points, `weak` earns half, `missing` earns zero
- Grades: 90+ A, 80+ B, 70+ C, 60+ D, below 60 F

## Setup

Requires Python 3.13 or newer.

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

## Usage

```powershell
python scanner.py https://github.com
python scanner.py https://github.com --timeout 5
python scanner.py https://github.com --json
python scanner.py --help
```

Example result for GitHub: five headers ok, Permissions-Policy
missing, score 95/100, grade A.

## Tests

```powershell
python -m unittest discover -s tests -v
```

The tests use fake header dictionaries and do not depend on any live
website.

## Project structure

```text
scanner.py        Command-line interface and report printing
fetcher.py        One GET request, redirects, clean error messages
rules.py          One grading rule per header
scoring.py        Points, total score, and grade
tests/            Unit tests for rules, scoring, and URL validation
requirements.txt  Python dependency (httpx)
```

## Limitations

- This is a learning project, not a full security audit. A good score
  means these six headers look right; it does not prove a site is safe.
- Only the final response after redirects is graded.
- Cookie flags, CORS, and cache headers are not checked.
- TLS certificate verification is always on. If a certificate is
  invalid, the scan stops with an error instead of ignoring the problem.
- Only scan sites you own or public sites, one request at a time.