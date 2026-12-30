from urllib.parse import urlparse

import httpx


USER_AGENT = "HTTP-Headers-Scanner/0.1 (learning project)"


class FetchError(Exception):
    pass


def validate_url(url):
    parsed_url = urlparse(url)

    if parsed_url.scheme not in ["http", "https"]:
        raise FetchError("URL must start with http:// or https://")

    if not parsed_url.netloc:
        raise FetchError("URL is missing a host name, for example https://github.com")


def fetch_headers(url, timeout=10.0):
    validate_url(url)

    request_headers = {
        "User-Agent": USER_AGENT,
    }

    try:
        with httpx.Client(timeout=timeout, follow_redirects=True, headers=request_headers) as client:
            response = client.get(url)

    except httpx.TimeoutException:
        raise FetchError(f"Timed out after {timeout} seconds while fetching {url}")

    except httpx.TooManyRedirects:
        raise FetchError(f"Too many redirects while fetching {url}")

    except httpx.ConnectError as error:
        error_text = str(error).lower()

        if "certificate" in error_text or "ssl" in error_text or "tls" in error_text:
            raise FetchError(f"TLS certificate problem while fetching {url}. Certificate verification was not disabled.")

        raise FetchError(f"Could not connect to {url}. Check the host name, DNS, and internet connection.")

    except httpx.HTTPError as error:
        raise FetchError(f"Could not fetch {url}: {error}")

    return response.status_code, dict(response.headers), str(response.url)