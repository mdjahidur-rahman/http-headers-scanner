import unittest

from fetcher import FetchError, fetch_headers


class TestFetchHeadersValidation(unittest.TestCase):
    def test_missing_scheme(self):
        with self.assertRaises(FetchError):
            fetch_headers("github.com")

    def test_unsupported_scheme(self):
        with self.assertRaises(FetchError):
            fetch_headers("ftp://example.com")

    def test_missing_host(self):
        with self.assertRaises(FetchError):
            fetch_headers("https://")


if __name__ == "__main__":
    unittest.main()