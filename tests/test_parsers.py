import unittest

from spy.demo import client_hello
from spy.parsers import parse_http, parse_sni


class ParserTests(unittest.TestCase):
    def test_sni(self):
        self.assertEqual(parse_sni(client_hello("example.com")), "example.com")
        self.assertIsNone(parse_sni(b"\x16\x03"))

    def test_http_masks_secrets(self):
        r = parse_http(b"GET /a?token=abc HTTP/1.1\r\nHost: x.test\r\nCookie: k=v\r\n\r\n")
        self.assertEqual(r["path"], "/a?token=***")
        self.assertEqual(r["secrets"], ["cookie"])


if __name__ == "__main__":
    unittest.main()
