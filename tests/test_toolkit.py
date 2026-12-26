import unittest
from unittest import mock

from spy import mcp_tools, toolkit
from spy.analyzer import Analyzer


class Toolkit(unittest.TestCase):
    def test_online_tools_need_their_own_switch(self):
        mcp_tools.switch({"on": True})
        self.assertIn("Online tools are off", mcp_tools.run(Analyzer(), "spy_certificate", {"host": "a.example"})["error"])
        mcp_tools.switch({"on": False, "online": True})
        self.assertFalse(mcp_tools.STATE["online"])

    def test_secrets_are_not_echoed(self):
        rules = "[[rules]]\nid='demo'\nregex='''(?i)key=([a-z0-9]{12})'''\nkeywords=['key']\n"
        with mock.patch.object(toolkit, "get", return_value=rules):
            rows = toolkit.secrets("KEY=abcd1234wxyz", None)
        self.assertEqual(rows[1][0], "demo")
        self.assertNotIn("wxyz", str(rows))

    def test_bad_input(self):
        self.assertIn("error", toolkit.run(Analyzer(), "site_breaches", "x/../y"))

    def test_private_addresses_are_refused(self):
        self.assertEqual(toolkit.host_of("https://famelack.com/x"), "famelack.com")
        self.assertIn("private", toolkit.run(Analyzer(), "certificate", "https://127.0.0.1/")["error"])

    def test_email_without_breaches(self):
        with mock.patch.object(toolkit, "data", return_value={"Error": "Not found", "email": None}):
            self.assertIn("Not found", toolkit.email_breaches("a@example.com", None)[0][0])
