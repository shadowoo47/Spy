import unittest

from spy.guard import arp_clashes, cert, odd_hosts


class Guard(unittest.TestCase):
    def test_hosts(self):
        rows = odd_hosts("127.0.0.1 localhost\n# 1.1.1.1 no\n6.6.6.6 bank.example # bad\n")
        self.assertEqual([r[0] for r in rows], ["bank.example"])

    def test_arp(self):
        text = "10.0.0.1 aa:bb:cc:00:11:22\n10.0.0.9 AA-BB-CC-00-11-22\n10.0.0.255 ff:ff:ff:ff:ff:ff\n"
        self.assertEqual(len(arp_clashes(text)), 1)

    def test_cert_rejects_junk(self):
        self.assertFalse(cert("not a host")["ok"])
