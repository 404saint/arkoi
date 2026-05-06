import asyncio
import io
import socket
import sys
import types
import unittest
from unittest.mock import patch

sys.modules.setdefault("whois", types.SimpleNamespace(whois=lambda domain: None))

from signals import AgeStatus, check_domain_age


class CheckDomainAgeTests(unittest.TestCase):
    def test_whois_stderr_is_suppressed_and_socket_timeout_restored(self):
        original_timeout = socket.getdefaulttimeout()
        captured_stderr = io.StringIO()

        def noisy_whois(domain):
            print("socket error: timed out", file=sys.stderr)
            raise TimeoutError("timed out")

        with patch("signals.whois.whois", side_effect=noisy_whois), patch("sys.stderr", captured_stderr):
            status, age_days = asyncio.run(check_domain_age("example.com"))

        self.assertEqual(status, AgeStatus.UNKNOWN)
        self.assertEqual(age_days, -1)
        self.assertEqual(captured_stderr.getvalue(), "")
        self.assertEqual(socket.getdefaulttimeout(), original_timeout)


if __name__ == "__main__":
    unittest.main()
