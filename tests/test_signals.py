import asyncio
import io
import socket
import sys
import types
import unittest
from unittest.mock import patch

sys.modules.setdefault("whois", types.SimpleNamespace(whois=lambda domain: None))

from fetcher import SearchResult
from signals import (
    AgeStatus,
    ConsensusLevel,
    RankAnomaly,
    RelevanceStatus,
    Signals,
    VendorStatus,
    check_domain_age,
    check_rank_anomaly,
    check_relevance,
)
from verdict import Verdict, evaluate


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


class CheckRankAnomalyTests(unittest.TestCase):
    def test_known_platforms_ranked_first_by_yandex_are_not_flagged(self):
        for domain, url in [
            ("youtube.com", "https://www.youtube.com/watch?v=abc123"),
            ("m.youtube.com", "https://m.youtube.com/watch?v=abc123"),
            ("youtu.be", "https://youtu.be/abc123"),
            ("reddit.com", "https://www.reddit.com/r/PLC/comments/123/siemens_tia"),
            ("old.reddit.com", "https://old.reddit.com/r/PLC/comments/123/siemens_tia"),
        ]:
            result = SearchResult(
                url=url,
                title="Siemens TIA Portal tutorial",
                domain=domain,
                engine_ranks={"yandex": 1},
            )
            anomaly = check_rank_anomaly(result, VendorStatus.UNRELATED, [result], total_engines=6)
            self.assertEqual(anomaly, RankAnomaly.NORMAL, f"Expected NORMAL for {domain}")

            sig = Signals(
                vendor=VendorStatus.UNRELATED,
                consensus=ConsensusLevel.LOW,
                rank=anomaly,
                relevance=RelevanceStatus.RELEVANT,
                age=AgeStatus.ESTABLISHED,
                age_days=5000,
            )
            verdict_res = evaluate(sig, result)
            self.assertEqual(verdict_res.verdict, Verdict.UNVERIFIED, f"Expected UNVERIFIED for {domain}")

    def test_unknown_unrelated_domain_in_top_3_still_flagged(self):
        result = SearchResult(
            url="https://sketchy-plc-downloads.xyz/tia-portal",
            title="Siemens TIA Portal Download",
            domain="sketchy-plc-downloads.xyz",
            engine_ranks={"yandex": 1},
        )
        anomaly = check_rank_anomaly(result, VendorStatus.UNRELATED, [result], total_engines=6)
        self.assertEqual(anomaly, RankAnomaly.UNKNOWN_PROMOTED)

        sig = Signals(
            vendor=VendorStatus.UNRELATED,
            consensus=ConsensusLevel.LOW,
            rank=anomaly,
            relevance=RelevanceStatus.RELEVANT,
            age=AgeStatus.ESTABLISHED,
            age_days=800,
        )
        self.assertEqual(evaluate(sig, result).verdict, Verdict.DECEPTIVE)

    def test_vendor_imposter_in_top_3_still_flagged(self):
        result = SearchResult(
            url="https://siemens-downloads.net/tia",
            title="Siemens Download",
            domain="siemens-downloads.net",
            engine_ranks={"yandex": 2},
        )
        anomaly = check_rank_anomaly(result, VendorStatus.VENDOR_IMPOSTER, [result], total_engines=6)
        self.assertEqual(anomaly, RankAnomaly.UNKNOWN_PROMOTED)

    def test_known_platform_with_suspicious_path_still_flagged(self):
        parsed = types.SimpleNamespace(meaningful_tokens=["siemens", "tia", "portal"])
        result = SearchResult(
            url="https://www.youtube.com/watch?v=siemens-tia-portal-crack",
            title="Siemens TIA Portal full setup",
            domain="youtube.com",
            engine_ranks={"yandex": 1, "google": 2},
        )
        relevance = check_relevance(result.title, result.url, parsed)
        self.assertEqual(relevance, RelevanceStatus.PATH_SUSPICIOUS)

        sig = Signals(
            vendor=VendorStatus.UNRELATED,
            consensus=ConsensusLevel.MEDIUM,
            rank=check_rank_anomaly(result, VendorStatus.UNRELATED, [result], total_engines=6),
            relevance=relevance,
            age=AgeStatus.ESTABLISHED,
            age_days=5000,
        )
        self.assertEqual(evaluate(sig, result).verdict, Verdict.DECEPTIVE)

    def test_known_platform_subdomain_skips_keyword_stuffing(self):
        parsed = types.SimpleNamespace(meaningful_tokens=["siemens", "tia", "portal", "download"])
        relevance = check_relevance(
            "Siemens TIA Portal download",
            "https://old.reddit.com/r/PLC/comments/123/siemens_tia_portal_download",
            parsed,
        )
        self.assertEqual(relevance, RelevanceStatus.RELEVANT)



    def test_spoofed_or_malformed_platform_domains_are_still_flagged(self):
        for bad_domain in [
            "evil-youtube.com",
            "youtube.com.evil.com",
            ".youtube.com",
            "evil.com/.youtube.com",
            "evil.com#x.youtube.com",
            "evil.com@youtube.com",
            "",
        ]:
            result = SearchResult(
                url=f"https://{bad_domain}/download",
                title="Siemens TIA Portal",
                domain=bad_domain,
                engine_ranks={"yandex": 1},
            )
            anomaly = check_rank_anomaly(result, VendorStatus.UNRELATED, [result], total_engines=6)
            self.assertEqual(anomaly, RankAnomaly.UNKNOWN_PROMOTED, f"Expected UNKNOWN_PROMOTED for {bad_domain!r}")


if __name__ == "__main__":
    unittest.main()
