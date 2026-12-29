"""
signals.py
──────────
All signal checks for a single SearchResult.
Each check returns a named Finding.
All checks for a result run concurrently via asyncio.
"""

import asyncio
import aiohttp
import re
import os
import socket
from contextlib import redirect_stderr
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum

import whois
from dateutil import parser as dateparser


# ─────────────────────────────────────────────
# FINDING TYPES
# ─────────────────────────────────────────────

class VendorStatus(str, Enum):
    VENDOR_MATCH    = "VENDOR_MATCH"       # official domain
    TRUSTED_PARTNER = "TRUSTED_PARTNER"    # safe-listed non-vendor
    VENDOR_IMPOSTER = "VENDOR_IMPOSTER"    # contains vendor name, isn't theirs
    UNRELATED       = "UNRELATED"          # no relationship to vendor

class ConsensusLevel(str, Enum):
    HIGH   = "HIGH"    # 3/3 engines
    MEDIUM = "MEDIUM"  # 2/3 engines
    LOW    = "LOW"     # 1/3 engines

class RankAnomaly(str, Enum):
    NORMAL           = "NORMAL"
    UNKNOWN_PROMOTED = "UNKNOWN_PROMOTED"  # unknown domain ranked suspiciously high
    VENDOR_BURIED    = "VENDOR_BURIED"     # official domain ranked suspiciously low

class RelevanceStatus(str, Enum):
    RELEVANT         = "RELEVANT"
    STUFFED          = "STUFFED"           # keyword-stuffed title
    PATH_SUSPICIOUS  = "PATH_SUSPICIOUS"   # piracy/bypass signals in URL path
    IRRELEVANT       = "IRRELEVANT"        # no token overlap with query

class AgeStatus(str, Enum):
    ESTABLISHED  = "ESTABLISHED"   # > 365 days
    YOUNG        = "YOUNG"         # 180–365 days, mild flag
    NEW          = "NEW"           # < 180 days, strong flag
    HIDDEN       = "HIDDEN"        # WHOIS failed or privacy-protected
    UNKNOWN      = "UNKNOWN"       # lookup error

class MalwareStatus(str, Enum):
    CLEAN   = "CLEAN"
    LISTED  = "LISTED"   # found in URLhaus


@dataclass
class Signals:
    vendor:    VendorStatus    = VendorStatus.UNRELATED
    consensus: ConsensusLevel  = ConsensusLevel.LOW
    rank:      RankAnomaly     = RankAnomaly.NORMAL
    relevance: RelevanceStatus = RelevanceStatus.RELEVANT
    age:       AgeStatus       = AgeStatus.UNKNOWN
    age_days:  int             = -1
    malware:   MalwareStatus   = MalwareStatus.CLEAN


# ─────────────────────────────────────────────
# SIGNAL CHECKS
# ─────────────────────────────────────────────

def check_vendor(domain: str, parsed_query) -> VendorStatus:
    """Does this domain belong to the queried vendor?"""
    if not parsed_query.vendor:
        return VendorStatus.UNRELATED

    info = parsed_query.vendor_info
    vendor_key = parsed_query.vendor

    # Exact match or subdomain of canonical domain
    for canonical in info.get("canonical", []):
        if domain == canonical or domain.endswith("." + canonical):
            return VendorStatus.VENDOR_MATCH

    # Trusted partner
    for trusted in info.get("trusted", []):
        if domain == trusted or domain.endswith("." + trusted):
            return VendorStatus.TRUSTED_PARTNER

    # Imposter: contains vendor name but isn't official
    # e.g. siemens-downloads.net, siemens-portal.com
    if vendor_key in domain:
        return VendorStatus.VENDOR_IMPOSTER

    return VendorStatus.UNRELATED


def check_consensus(result, total_engines: int) -> ConsensusLevel:
    """
    Score consensus based on how many engines that actually responded
    returned this result. Thresholds scale with responded engine count
    so adding more engines doesn't unfairly downgrade everything.
    """
    count = result.engine_count
    ratio = count / total_engines

    if ratio >= 0.6:      # 4/6, 3/5, 3/4, 3/3 etc.
        return ConsensusLevel.HIGH
    elif ratio >= 0.33:   # 2/6, 2/5, 2/4, 2/3
        return ConsensusLevel.MEDIUM
    else:
        return ConsensusLevel.LOW


# Well-known platforms that legitimately rank high and use keyword-rich titles
_KNOWN_PLATFORMS = {
    "youtube.com", "youtu.be", "reddit.com", "stackoverflow.com", "github.com",
    "medium.com", "linkedin.com", "twitter.com", "x.com",
    "facebook.com", "instagram.com", "quora.com", "wikipedia.org",
    "docs.microsoft.com", "learn.microsoft.com", "support.google.com",
}


_HOSTNAME_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


def _is_known_platform(domain: str) -> bool:
    """Return True if domain is a valid hostname matching a known platform or its subdomain."""
    if not isinstance(domain, str):
        return False
    normalized = domain.strip().lower().rstrip(".")
    if normalized.startswith("www."):
        normalized = normalized[4:]
    if not normalized or len(normalized) > 253:
        return False
    labels = normalized.split(".")
    if len(labels) < 2 or not all(_HOSTNAME_LABEL_RE.match(label) for label in labels):
        return False
    return any(
        normalized == platform or normalized.endswith("." + platform)
        for platform in _KNOWN_PLATFORMS
    )


def check_rank_anomaly(
    result,
    vendor_status: VendorStatus,
    all_results: list,
    total_engines: int,
) -> RankAnomaly:
    """
    Flag if an unknown/unrelated domain is ranked high,
    or if the official vendor domain is ranked suspiciously low.
    """
    # Imposter domains in top 3 on any engine are always flagged
    if vendor_status == VendorStatus.VENDOR_IMPOSTER:
        if result.best_rank <= 3:
            return RankAnomaly.UNKNOWN_PROMOTED

    # Unknown domain in top 3 on any engine = suspicious promotion,
    # except well-known platforms (e.g. YouTube, Reddit) which routinely
    # rank #1 on engines like Yandex without indicating SEO poisoning.
    if vendor_status == VendorStatus.UNRELATED:
        if result.best_rank <= 3 and not _is_known_platform(result.domain):
            return RankAnomaly.UNKNOWN_PROMOTED

    # Official vendor domain ranked below position 5 across all engines
    # while unrelated domains appear above it
    if vendor_status == VendorStatus.VENDOR_MATCH:
        if result.avg_rank > 5:
            return RankAnomaly.VENDOR_BURIED

    return RankAnomaly.NORMAL


def check_relevance(title: str, url: str, parsed_query) -> RelevanceStatus:
    tokens = parsed_query.meaningful_tokens
    if not tokens:
        return RelevanceStatus.RELEVANT

    domain = url.split("//")[-1].split("/")[0].replace("www.", "").lower()
    combined = (title + " " + url).lower()

    # Token overlap — must match at least one meaningful token
    matches = sum(1 for t in tokens if t in combined)
    if matches == 0:
        return RelevanceStatus.IRRELEVANT

    # Suspicious URL path patterns — check regardless of domain
    suspicious_paths = [
        "crack", "keygen", "serial", "patch", "warez",
        "full-version", "full_version", "googledrive",
        "google-drive", "mega-nz", "mediafire",
        "free-download", "pirate",
    ]
    url_path = url.split("//")[-1].split("/", 1)[-1].lower()
    if any(p in url_path for p in suspicious_paths):
        return RelevanceStatus.PATH_SUSPICIOUS

    # Keyword stuffing — skip check for known legitimate platforms
    # YouTube/Reddit titles naturally repeat search terms; that's not stuffing
    if not _is_known_platform(domain):
        title_lower = title.lower()
        title_token_hits = sum(1 for t in tokens if t in title_lower)
        # Stuffed = hits ALL meaningful tokens AND title is short (density check)
        token_density = title_token_hits / max(len(title.split()), 1)
        if title_token_hits >= max(4, len(tokens)) and token_density > 0.4:
            return RelevanceStatus.STUFFED

    return RelevanceStatus.RELEVANT


async def check_domain_age(domain: str) -> tuple[AgeStatus, int]:
    """
    Non-blocking domain age via run_in_executor.
    Hard 6s timeout prevents slow WHOIS servers from stalling the pipeline.
    """
    def _whois_lookup():
        old_timeout = socket.getdefaulttimeout()
        socket.setdefaulttimeout(5.0)
        try:
            with open(os.devnull, "w") as devnull, redirect_stderr(devnull):
                return whois.whois(domain)
        except Exception:
            return None
        finally:
            socket.setdefaulttimeout(old_timeout)

    loop = asyncio.get_event_loop()
    try:
        # Hard wall-clock timeout — kills stalled WHOIS connections
        w = await asyncio.wait_for(
            loop.run_in_executor(None, _whois_lookup),
            timeout=6.0,
        )
    except asyncio.TimeoutError:
        return AgeStatus.UNKNOWN, -1
    except Exception:
        return AgeStatus.UNKNOWN, -1

    if w is None:
        return AgeStatus.UNKNOWN, -1

    try:
        creation = w.creation_date
        if isinstance(creation, list):
            creation = creation[0]
        if isinstance(creation, str):
            creation = dateparser.parse(creation)
        if isinstance(creation, datetime):
            if creation.tzinfo:
                creation = creation.astimezone(timezone.utc).replace(tzinfo=None)
            now = datetime.now(timezone.utc).replace(tzinfo=None)
            age_days = max(0, (now - creation).days)

            if age_days < 180:
                return AgeStatus.NEW, age_days
            elif age_days < 365:
                return AgeStatus.YOUNG, age_days
            else:
                return AgeStatus.ESTABLISHED, age_days
    except Exception:
        pass

    return AgeStatus.HIDDEN, -1


async def check_urlhaus(domain: str) -> MalwareStatus:
    """Check URLhaus threat intel database."""
    try:
        async with aiohttp.ClientSession() as session:
            async with session.post(
                "https://urlhaus-api.abuse.ch/v1/host/",
                data={"host": domain},
                timeout=aiohttp.ClientTimeout(total=5),
            ) as resp:
                data = await resp.json(content_type=None)
                if (
                    data.get("query_status") == "ok"
                    and data.get("blacklisted") == "yes"
                ):
                    return MalwareStatus.LISTED
    except Exception:
        pass
    return MalwareStatus.CLEAN


# ─────────────────────────────────────────────
# ORCHESTRATOR
# ─────────────────────────────────────────────

async def analyse(result, parsed_query, all_results: list, total_engines: int) -> Signals:
    """
    Run all async signal checks concurrently for a single result.
    Sync checks run inline (they're fast).
    """
    sig = Signals()

    # Sync checks (instant)
    sig.vendor    = check_vendor(result.domain, parsed_query)
    sig.consensus = check_consensus(result, total_engines)
    sig.rank      = check_rank_anomaly(result, sig.vendor, all_results, total_engines)
    sig.relevance = check_relevance(result.title, result.url, parsed_query)

    # Async checks (I/O bound — run concurrently)
    age_task     = asyncio.create_task(check_domain_age(result.domain))
    malware_task = asyncio.create_task(check_urlhaus(result.domain))

    (sig.age, sig.age_days), sig.malware = await asyncio.gather(
        age_task, malware_task
    )

    return sig