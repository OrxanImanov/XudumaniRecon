#!/usr/bin/env python3
"""
XudumaniRecon - Pure Passive Bug Bounty Reconnaissance Tool
Author: ORXAN.IMANOW | https://github.com/OrxanImanov/XudumaniRecon
====================================================================

100% PASSIVE RECONNAISSANCE:
- Sends zero direct HTTP, TCP, banner, or port-scanning packets to the target.
- Queries only public third-party intelligence APIs (CT logs, Passive DNS,
  Shodan InternetDB, Wayback Machine, CommonCrawl, GitHub, RIPE/ARIN) and
  public DNS resolvers.
- Requires no external CLI binaries or root privileges.

Requirements:
    pip install -r requirements.txt

Usage:
    python3 xudumanirecon.py example.com
    python3 xudumanirecon.py example.com --skip-source crt.sh --verbose
    python3 xudumanirecon.py example.com --no-wayback --no-github --output-dir ./out

Optional Environment Variables:
    VT_API_KEY       - VirusTotal API key
    GITHUB_TOKEN     - GitHub Personal Access Token (for live Code Search API)
    OTX_API_KEY      - AlienVault OTX API key
    URLSCAN_API_KEY  - URLScan.io API key
"""
from __future__ import annotations

import argparse
import asyncio
import ipaddress
import json
import os
import random
import re
import sys
import time
from collections import Counter
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable
from urllib.parse import parse_qsl, quote, urlparse

import aiohttp
import dns.asyncresolver
import dns.exception
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

__author__ = "ORXAN.IMANOW"

# ============================================================================
# CONFIGURATION & CONSTANTS
# ============================================================================
TOOL_NAME = "XudumaniRecon"
AUTHOR = "ORXAN.IMANOW"
TAGLINE = "100% Passive Recon. Zero Direct Target Packets."
GITHUB = "github.com/orxanimanow/xudumanirecon"

BANNER_ART = r"""
██╗███╗   ███╗ █████╗ ███╗   ██╗ ██████╗ ██╗    ██╗
██║████╗ ████║██╔══██╗████╗  ██║██╔═══██╗██║    ██║
██║██╔████╔██║███████║██╔██╗ ██║██║   ██║██║ █╗ ██║
██║██║╚██╔╝██║██╔══██║██║╚██╗██║██║   ██║██║███╗██║
██║██║ ╚═╝ ██║██║  ██║██║ ╚████║╚██████╔╝╚███╔███╔╝
╚═╝╚═╝     ╚═╝╚═╝  ╚═╝╚═╝  ╚═══╝ ╚═════╝  ╚══╝╚══╝
"""

CONFIG: dict[str, Any] = {
    "dns_resolvers": ["1.1.1.1", "8.8.8.8", "9.9.9.9"],
    "user_agents": [
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36",
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36",
        "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36",
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:127.0) Gecko/20100101 Firefox/127.0",
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:127.0) Gecko/20100101 Firefox/127.0",
    ],
    "source_timeout": 20.0,
    "skiplist_ttl": 86_400,  # 24 hours
    "api_max_bytes": 25_000_000,
    "wayback_limit": 50_000,
    "wayback_timeout": 25.0,
    "max_enrich_ips": 100,
}

DKIM_SELECTORS: list[str] = [
    "default", "google", "selector1", "selector2", "k1", "k2",
    "s1", "s2", "mail", "dkim", "smtp", "mandrill", "zendesk1",
]
SRV_SERVICES: list[str] = [
    "_sip._tcp", "_sips._tcp", "_xmpp-client._tcp", "_xmpp-server._tcp",
    "_ldap._tcp", "_autodiscover._tcp", "_imaps._tcp", "_imap._tcp",
    "_submission._tcp", "_pop3s._tcp", "_caldavs._tcp", "_carddavs._tcp",
]

TAKEOVER_SIGNATURES: list[dict[str, Any]] = [
    {
        "service": "AWS S3",
        "patterns": (".s3.amazonaws.com", ".s3-website"),
        "fingerprint": "NoSuchBucket",
    },
    {
        "service": "GitHub Pages",
        "patterns": (".github.io",),
        "fingerprint": "There isn't a GitHub Pages site here",
    },
    {
        "service": "Heroku",
        "patterns": (".herokuapp.com", ".herokudns.com", ".herokussl.com"),
        "fingerprint": "No such app",
    },
    {
        "service": "Shopify",
        "patterns": (".myshopify.com", ".shopify.com"),
        "fingerprint": "Unrecognized domain",
    },
    {
        "service": "Fastly",
        "patterns": (".fastly.net",),
        "fingerprint": "Fastly error: unknown domain",
    },
    {
        "service": "Azure",
        "patterns": (".azurewebsites.net", ".cloudapp.net", ".trafficmanager.net"),
        "fingerprint": "404 Web Site not found",
    },
]

API_PATH_RE = re.compile(r"(?:^|/)(?:api|v[0-9]+|graphql)(?:/|$)", re.I)
INTERESTING_EXTS = (".js", ".json", ".xml")

SOURCE_HINTS: dict[str, str] = {
    "crt.sh": "CT logs with automatic CertSpotter fallback",
    "otx": "set OTX_API_KEY to increase rate limits",
    "urlscan": "set URLSCAN_API_KEY to increase rate limits",
    "virustotal": "requires VT_API_KEY environment variable",
    "anubisdb": "auto-added to skiplist on 403/429",
    "hackertarget": "free tier has daily query limits",
    "subdomaincenter": "public CT/passive DNS API",
}

HOST_RE = re.compile(r"^(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z0-9-]{2,63}$")

console = Console()
TIMINGS: dict[str, float] = {}


# ============================================================================
# LOGGING & HELPERS
# ============================================================================
class Log:
    """Structured terminal and file logger."""

    def __init__(self) -> None:
        self.verbose: bool = False
        self.fh: Any = None
        self.issues: list[str] = []

    def _emit(self, tag: str, style: str, msg: str) -> None:
        ts = time.strftime("%H:%M:%S")
        console.print(Text.assemble((f"{ts} ", "dim"), (f"{tag} ", style), msg))
        if self.fh:
            self.fh.write(f"{ts} {tag} {msg}\n")
            self.fh.flush()

    def info(self, msg: str) -> None:
        self._emit("[*]", "bold cyan", msg)

    def good(self, msg: str) -> None:
        self._emit("[+]", "bold green", msg)

    def bad(self, msg: str) -> None:
        self._emit("[-]", "bold red", msg)

    def warn(self, msg: str) -> None:
        self.issues.append(f"WARN: {msg}")
        self._emit("[!]", "bold yellow", msg)

    def err(self, msg: str) -> None:
        self.issues.append(f"ERROR: {msg}")
        self._emit("[x]", "bold red", msg)

    def debug(self, msg: str) -> None:
        if self.verbose:
            self._emit("[~]", "dim", msg)


log = Log()


@contextmanager
def timed(step: str):
    """Measure execution duration of a reconnaissance stage."""
    t0 = time.perf_counter()
    try:
        yield
    finally:
        TIMINGS[step] = time.perf_counter() - t0
        log.info(f"{step} completed ({TIMINGS[step]:.2f}s)")


def show_banner() -> None:
    """Render monochrome ASCII banner."""
    colors = ["white", "bright_white"]
    for i, line in enumerate(BANNER_ART.strip("\n").splitlines()):
        console.print(Text(line, style=f"bold {colors[i % 2]}"))

    info = Text()
    info.append(f" {TOOL_NAME}", style="bold white")
    info.append("  |  ", style="dim white")
    info.append(f"by {AUTHOR}", style="bold bright_white")
    info.append("  |  ", style="dim white")
    info.append(GITHUB, style="underline white")

    console.print(Panel(
        info,
        subtitle=f"[bold green]{TAGLINE}[/bold green]",
        border_style="white",
        expand=False,
    ))


def clean_target(raw: str) -> str:
    """Sanitize and extract root hostname from user input."""
    raw = raw.strip().lower()
    if "://" in raw:
        raw = urlparse(raw).hostname or raw
    return raw.split("/")[0].split(":")[0].rstrip(".")


def is_ip(value: str) -> bool:
    """Check whether input string is an IPv4 or IPv6 address."""
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def in_scope(host: str, domain: str) -> bool:
    """Verify whether a hostname belongs to the target domain."""
    host = (host or "").lower().rstrip(".")
    return host == domain or host.endswith("." + domain)


def normalize_host(name: str, domain: str) -> str | None:
    """Normalize subdomain name, enforce scope, and filter malformed DNS artifacts."""
    n = name.strip().lower().rstrip(".")
    while n.startswith("*."):
        n = n[2:]
    if not n.endswith("." + domain):
        return None
    if not HOST_RE.match(n):
        return None

    prefix = n[: -(len(domain) + 1)]
    if not prefix:
        return None

    # Filter out malformed zone artifacts (e.g., tld.domain.tld or domain.domain)
    domain_parts = domain.split(".")
    parent_suffix = ".".join(domain_parts[1:]) if len(domain_parts) > 1 else ""
    tld = domain_parts[-1]
    if prefix in {tld, parent_suffix, domain} or prefix.endswith("." + domain):
        return None

    return n


def make_resolver(timeout: float = 3.0) -> dns.asyncresolver.Resolver:
    """Create an async DNS resolver pointing to public resolvers."""
    r = dns.asyncresolver.Resolver(configure=False)
    r.nameservers = CONFIG["dns_resolvers"]
    r.timeout = timeout
    r.lifetime = timeout * 2
    return r


def ensure_parent(path: str) -> None:
    """Ensure parent directory exists before writing a file."""
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)


def write_lines(path: str, lines: list[str]) -> None:
    """Write lines to a UTF-8 text file."""
    ensure_parent(path)
    with open(path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + ("\n" if lines else ""))


def fix_sudo_ownership(target_path: str) -> None:
    """Restore file ownership to the original user if invoked via sudo."""
    sudo_uid = os.environ.get("SUDO_UID")
    sudo_gid = os.environ.get("SUDO_GID")
    if not sudo_uid or not sudo_gid:
        return
    try:
        uid, gid = int(sudo_uid), int(sudo_gid)
        if os.path.isfile(target_path):
            os.chown(target_path, uid, gid)
            return
        for root, dirs, files in os.walk(target_path):
            os.chown(root, uid, gid)
            for d in dirs:
                os.chown(os.path.join(root, d), uid, gid)
            for f in files:
                os.chown(os.path.join(root, f), uid, gid)
    except OSError:
        pass


# ============================================================================
# PASSIVE API HTTP CLIENT (THIRD-PARTY SOURCES ONLY)
# ============================================================================
class SourceBlocked(RuntimeError):
    """Raised when an upstream intelligence source returns HTTP 403 or 429."""

    def __init__(self, status: int, detail: str = "") -> None:
        msg = f"HTTP {status} ({'rate limited' if status == 429 else 'forbidden/blocked'})"
        if detail:
            msg += f" - {detail}"
        super().__init__(msg)
        self.status = status


@dataclass
class ApiResp:
    """Container for third-party API HTTP responses."""
    url: str
    status: int = 0
    headers: dict[str, str] = field(default_factory=dict)
    body: bytes = b""
    error: str = ""

    def text(self) -> str:
        return self.body.decode("utf-8", "replace")

    def json(self) -> Any:
        return json.loads(self.text())


class PassiveHttpClient:
    """HTTP client strictly restricted to public third-party intelligence APIs.

    Includes a hard scope guard that blocks any direct HTTP request to the target domain.
    """

    def __init__(
        self,
        session: aiohttp.ClientSession,
        target_domain: str,
        proxy: str | None = None,
        concurrency: int = 20,
    ) -> None:
        self.session = session
        self.target_domain = target_domain.lower()
        self.proxy = proxy
        self.sem = asyncio.Semaphore(concurrency)
        self.stats: Counter[str] = Counter()

    def _assert_not_target(self, url: str) -> None:
        """Safety lock: prevent any direct HTTP traffic to the target domain."""
        host = (urlparse(url).hostname or "").lower()
        if in_scope(host, self.target_domain):
            raise RuntimeError(f"PASSIVE VIOLATION BLOCKED: direct request to target is forbidden ({url})")

    def _headers(self, extra: dict[str, str] | None = None) -> dict[str, str]:
        h = {
            "User-Agent": random.choice(CONFIG["user_agents"]),
            "Accept": "application/json, text/plain, text/html;q=0.8, */*;q=0.5",
            "Accept-Language": "en-US,en;q=0.9",
        }
        if extra:
            h.update(extra)
        return h

    async def get(
        self,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        timeout: float = 20.0,
        retries: int = 1,
        max_bytes: int | None = None,
    ) -> ApiResp:
        """Perform a rate-limited GET request to a third-party API."""
        self._assert_not_target(url)
        max_bytes = max_bytes or CONFIG["api_max_bytes"]
        attempt = 0

        while True:
            self.stats["requests"] += 1
            try:
                async with self.sem:
                    async with self.session.get(
                        url,
                        headers=self._headers(headers),
                        timeout=aiohttp.ClientTimeout(total=timeout),
                        allow_redirects=True,
                        proxy=self.proxy,
                    ) as resp:
                        body = await resp.content.read(max_bytes)
                        hdrs = {k.lower(): v for k, v in resp.headers.items()}
                        return ApiResp(url=url, status=resp.status, headers=hdrs, body=body)
            except Exception as exc:
                err_msg = f"{type(exc).__name__}: {str(exc)[:80]}"
                if attempt < retries:
                    attempt += 1
                    self.stats["retries"] += 1
                    await asyncio.sleep(1.0 * attempt)
                    continue
                self.stats["errors"] += 1
                return ApiResp(url=url, error=err_msg)


def check_api_resp(r: ApiResp) -> ApiResp:
    """Validate API HTTP response status."""
    if r.error:
        raise RuntimeError(r.error)
    if r.status in (403, 429):
        raise SourceBlocked(r.status)
    if r.status != 200:
        raise RuntimeError(f"HTTP {r.status}")
    return r


# ============================================================================
# SOURCE SKIPLIST MANAGER (HTTP 403 / 429)
# ============================================================================
class SkipList:
    """Caches blocked/rate-limited sources (HTTP 403/429) across runs."""

    def __init__(self, path: str, ttl: float = CONFIG["skiplist_ttl"]) -> None:
        self.path = path
        self.ttl = ttl
        self.entries: dict[str, dict[str, Any]] = {}
        try:
            with open(path, encoding="utf-8") as f:
                self.entries = json.load(f)
        except (OSError, ValueError):
            self.entries = {}

    def is_skipped(self, name: str) -> dict[str, Any] | None:
        entry = self.entries.get(name)
        if entry and entry.get("until", 0) > time.time():
            return entry
        return None

    def mark_unavailable(self, name: str, status: int, reason: str = "") -> None:
        self.entries[name] = {
            "status": status,
            "reason": reason,
            "marked_at": time.strftime("%Y-%m-%d %H:%M:%S"),
            "until": time.time() + self.ttl,
        }
        self._save()

    def _save(self) -> None:
        try:
            ensure_parent(self.path)
            with open(self.path, "w", encoding="utf-8") as f:
                json.dump(self.entries, f, indent=2, ensure_ascii=False)
            fix_sudo_ownership(self.path)
        except OSError:
            pass

    def reset(self) -> None:
        self.entries = {}
        self._save()


# ============================================================================
# PASSIVE SUBDOMAIN ENUMERATION (WITH AUTOMATIC FALLBACKS)
# ============================================================================
async def src_crtsh_with_fallback(http: PassiveHttpClient, domain: str, timeout: float) -> tuple[set[str], str]:
    """Certificate Transparency logs via crt.sh with CertSpotter and CertStream fallbacks."""
    r1 = await http.get(
        f"https://crt.sh/?q=%25.{domain}&output=json",
        timeout=min(10.0, timeout),
        retries=0,
    )
    if r1.status == 200:
        try:
            rows = r1.json()
            names: set[str] = set()
            for row in rows:
                names.update(row.get("name_value", "").splitlines())
            return names, "crt.sh"
        except Exception as exc:
            log.debug(f"crt.sh JSON parse error ({exc}), falling back to CertSpotter...")
    else:
        log.debug(f"crt.sh HTTP {r1.status or r1.error}, falling back to CertSpotter...")

    r2 = await http.get(
        f"https://api.certspotter.com/v1/issuances?domain={domain}&include_subdomains=true&expand=dns_names",
        timeout=timeout,
        retries=0,
    )
    if r2.status in (403, 429):
        raise SourceBlocked(r2.status)
    if r2.status == 200:
        try:
            names = set()
            for item in r2.json():
                names.update(item.get("dns_names", []))
            return names, "crt.sh(fallback:certspotter)"
        except Exception as exc:
            log.debug(f"CertSpotter JSON error ({exc}), falling back to CertStream...")
    else:
        log.debug(f"CertSpotter HTTP {r2.status or r2.error}, falling back to CertStream...")

    r3 = check_api_resp(
        await http.get(
            f"https://certstream.calidog.io/domains/{domain}",
            timeout=min(10.0, timeout),
            retries=0,
        )
    )
    data = r3.json()
    names = set(data if isinstance(data, list) else data.get("domains", []))
    return names, "crt.sh(fallback:certstream)"


async def src_otx(http: PassiveHttpClient, domain: str, timeout: float) -> tuple[set[str], str]:
    """AlienVault OTX passive DNS."""
    headers = {"X-OTX-API-KEY": os.environ["OTX_API_KEY"]} if os.environ.get("OTX_API_KEY") else None
    r = check_api_resp(
        await http.get(
            f"https://otx.alienvault.com/api/v1/indicators/domain/{domain}/passive_dns",
            headers=headers,
            timeout=timeout,
        )
    )
    names = {entry.get("hostname", "") for entry in r.json().get("passive_dns", [])}
    return names, "otx"


async def src_urlscan(http: PassiveHttpClient, domain: str, timeout: float) -> tuple[set[str], str]:
    """URLScan.io historical passive DNS."""
    headers = {"API-Key": os.environ["URLSCAN_API_KEY"]} if os.environ.get("URLSCAN_API_KEY") else None
    r = check_api_resp(
        await http.get(
            f"https://urlscan.io/api/v1/search/?q=domain:{domain}&size=200",
            headers=headers,
            timeout=timeout,
        )
    )
    names: set[str] = set()
    for res in r.json().get("results", []):
        names.add(res.get("page", {}).get("domain", ""))
        names.add(res.get("task", {}).get("domain", ""))
    return names, "urlscan"


async def src_rapiddns(http: PassiveHttpClient, domain: str, timeout: float) -> tuple[set[str], str]:
    """RapidDNS passive DNS records."""
    r = check_api_resp(
        await http.get(
            f"https://rapiddns.io/subdomain/{domain}?full=1",
            timeout=timeout,
        )
    )
    pattern = re.compile(rf"([a-zA-Z0-9_.-]+\.{re.escape(domain)})", re.I)
    return set(pattern.findall(r.text())), "rapiddns"


async def src_subdomain_center(http: PassiveHttpClient, domain: str, timeout: float) -> tuple[set[str], str]:
    """Subdomain Center (ARPSyndicate) passive DNS/CT API."""
    r = check_api_resp(
        await http.get(
            f"https://api.subdomain.center/?domain={domain}",
            timeout=min(12.0, timeout),
            retries=0,
        )
    )
    data = r.json()
    return ({str(x) for x in data} if isinstance(data, list) else set()), "subdomaincenter"


async def src_anubisdb(http: PassiveHttpClient, domain: str, timeout: float) -> tuple[set[str], str]:
    """AnubisDB passive subdomain feed."""
    r = await http.get(f"https://jldc.me/anubis/subdomains/{domain}", timeout=min(10.0, timeout), retries=0)
    if r.status in (403, 429):
        raise SourceBlocked(r.status)
    if r.status == 404:
        return set(), "anubisdb"
    if r.status == 200:
        try:
            data = r.json()
            if isinstance(data, list):
                return set(data), "anubisdb"
        except Exception:
            pattern = re.compile(rf"([a-zA-Z0-9_.-]+\.{re.escape(domain)})", re.I)
            return set(pattern.findall(r.text())), "anubisdb(html-fallback)"
    raise RuntimeError(f"HTTP {r.status}")


async def src_hackertarget(http: PassiveHttpClient, domain: str, timeout: float) -> tuple[set[str], str]:
    """HackerTarget passive hostsearch API."""
    r = check_api_resp(
        await http.get(
            f"https://api.hackertarget.com/hostsearch/?q={domain}",
            timeout=timeout,
        )
    )
    text = r.text()
    if text.lower().startswith("error") or "API count exceeded" in text:
        raise SourceBlocked(429, "HackerTarget daily API limit exceeded")
    return {line.split(",")[0] for line in text.splitlines() if "," in line}, "hackertarget"


async def src_virustotal(http: PassiveHttpClient, domain: str, timeout: float) -> tuple[set[str], str]:
    """VirusTotal passive subdomains API (requires VT_API_KEY)."""
    api_key = os.environ.get("VT_API_KEY", "").strip()
    if not api_key:
        raise RuntimeError("VT_API_KEY not set")
    r = check_api_resp(
        await http.get(
            f"https://www.virustotal.com/api/v3/domains/{domain}/subdomains?limit=40",
            headers={"x-apikey": api_key},
            timeout=timeout,
        )
    )
    names = {item.get("id", "") for item in r.json().get("data", [])}
    return names, "virustotal"


PASSIVE_SOURCES: list[tuple[str, Callable[[PassiveHttpClient, str, float], Awaitable[tuple[set[str], str]]]]] = [
    ("crt.sh", src_crtsh_with_fallback),
    ("otx", src_otx),
    ("urlscan", src_urlscan),
    ("rapiddns", src_rapiddns),
    ("subdomaincenter", src_subdomain_center),
    ("anubisdb", src_anubisdb),
    ("hackertarget", src_hackertarget),
    ("virustotal", src_virustotal),
]


async def execute_passive_source(
    name: str,
    fn: Callable[[PassiveHttpClient, str, float], Awaitable[tuple[set[str], str]]],
    http: PassiveHttpClient,
    domain: str,
    timeout: float,
    skiplist: SkipList,
) -> tuple[str, set[str], dict[str, Any]]:
    """Run a single passive source with timeout and error isolation."""
    t0 = time.perf_counter()
    log.info(f"[{name}] querying...")
    try:
        raw_names, used_label = await asyncio.wait_for(fn(http, domain, timeout), timeout=timeout + 5.0)
        clean_names = {n for n in (normalize_host(x, domain) for x in raw_names) if n}
        elapsed = round(time.perf_counter() - t0, 2)
        log.good(f"[{used_label}] found {len(clean_names)} subdomains ({elapsed}s)")
        return used_label, clean_names, {
            "status": "ok",
            "effective_source": used_label,
            "count": len(clean_names),
            "seconds": elapsed,
        }
    except SourceBlocked as exc:
        elapsed = round(time.perf_counter() - t0, 2)
        skiplist.mark_unavailable(name, exc.status, str(exc))
        log.warn(f"[{name}] unavailable ({exc}) -> added to skiplist")
        return name, set(), {
            "status": "unavailable",
            "count": 0,
            "error": str(exc),
            "seconds": elapsed,
        }
    except Exception as exc:
        elapsed = round(time.perf_counter() - t0, 2)
        reason = f"timeout ({timeout:.0f}s)" if isinstance(exc, asyncio.TimeoutError) else str(exc)
        status = "skipped" if "VT_API_KEY" in reason else "unavailable"
        hint = SOURCE_HINTS.get(name, "")
        msg = f"[{name}] {status}: {reason}" + (f" ({hint})" if hint else "")
        (log.debug if status == "skipped" else log.warn)(msg)
        return name, set(), {
            "status": status,
            "count": 0,
            "error": reason,
            "seconds": elapsed,
        }


# ============================================================================
# DNS, CNAME TAKEOVER, EMAIL SECURITY & WHOIS
# ============================================================================
async def _dns_query(resolver: dns.asyncresolver.Resolver, name: str, rtype: str) -> list[str]:
    """Execute a single DNS query against public resolvers."""
    try:
        ans = await resolver.resolve(name, rtype)
        return sorted(r.to_text() for r in ans)
    except Exception:
        return []


async def collect_dns_records(domain: str, timeout: float = 3.0) -> dict[str, list[str]]:
    """Collect comprehensive DNS records: A, AAAA, CNAME, MX, NS, TXT, SOA, DMARC, CAA, SRV."""
    resolver = make_resolver(timeout)
    records: dict[str, list[str]] = {}

    async def q_basic(rtype: str) -> None:
        records[rtype] = await _dns_query(resolver, domain, rtype)

    async def q_dmarc() -> None:
        records["DMARC"] = await _dns_query(resolver, f"_dmarc.{domain}", "TXT")

    async def q_srv() -> None:
        res = await asyncio.gather(*(_dns_query(resolver, f"{srv}.{domain}", "SRV") for srv in SRV_SERVICES))
        records["SRV"] = [f"{srv}: {val}" for srv, vals in zip(SRV_SERVICES, res) for val in vals]

    await asyncio.gather(
        *(q_basic(rt) for rt in ("A", "AAAA", "CNAME", "MX", "NS", "TXT", "SOA", "CAA")),
        q_dmarc(),
        q_srv(),
    )
    return records


def parse_spf_record(spf_raw: str) -> dict[str, Any]:
    """Extract IPv4 ranges, IPv6 ranges, includes, and 'all' policy from an SPF TXT record."""
    tokens = spf_raw.split()
    ip4 = [t.split(":", 1)[1] for t in tokens if t.lower().startswith("ip4:") and ":" in t]
    ip6 = [t.split(":", 1)[1] for t in tokens if t.lower().startswith("ip6:") and ":" in t]
    includes = [t.split(":", 1)[1] for t in tokens if t.lower().startswith("include:") and ":" in t]
    all_mech = next((t for t in tokens if t.endswith("all")), "missing")
    return {
        "ip4": ip4,
        "ip6": ip6,
        "includes": includes,
        "all_policy": all_mech,
    }


async def check_email_security(domain: str, dns_data: dict[str, list[str]], timeout: float = 3.0) -> dict[str, Any]:
    """Audit SPF, DMARC, and DKIM DNS records for email spoofing exposure."""
    resolver = make_resolver(timeout)

    spf_records = [t.strip('"') for t in dns_data.get("TXT", []) if "v=spf1" in t.lower()]
    spf_parsed: dict[str, Any] = {}
    if not spf_records:
        spf_status = "missing"
        spf_detail = "No SPF TXT record found (Email spoofing risk)"
    else:
        spf_val = spf_records[0]
        spf_parsed = parse_spf_record(spf_val)
        extra_info: list[str] = []
        if spf_parsed["ip4"]:
            extra_info.append(f"IPv4: {', '.join(spf_parsed['ip4'])}")
        if spf_parsed["includes"]:
            extra_info.append(f"Include: {', '.join(spf_parsed['includes'])}")
        parsed_suffix = f" [{'; '.join(extra_info)}]" if extra_info else ""

        if "+all" in spf_val or "?all" in spf_val:
            spf_status = "weak"
            spf_detail = f"Permissive SPF ({spf_parsed['all_policy']}): {spf_val}{parsed_suffix}"
        elif "~all" in spf_val:
            spf_status = "present (softfail)"
            spf_detail = f"{spf_val}{parsed_suffix}"
        else:
            spf_status = "present"
            spf_detail = f"{spf_val}{parsed_suffix}"

    dmarc_records = [t.strip('"') for t in dns_data.get("DMARC", []) if "v=dmarc1" in t.lower()]
    if not dmarc_records:
        dmarc_status = "missing"
        dmarc_detail = "No _dmarc TXT record found (Email spoofing risk)"
    else:
        dmarc_val = dmarc_records[0]
        if "p=none" in dmarc_val.lower():
            dmarc_status = "weak"
            dmarc_detail = f"Monitoring only (p=none, does not reject): {dmarc_val}"
        else:
            dmarc_status = "present"
            dmarc_detail = dmarc_val

    dkim_tasks = [_dns_query(resolver, f"{sel}._domainkey.{domain}", "TXT") for sel in DKIM_SELECTORS]
    dkim_results = await asyncio.gather(*dkim_tasks)
    found_dkim: list[str] = []
    for sel, vals in zip(DKIM_SELECTORS, dkim_results):
        for v in vals:
            if "v=dkim1" in v.lower() or "p=" in v.lower():
                found_dkim.append(f"{sel}._domainkey: {v[:75]}...")

    if found_dkim:
        dkim_status = "present"
        dkim_detail = "; ".join(found_dkim)
    else:
        dkim_status = "missing"
        dkim_detail = f"Not found across common selectors ({', '.join(DKIM_SELECTORS[:5])}...)"

    spoofing_risk = spf_status == "missing" or dmarc_status == "missing"
    return {
        "spf": {"status": spf_status, "detail": spf_detail, "parsed": spf_parsed},
        "dmarc": {"status": dmarc_status, "detail": dmarc_detail},
        "dkim": {"status": dkim_status, "detail": dkim_detail},
        "spoofing_risk": spoofing_risk,
    }


def detect_passive_cname_takeovers(subdomains: list[dict[str, Any]]) -> list[dict[str, str]]:
    """Passive CNAME takeover detection based purely on DNS CNAME targets."""
    findings: list[dict[str, str]] = []
    for item in subdomains:
        cnames = item.get("cname", [])
        if not cnames:
            continue
        for target in cnames:
            low_target = target.lower().rstrip(".")
            for sig in TAKEOVER_SIGNATURES:
                if any(low_target.endswith(pat) for pat in sig["patterns"]):
                    findings.append({
                        "subdomain": item["name"],
                        "cname": target,
                        "service": sig["service"],
                        "expected_fingerprint": sig["fingerprint"],
                        "dangling_dns": "Yes (No A record)" if not item.get("a") else "No (Resolves to IP)",
                        "status": "Potential Takeover",
                    })
    return findings


async def resolve_host_dns(
    resolver: dns.asyncresolver.Resolver,
    hostname: str,
    sem: asyncio.Semaphore,
) -> dict[str, list[str]]:
    """Minimal passive-safe A and CNAME DNS lookup via public resolvers."""
    async def query_type(rtype: str) -> list[str]:
        try:
            ans = await resolver.resolve(hostname, rtype)
            return sorted(r.to_text().rstrip(".") for r in ans)
        except Exception:
            return []

    async with sem:
        a_recs, cname_recs = await asyncio.gather(query_type("A"), query_type("CNAME"))
    return {"a": a_recs, "cname": cname_recs}


# ============================================================================
# WHOIS LOOKUP (RDAP + PORT 43)
# ============================================================================
WHOIS_KEYS = {
    "registrar": {"registrar", "sponsoring registrar"},
    "creation_date": {"creation date", "created", "registered", "registration date", "domain registered"},
    "expiration_date": {"registry expiry date", "expiration date", "expires", "paid-till", "expiry date"},
    "name_servers": {"name server", "nserver", "nameserver"},
    "status": {"domain status", "status"},
}


def parse_whois_raw(text: str) -> dict[str, list[str]]:
    """Parse key WHOIS fields from raw port 43 output."""
    parsed: dict[str, list[str]] = {}
    for line in text.splitlines():
        if ":" not in line or line.lstrip().startswith(("%", "#", ">>>")):
            continue
        k, v = line.split(":", 1)
        k, v = k.strip().lower(), v.strip()
        if not v:
            continue
        for field_name, aliases in WHOIS_KEYS.items():
            if k in aliases and v not in parsed.setdefault(field_name, []):
                parsed[field_name].append(v)
    return parsed


async def query_whois_port43(server: str, query: str, timeout: float = 8.0) -> str:
    """Query a registry WHOIS server on TCP port 43."""
    reader, writer = await asyncio.wait_for(asyncio.open_connection(server, 43), timeout=timeout)
    try:
        writer.write((query + "\r\n").encode("utf-8"))
        await writer.drain()
        raw = await asyncio.wait_for(reader.read(-1), timeout=timeout)
        return raw.decode("utf-8", "replace")
    finally:
        writer.close()


async def passive_whois_lookup(http: PassiveHttpClient, domain: str) -> dict[str, Any]:
    """Query RDAP and registry WHOIS servers without synthetic DNS fallbacks."""
    tld = domain.rsplit(".", 1)[-1].lower() if "." in domain else ""
    if tld == "az":
        return {
            "unavailable": True,
            "reason": ".az TLD does not expose public Port 43 / RDAP WHOIS (web lookup only at https://whois.az)",
        }

    errors: list[str] = []

    try:
        r = await http.get(f"https://rdap.org/domain/{domain}", timeout=10.0, retries=0)
        if r.status == 200:
            j = r.json()
            out: dict[str, Any] = {"source": "rdap.org"}
            ns = [n.get("ldhName", "").lower() for n in j.get("nameservers", []) if n.get("ldhName")]
            if ns:
                out["name_servers"] = sorted(set(ns))
            for ent in j.get("entities", []):
                if "registrar" in ent.get("roles", []):
                    vcard = (ent.get("vcardArray") or [None, []])[1]
                    for entry in vcard:
                        if entry and entry[0] == "fn":
                            out["registrar"] = [entry[3]]
            for ev in j.get("events", []):
                if ev.get("eventAction") == "registration":
                    out["creation_date"] = [ev.get("eventDate")]
                elif ev.get("eventAction") == "expiration":
                    out["expiration_date"] = [ev.get("eventDate")]
            if len(out) > 1:
                return out
            errors.append("rdap.org: empty registrar/nameserver fields")
        else:
            errors.append(f"rdap.org: HTTP {r.status}")
    except Exception as exc:
        errors.append(f"rdap.org ({type(exc).__name__}: {exc})")

    try:
        iana_raw = await query_whois_port43("whois.iana.org", tld, timeout=6.0)
        m = re.search(r"^whois:\s*(\S+)", iana_raw, re.M | re.I)
        if m:
            whois_srv = m.group(1).strip()
            raw = await query_whois_port43(whois_srv, domain, timeout=8.0)
            parsed = parse_whois_raw(raw)
            if parsed:
                parsed["source"] = f"{whois_srv}:43"
                return parsed
            errors.append(f"{whois_srv}: no WHOIS record returned")
        else:
            errors.append(f"No IANA WHOIS server found for .{tld}")
    except Exception as exc:
        errors.append(f"IANA/Port43 ({type(exc).__name__}: {exc})")

    return {"unavailable": True, "reason": "; ".join(errors)}


# ============================================================================
# HISTORICAL URL DISCOVERY (WAYBACK MACHINE + OTX / COMMONCRAWL FALLBACK)
# ============================================================================
def filter_wayback_urls(raw_urls: list[str], domain: str, source_name: str) -> dict[str, Any]:
    """Filter historical URLs for query parameters, sensitive extensions, and API paths."""
    categories: dict[str, list[str]] = {
        "params": [],
        "extensions": [],
        "api_endpoints": [],
    }
    filtered_unique: list[str] = []
    seen_signatures: set[tuple[Any, ...]] = set()

    for raw_u in raw_urls:
        u = raw_u.strip()
        if not u:
            continue
        try:
            parsed = urlparse(u)
        except ValueError:
            continue

        host = (parsed.hostname or "").lower()
        if not host or not in_scope(host, domain):
            continue

        path_low = parsed.path.lower()
        matched_cats: list[str] = []

        if parsed.query and "=" in parsed.query:
            matched_cats.append("params")
        if path_low.endswith(INTERESTING_EXTS):
            matched_cats.append("extensions")
        if API_PATH_RE.search(path_low):
            matched_cats.append("api_endpoints")

        if not matched_cats:
            continue

        param_keys = tuple(sorted({k for k, _ in parse_qsl(parsed.query, keep_blank_values=True)}))
        sig = (host, parsed.path, param_keys)
        if sig in seen_signatures:
            continue
        seen_signatures.add(sig)

        filtered_unique.append(u)
        for cat in matched_cats:
            categories[cat].append(u)

    return {
        "source": source_name,
        "raw_count": len(raw_urls),
        "filtered_count": len(filtered_unique),
        "urls": filtered_unique,
        "categories": categories,
    }


async def collect_historical_urls(http: PassiveHttpClient, domain: str) -> dict[str, Any]:
    """Query Wayback Machine CDX API with automatic OTX URL List and CommonCrawl fallbacks."""
    raw_urls: list[str] = []
    sources_used: list[str] = []

    cdx_url = (
        f"http://web.archive.org/cdx/search/cdx?url=*.{domain}/*"
        f"&output=json&fl=original&collapse=urlkey&limit={CONFIG['wayback_limit']}"
    )
    log.info("Querying Wayback Machine CDX API...")
    r_wb = await http.get(cdx_url, timeout=CONFIG["wayback_timeout"], retries=0)
    if r_wb.status == 200:
        try:
            rows = r_wb.json()
            wb_urls = [row[0] for row in rows[1:] if isinstance(row, list) and row]
            if wb_urls:
                raw_urls.extend(wb_urls)
                sources_used.append("wayback-cdx")
        except Exception as exc:
            log.warn(f"Wayback JSON parse error: {exc}")
    else:
        log.warn(f"Wayback CDX unavailable (HTTP {r_wb.status or r_wb.error}), trying OTX / CommonCrawl fallbacks...")

    if len(raw_urls) < 5:
        otx_headers = {"X-OTX-API-KEY": os.environ["OTX_API_KEY"]} if os.environ.get("OTX_API_KEY") else None
        r_otx = await http.get(
            f"https://otx.alienvault.com/api/v1/indicators/domain/{domain}/url_list?limit=500&page=1",
            headers=otx_headers,
            timeout=12.0,
            retries=0,
        )
        if r_otx.status == 200:
            try:
                url_items = r_otx.json().get("url_list", [])
                otx_urls = [u.get("url", "") for u in url_items if u.get("url")]
                if otx_urls:
                    raw_urls.extend(otx_urls)
                    sources_used.append("otx-url-list")
            except Exception:
                pass

    if len(raw_urls) < 5:
        r_cc = await http.get(
            f"https://index.commoncrawl.org/CC-MAIN-2026-49-index?url=*.{domain}/*&output=json&limit=2000",
            timeout=15.0,
            retries=0,
        )
        if r_cc.status == 200:
            cc_urls: list[str] = []
            for line in r_cc.text().splitlines():
                try:
                    obj = json.loads(line)
                    if obj.get("url"):
                        cc_urls.append(obj["url"])
                except Exception:
                    continue
            if cc_urls:
                raw_urls.extend(cc_urls)
                sources_used.append("commoncrawl")

    source_label = "+".join(sources_used) if sources_used else "none"
    result = filter_wayback_urls(raw_urls, domain, source_label)
    log.good(
        f"Historical URLs ({source_label}): {result['raw_count']} raw -> {result['filtered_count']} unique filtered "
        f"(params={len(result['categories']['params'])}, "
        f"ext={len(result['categories']['extensions'])}, "
        f"api={len(result['categories']['api_endpoints'])})"
    )
    return result


# ============================================================================
# GITHUB & GOOGLE DORKING
# ============================================================================
async def run_github_dorking(http: PassiveHttpClient, domain: str) -> dict[str, Any]:
    """Search GitHub Code API when GITHUB_TOKEN is set, or generate ready-to-use dork URLs."""
    dork_queries = [
        ("Secrets/Credentials", f'"{domain}" ("api_key" OR "secret" OR "password")'),
        ("AWS Secret Key", f'"{domain}" "AWS_SECRET_ACCESS_KEY"'),
        ("Internal/Staging", f'"{domain}" ("internal" OR "staging")'),
    ]

    dork_links = [
        {
            "pattern": label,
            "query": q,
            "search_url": f"https://github.com/search?q={quote(q)}&type=code",
        }
        for label, q in dork_queries
    ]

    token = os.environ.get("GITHUB_TOKEN", "").strip()
    if not token:
        log.info("GITHUB_TOKEN not set — generated clickable GitHub Code Search URLs.")
        return {"mode": "url_generation", "findings": [], "dork_links": dork_links}

    headers = {
        "Accept": "application/vnd.github+json",
        "Authorization": f"Bearer {token}",
    }
    findings: list[dict[str, str]] = []
    seen_files: set[str] = set()

    for label, query in dork_queries:
        api_url = f"https://api.github.com/search/code?q={quote(query)}&per_page=15"
        r = await http.get(api_url, headers=headers, timeout=15.0, retries=0)
        if r.error or r.status != 200:
            log.warn(f"GitHub API ({label}): {r.error or f'HTTP {r.status}'}")
            if r.status in (401, 403, 429):
                break
            continue

        for item in r.json().get("items", []):
            html_url = item.get("html_url", "")
            if html_url in seen_files:
                continue
            seen_files.add(html_url)
            findings.append({
                "pattern": label,
                "repo": item.get("repository", {}).get("full_name", "unknown"),
                "path": item.get("path", ""),
                "url": html_url,
            })
        await asyncio.sleep(1.5)

    log.good(f"GitHub Dorking (API): {len(findings)} matches found")
    return {"mode": "api_search", "findings": findings, "dork_links": dork_links}


def generate_google_dorks(domain: str) -> list[dict[str, str]]:
    """Generate passive Google Dork queries and search links for the target domain."""
    raw_dorks = [
        ("Sensitive PDF documents", f"site:{domain} filetype:pdf"),
        ("Admin panels", f"site:{domain} inurl:admin"),
        ("Exposed SQL / ENV / LOG files", f"site:{domain} ext:sql OR ext:env OR ext:log"),
        ("Leaked credentials on GitHub", f'site:github.com "{domain}" "password"'),
    ]
    return [
        {
            "category": title,
            "dork": dork,
            "search_url": f"https://www.google.com/search?q={quote(dork)}",
        }
        for title, dork in raw_dorks
    ]


# ============================================================================
# ASN / IP GROUPING & SHODAN INTERNETDB ENRICHMENT
# ============================================================================
async def lookup_ip_asn(http: PassiveHttpClient, ip: str) -> dict[str, str]:
    """Resolve IP ASN and network organization via RIPEstat / ARIN RDAP."""
    r = await http.get(
        f"https://stat.ripe.net/data/network-info/data.json?resource={ip}",
        timeout=8.0,
        retries=0,
    )
    if r.status == 200:
        try:
            j = r.json().get("data", {})
            asns = j.get("asns") or []
            prefix = j.get("prefix", "")
            if asns:
                asn_num = f"AS{asns[0]}"
                org_name = prefix
                r_ov = await http.get(
                    f"https://stat.ripe.net/data/as-overview/data.json?resource={asn_num}",
                    timeout=6.0,
                    retries=0,
                )
                if r_ov.status == 200:
                    holder = r_ov.json().get("data", {}).get("holder", "")
                    if holder:
                        org_name = holder
                return {"ip": ip, "asn": asn_num, "org": org_name or "Unknown", "prefix": prefix}
        except Exception:
            pass

    r_arin = await http.get(f"https://rdap.arin.net/registry/ip/{ip}", timeout=8.0, retries=0)
    if r_arin.status == 200:
        try:
            j = r_arin.json()
            return {
                "ip": ip,
                "asn": j.get("handle", "Unknown"),
                "org": j.get("name", "ARIN-NET"),
                "prefix": j.get("startAddress", ""),
            }
        except Exception:
            pass

    return {"ip": ip, "asn": "Unknown", "org": "Lookup failed", "prefix": "-"}


async def lookup_shodan_internetdb(http: PassiveHttpClient, ip: str) -> dict[str, Any]:
    """Query Shodan InternetDB (free, keyless) for passive open port and CVE intelligence."""
    r = await http.get(f"https://internetdb.shodan.io/{ip}", timeout=8.0, retries=0)
    if r.status == 200:
        try:
            data = r.json()
            return {
                "ip": ip,
                "ports": sorted(data.get("ports", [])),
                "vulns": sorted(data.get("vulns", [])),
                "cpes": data.get("cpes", []),
                "hostnames": data.get("hostnames", []),
                "tags": data.get("tags", []),
            }
        except Exception:
            pass
    return {"ip": ip, "ports": [], "vulns": [], "cpes": [], "hostnames": [], "tags": []}


async def enrich_ips_passive(
    http: PassiveHttpClient,
    root_ips: list[str],
    subdomain_items: list[dict[str, Any]],
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Enrich all unique resolved IPs with ASN ownership and Shodan InternetDB records."""
    ip_to_hosts: dict[str, set[str]] = {}
    for rip in root_ips:
        ip_to_hosts.setdefault(rip, set()).add("@ (root)")
    for item in subdomain_items:
        for ip in item.get("a", []):
            ip_to_hosts.setdefault(ip, set()).add(item["name"])

    unique_ips = sorted(ip_to_hosts.keys())[:CONFIG["max_enrich_ips"]]
    if not unique_ips:
        return {"groups": [], "ip_asn_map": {}, "root_asns": []}, []

    log.info(f"Enriching {len(unique_ips)} unique IPs via RIPE/ARIN ASN and Shodan InternetDB...")
    asn_infos, shodan_infos = await asyncio.gather(
        asyncio.gather(*(lookup_ip_asn(http, ip) for ip in unique_ips)),
        asyncio.gather(*(lookup_shodan_internetdb(http, ip) for ip in unique_ips)),
    )

    ip_asn_map: dict[str, dict[str, str]] = {info["ip"]: info for info in asn_infos}
    root_asns = sorted({
        ip_asn_map[rip]["asn"]
        for rip in root_ips
        if rip in ip_asn_map and ip_asn_map[rip]["asn"] != "Unknown"
    })

    grouped: dict[str, dict[str, Any]] = {}
    for ip in unique_ips:
        info = ip_asn_map[ip]
        asn = info["asn"]
        grp = grouped.setdefault(asn, {
            "asn": asn,
            "org": info["org"],
            "ips": [],
            "hosts": set(),
            "different_from_root": bool(root_asns and asn != "Unknown" and asn not in root_asns),
        })
        grp["ips"].append(ip)
        grp["hosts"].update(ip_to_hosts[ip])

    groups_list: list[dict[str, Any]] = []
    for asn, grp in sorted(grouped.items(), key=lambda x: len(x[1]["hosts"]), reverse=True):
        groups_list.append({
            "asn": grp["asn"],
            "org": grp["org"],
            "ips": sorted(grp["ips"]),
            "hosts": sorted(grp["hosts"]),
            "host_count": len(grp["hosts"]),
            "different_from_root": grp["different_from_root"],
        })

    enriched_shodan: list[dict[str, Any]] = []
    for s_info in shodan_infos:
        s_info["related_subdomains"] = sorted(ip_to_hosts.get(s_info["ip"], []))
        if s_info["ports"] or s_info["vulns"]:
            enriched_shodan.append(s_info)

    diff_count = sum(1 for g in groups_list if g["different_from_root"])
    log.good(
        f"IP Enrichment: {len(groups_list)} ASN(s) ({diff_count} external), "
        f"{len(enriched_shodan)} IP(s) found in Shodan InternetDB"
    )
    return {
        "root_asns": root_asns,
        "ip_asn_map": ip_asn_map,
        "groups": groups_list,
    }, enriched_shodan


# ============================================================================
# TERMINAL OUTPUT & REPORT EXPORT
# ============================================================================
def render_passive_tables(data: dict[str, Any]) -> None:
    """Render structured passive reconnaissance tables using Rich."""
    target_domain = data["target"]

    # 1. DNS Records
    if data.get("dns"):
        t = Table(title="DNS Records", header_style="bold cyan")
        t.add_column("Record Type", style="bold")
        t.add_column("Value", overflow="fold")
        for rtype, vals in data["dns"].items():
            for v in vals:
                t.add_row(rtype, v)
        console.print(t)

    # 2. WHOIS
    if "whois" in data:
        w = data["whois"]
        if w.get("unavailable"):
            console.print(Text(f"WHOIS: unavailable ({w.get('reason', 'unknown')})", style="yellow"))
        else:
            t = Table(title=f"WHOIS ({w.get('source', 'registry')})", header_style="bold cyan")
            t.add_column("Field", style="bold")
            t.add_column("Value", overflow="fold")
            for k, v in w.items():
                if k != "source" and v:
                    t.add_row(k, ", ".join(v) if isinstance(v, list) else str(v))
            console.print(t)

    # 3. Email Security (SPF / DMARC / DKIM)
    if data.get("email_security"):
        es = data["email_security"]
        t = Table(title="Email Security (SPF / DMARC / DKIM)", header_style="bold cyan")
        t.add_column("Protocol", style="bold")
        t.add_column("Status")
        t.add_column("Details", overflow="fold")
        for proto in ("spf", "dmarc", "dkim"):
            st = es[proto]["status"]
            style = "green" if st.startswith("present") else ("yellow" if st == "weak" else "bold red")
            t.add_row(proto.upper(), Text(st, style=style), es[proto]["detail"])
        console.print(t)
        if es.get("spoofing_risk"):
            console.print(Text("[!] WARNING: Missing SPF or DMARC — domain is vulnerable to email spoofing.", style="bold red"))

    # 4. Subdomains
    sub = data.get("subdomains")
    if sub and sub.get("items"):
        tot = sub["totals"]
        t = Table(
            title=f"Subdomains (Live DNS: {tot['live_dns']}/{tot['discovered']})",
            header_style="bold green",
        )
        t.add_column("Subdomain", overflow="fold")
        t.add_column("Status")
        t.add_column("A (IP)", overflow="fold")
        t.add_column("CNAME Target", overflow="fold")
        t.add_column("Sources", overflow="fold")

        for item in sub["items"]:
            live = item["live_dns"]
            st_txt = Text("live (DNS)", style="green") if live else Text("unresolved", style="dim")

            if item["cname"]:
                cname_parts: list[str] = []
                is_external = False
                for cn in item["cname"]:
                    if in_scope(cn, target_domain):
                        cname_parts.append(f"{cn} (internal)")
                    else:
                        cname_parts.append(cn)
                        is_external = True
                cname_txt = Text(", ".join(cname_parts), style="bold yellow" if is_external else "cyan")
            else:
                cname_txt = Text("-")

            t.add_row(
                Text(item["name"], style="" if live else "dim"),
                st_txt,
                ", ".join(item["a"]) or "-",
                cname_txt,
                ", ".join(item["sources"]),
            )
        console.print(t)

    # 5. CNAME Takeover Analysis
    if "takeovers" in data:
        if data["takeovers"]:
            t = Table(title="Potential CNAME Takeover (Passive Analysis)", header_style="bold red")
            t.add_column("Subdomain", overflow="fold")
            t.add_column("CNAME Target", overflow="fold")
            t.add_column("Service")
            t.add_column("Dangling DNS")
            t.add_column("Expected Fingerprint")
            for tk in data["takeovers"]:
                t.add_row(
                    tk["subdomain"],
                    tk["cname"],
                    Text(tk["service"], style="bold yellow"),
                    tk["dangling_dns"],
                    tk["expected_fingerprint"],
                )
            console.print(t)
        else:
            console.print(Text("CNAME Takeover: no vulnerable cloud CNAME patterns detected.", style="dim"))

    # 6. ASN Grouping
    asn_data = data.get("asn_groups")
    if asn_data and asn_data.get("groups"):
        t = Table(title="ASN / IP Grouping (RIPE / ARIN)", header_style="bold cyan")
        t.add_column("ASN", style="bold")
        t.add_column("Organization", overflow="fold")
        t.add_column("IPs", overflow="fold")
        t.add_column("Hosts", justify="right")
        t.add_column("Classification")
        for grp in asn_data["groups"]:
            note = (
                Text("EXTERNAL ASN (3rd-party SaaS / Cloud)", style="bold yellow")
                if grp["different_from_root"]
                else Text("Primary Domain ASN", style="green")
            )
            t.add_row(
                grp["asn"],
                grp["org"],
                ", ".join(grp["ips"][:6]) + ("..." if len(grp["ips"]) > 6 else ""),
                str(grp["host_count"]),
                note,
            )
        console.print(t)

    # 7. Shodan InternetDB
    if data.get("shodan_internetdb"):
        t = Table(title="Shodan InternetDB (Passive IP Intelligence)", header_style="bold cyan")
        t.add_column("IP", style="bold")
        t.add_column("Associated Hosts", overflow="fold")
        t.add_column("Known Ports", overflow="fold")
        t.add_column("Known CVEs", overflow="fold")
        for s in data["shodan_internetdb"]:
            ports_str = ", ".join(map(str, s["ports"])) or "-"
            vulns_str = ", ".join(s["vulns"][:10]) + ("..." if len(s["vulns"]) > 10 else "") if s["vulns"] else "-"
            t.add_row(
                s["ip"],
                ", ".join(s.get("related_subdomains", [])),
                ports_str,
                Text(vulns_str, style="bold red" if s["vulns"] else "dim"),
            )
        console.print(t)

    # 8. Historical URLs
    wb = data.get("wayback")
    if wb:
        t = Table(
            title=f"Historical URLs ({wb['source']}: {wb['filtered_count']} filtered / {wb['raw_count']} raw)",
            header_style="bold cyan",
        )
        t.add_column("Category", style="bold")
        t.add_column("Count", justify="right")
        t.add_column("Sample URL", overflow="fold")
        for cat_key, cat_label in (
            ("params", "Parameterized (?param=)"),
            ("extensions", "Files (.js/.json/.xml)"),
            ("api_endpoints", "API Endpoints (/api/, /v1/, /graphql)"),
        ):
            urls_list = wb["categories"].get(cat_key, [])
            t.add_row(cat_label, str(len(urls_list)), urls_list[0] if urls_list else "-")
        console.print(t)

    # 9. GitHub Dorks
    gh = data.get("github")
    if gh:
        if gh["findings"]:
            t = Table(title=f"GitHub Findings ({len(gh['findings'])})", header_style="bold yellow")
            t.add_column("Pattern")
            t.add_column("Repository", overflow="fold")
            t.add_column("Path", overflow="fold")
            for f in gh["findings"]:
                t.add_row(f["pattern"], f["repo"], f["path"])
            console.print(t)
        else:
            t = Table(title="GitHub Dorks (Passive Search Queries)", header_style="bold cyan")
            t.add_column("Category")
            t.add_column("Dork Query", overflow="fold")
            for dl in gh.get("dork_links", []):
                t.add_row(dl["pattern"], dl["query"])
            console.print(t)

    # 10. Google Dorks
    if data.get("google_dorks"):
        t = Table(title="Google Dorks (Passive Recon Queries)", header_style="bold cyan")
        t.add_column("Category")
        t.add_column("Dork Query", overflow="fold")
        for d in data["google_dorks"]:
            t.add_row(d["category"], d["dork"])
        console.print(t)


def write_markdown_report(data: dict[str, Any], path: str) -> None:
    """Export complete passive reconnaissance findings to Markdown."""
    lines = [
        f"# {TOOL_NAME} — Passive Reconnaissance Report",
        "",
        f"- **Target:** `{data['target']}`",
        f"- **Timestamp:** {data['started']}",
        f"- **Mode:** 100% Passive Recon (Zero direct HTTP/TCP packets sent to target)",
        "",
    ]

    if data.get("dns"):
        lines += ["## 1. DNS Records", "", "| Type | Value |", "|---|---|"]
        for rt, vals in data["dns"].items():
            for v in vals:
                lines.append(f"| {rt} | `{v}` |")
        lines.append("")

    if data.get("email_security"):
        es = data["email_security"]
        lines += [
            "## 2. Email Security (SPF / DMARC / DKIM)",
            "",
            "| Protocol | Status | Details |",
            "|---|---|---|",
            f"| SPF | **{es['spf']['status']}** | `{es['spf']['detail']}` |",
            f"| DMARC | **{es['dmarc']['status']}** | `{es['dmarc']['detail']}` |",
            f"| DKIM | **{es['dkim']['status']}** | `{es['dkim']['detail']}` |",
            "",
        ]

    sub = data.get("subdomains")
    if sub:
        tot = sub["totals"]
        lines += [
            "## 3. Subdomains",
            "",
            f"Discovered **{tot['discovered']}** unique subdomains (**{tot['live_dns']}** live in DNS).",
            "",
            "| Source | Status | Count | Duration |",
            "|---|---|---|---|",
        ]
        for src_name, st in sub["sources"].items():
            lines.append(f"| {src_name} | {st['status']} | {st['count']} | {st['seconds']}s |")
        lines += ["", "| Subdomain | A | CNAME | Sources |", "|---|---|---|---|"]
        for it in sub["items"]:
            if it["live_dns"]:
                lines.append(
                    f"| `{it['name']}` | {', '.join(it['a']) or '-'} | "
                    f"{', '.join(it['cname']) or '-'} | {', '.join(it['sources'])} |"
                )
        lines.append("")

    if data.get("takeovers"):
        lines += [
            "## 4. Potential CNAME Takeovers",
            "",
            "| Subdomain | CNAME | Service | Dangling DNS |",
            "|---|---|---|---|",
        ]
        for tk in data["takeovers"]:
            lines.append(f"| `{tk['subdomain']}` | `{tk['cname']}` | {tk['service']} | {tk['dangling_dns']} |")
        lines.append("")

    asn_data = data.get("asn_groups")
    if asn_data and asn_data.get("groups"):
        lines += [
            "## 5. ASN / IP Grouping",
            "",
            "| ASN | Organization | IPs | Hosts | External ASN? |",
            "|---|---|---|---|---|",
        ]
        for g in asn_data["groups"]:
            flag = "Yes" if g["different_from_root"] else "No"
            lines.append(f"| {g['asn']} | {g['org']} | {len(g['ips'])} | {g['host_count']} | {flag} |")
        lines.append("")

    if data.get("shodan_internetdb"):
        lines += [
            "## 6. Shodan InternetDB (Passive IP Intelligence)",
            "",
            "| IP | Hosts | Ports | CVEs |",
            "|---|---|---|---|",
        ]
        for s in data["shodan_internetdb"]:
            lines.append(
                f"| `{s['ip']}` | {', '.join(s.get('related_subdomains', []))} | "
                f"{', '.join(map(str, s['ports'])) or '-'} | {', '.join(s['vulns']) or '-'} |"
            )
        lines.append("")

    if data.get("wayback"):
        wb = data["wayback"]
        lines += [
            f"## 7. Historical URLs ({wb['source']})",
            "",
            f"- Total raw URLs: **{wb['raw_count']}**",
            f"- Filtered interesting URLs: **{wb['filtered_count']}**",
            "",
        ]

    gh = data.get("github")
    if gh:
        lines += ["## 8. GitHub Dorking", ""]
        if gh["findings"]:
            for gf in gh["findings"]:
                lines.append(f"- **[{gf['pattern']}]** `{gf['repo']}` — `{gf['path']}` ({gf['url']})")
        else:
            for dl in gh.get("dork_links", []):
                lines.append(f"- **{dl['pattern']}:** `{dl['query']}` -> {dl['search_url']}")
        lines.append("")

    if data.get("google_dorks"):
        lines += ["## 9. Google Dorks", ""]
        for d in data["google_dorks"]:
            lines.append(f"- **{d['category']}:** `{d['dork']}`")
        lines.append("")

    lines += ["---", f"Total execution time: **{data.get('total_seconds', 0)}s**", ""]
    ensure_parent(path)
    with open(path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines))


def save_all_outputs(data: dict[str, Any], out_dir: str) -> list[str]:
    """Save structured artifacts to the output directory."""
    os.makedirs(out_dir, exist_ok=True)
    created: list[str] = []

    json_path = os.path.join(out_dir, "results.json")
    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=False, default=str)
    created.append(json_path)

    if data.get("subdomains"):
        subs_path = os.path.join(out_dir, "subdomains.txt")
        unique_subs = sorted({i["name"] for i in data["subdomains"]["items"]})
        write_lines(subs_path, unique_subs)
        created.append(f"{subs_path} ({len(unique_subs)} subdomains)")

    if data.get("wayback") and data["wayback"].get("urls"):
        urls_path = os.path.join(out_dir, "urls.txt")
        wb_urls = sorted(data["wayback"]["urls"])
        write_lines(urls_path, wb_urls)
        created.append(f"{urls_path} ({len(wb_urls)} URLs)")

    dork_lines: list[str] = []
    if data.get("google_dorks"):
        dork_lines.append("=== GOOGLE DORKS ===")
        for d in data["google_dorks"]:
            dork_lines.append(f"# {d['category']}\n{d['dork']}\n{d['search_url']}\n")
    if data.get("github") and data["github"].get("dork_links"):
        dork_lines.append("=== GITHUB DORKS ===")
        for g in data["github"]["dork_links"]:
            dork_lines.append(f"# {g['pattern']}\n{g['query']}\n{g['search_url']}\n")
    if dork_lines:
        dorks_path = os.path.join(out_dir, "dorks.txt")
        write_lines(dorks_path, dork_lines)
        created.append(dorks_path)

    if data.get("github") and data["github"].get("findings"):
        gh_path = os.path.join(out_dir, "github_findings.txt")
        gh_lines = [f"[{g['pattern']}] {g['repo']} | {g['path']} | {g['url']}" for g in data["github"]["findings"]]
        write_lines(gh_path, gh_lines)
        created.append(f"{gh_path} ({len(gh_lines)} findings)")

    if data.get("shodan_internetdb"):
        sh_path = os.path.join(out_dir, "shodan_internetdb.txt")
        sh_lines = [
            f"{s['ip']} | Hosts: {', '.join(s.get('related_subdomains', []))} | "
            f"Ports: {s['ports']} | CVEs: {s['vulns']}"
            for s in data["shodan_internetdb"]
        ]
        write_lines(sh_path, sh_lines)
        created.append(f"{sh_path} ({len(sh_lines)} IPs)")

    report_path = os.path.join(out_dir, "report.md")
    write_markdown_report(data, report_path)
    created.append(report_path)

    return created


def print_summary(data: dict[str, Any], created_files: list[str], total_sec: float) -> None:
    """Display final summary table and generated file list."""
    console.rule("[bold magenta]PASSIVE RECON SUMMARY")
    t = Table(title=f"SUMMARY — {data['target']}", header_style="bold magenta")
    t.add_column("Metric", style="bold")
    t.add_column("Result")

    sub = data.get("subdomains")
    if sub:
        tot = sub["totals"]
        t.add_row("Subdomains", f"{tot['discovered']} unique | {tot['live_dns']} live (DNS A/CNAME)")
    if "takeovers" in data:
        t.add_row("Potential CNAME Takeovers", str(len(data["takeovers"])))
    if data.get("email_security"):
        es = data["email_security"]
        t.add_row(
            "Email Security",
            f"SPF={es['spf']['status']} | DMARC={es['dmarc']['status']} | DKIM={es['dkim']['status']}",
        )
    if data.get("asn_groups"):
        grps = data["asn_groups"]["groups"]
        diff = sum(1 for g in grps if g["different_from_root"])
        t.add_row("ASN Groups", f"{len(grps)} unique ASN(s) ({diff} external/3rd-party)")
    if "shodan_internetdb" in data:
        t.add_row("Shodan InternetDB", f"{len(data['shodan_internetdb'])} IP(s) with port/CVE data")
    if data.get("wayback"):
        t.add_row("Historical URLs", f"{data['wayback']['filtered_count']} filtered ({data['wayback']['source']})")
    if data.get("github"):
        gh = data["github"]
        t.add_row("GitHub Dorking", f"{len(gh['findings'])} API matches | {len(gh['dork_links'])} dork URLs")
    if data.get("google_dorks"):
        t.add_row("Google Dorks", f"{len(data['google_dorks'])} queries generated")

    console.print(t)

    if created_files:
        console.print(Panel("\n".join(created_files), title="Generated Artifacts", border_style="green"))
    console.print(f"\n[bold bright_cyan]Total passive execution time: {total_sec:.2f}s[/bold bright_cyan]")


# ============================================================================
# MAIN ASYNC ORCHESTRATOR
# ============================================================================
async def run_passive_recon(args: argparse.Namespace) -> dict[str, Any]:
    """Orchestrate all passive reconnaissance modules concurrently."""
    target = args.target
    data: dict[str, Any] = {
        "target": target,
        "tool": TOOL_NAME,
        "author": AUTHOR,
        "mode": "passive_only",
        "started": time.strftime("%Y-%m-%d %H:%M:%S"),
    }

    skiplist_path = os.path.join(args.output_dir, "skiplist.json")
    skiplist = SkipList(skiplist_path, CONFIG["skiplist_ttl"])
    if args.reset_skiplist:
        skiplist.reset()
        log.info("Skiplist reset.")

    connector = aiohttp.TCPConnector(limit=50, ssl=True)
    async with aiohttp.ClientSession(connector=connector) as session:
        http = PassiveHttpClient(
            session=session,
            target_domain=target,
            proxy=args.proxy,
            concurrency=args.concurrency,
        )

        # 1. DNS Records, Email Security & WHOIS
        console.rule("[bold cyan]1. DNS, Email Security & WHOIS (Passive)")
        with timed("DNS + Email Security + WHOIS"):
            dns_task = collect_dns_records(target, timeout=args.dns_timeout)
            whois_task = passive_whois_lookup(http, target)
            data["dns"], data["whois"] = await asyncio.gather(dns_task, whois_task)
            log.good(f"DNS: collected {sum(len(v) for v in data['dns'].values())} records")

            data["email_security"] = await check_email_security(target, data["dns"], timeout=args.dns_timeout)
            if data["whois"].get("unavailable"):
                log.warn(f"WHOIS: unavailable ({data['whois']['reason']})")
            else:
                log.good(f"WHOIS retrieved ({data['whois'].get('source')})")

        # 2. Passive Subdomain Enumeration
        console.rule("[bold cyan]2. Passive Subdomain Enumeration")
        with timed("Subdomain Enumeration"):
            user_skipped = {s.lower() for s in args.skip_source}
            tasks = []
            source_stats: dict[str, dict[str, Any]] = {}

            for src_name, src_fn in PASSIVE_SOURCES:
                if src_name.lower() in user_skipped:
                    source_stats[src_name] = {"status": "skipped", "count": 0, "seconds": 0}
                    log.info(f"[{src_name}] skipped via --skip-source")
                    continue
                skip_info = skiplist.is_skipped(src_name)
                if skip_info:
                    source_stats[src_name] = {
                        "status": "skipped",
                        "count": 0,
                        "seconds": 0,
                        "error": f"skiplist (HTTP {skip_info.get('status')})",
                    }
                    log.info(f"[{src_name}] skipped via skiplist (HTTP {skip_info.get('status')})")
                    continue
                tasks.append(execute_passive_source(src_name, src_fn, http, target, args.source_timeout, skiplist))

            results = await asyncio.gather(*tasks) if tasks else []
            merged_subs: dict[str, set[str]] = {}
            for effective_name, names_set, stat in results:
                source_stats[effective_name] = stat
                for sub_name in names_set:
                    merged_subs.setdefault(sub_name, set()).add(effective_name)

            log.info(f"Resolving DNS A/CNAME records for {len(merged_subs)} unique subdomains...")
            resolver = make_resolver(args.dns_timeout)
            dns_sem = asyncio.Semaphore(args.dns_concurrency)
            sorted_names = sorted(merged_subs.keys())
            dns_records_list = await asyncio.gather(
                *(resolve_host_dns(resolver, host, dns_sem) for host in sorted_names)
            )

            sub_items: list[dict[str, Any]] = []
            live_dns_count = 0
            for host, rec in zip(sorted_names, dns_records_list):
                is_live = bool(rec["a"] or rec["cname"])
                if is_live:
                    live_dns_count += 1
                sub_items.append({
                    "name": host,
                    "live_dns": is_live,
                    "a": rec["a"],
                    "cname": rec["cname"],
                    "sources": sorted(merged_subs[host]),
                })

            data["subdomains"] = {
                "sources": source_stats,
                "totals": {
                    "discovered": len(sub_items),
                    "live_dns": live_dns_count,
                    "unresolved": len(sub_items) - live_dns_count,
                },
                "items": sub_items,
            }
            log.good(f"Subdomains: {len(sub_items)} unique, {live_dns_count} live in DNS")

        # 3. CNAME Takeover Analysis
        with timed("CNAME Takeover Analysis"):
            data["takeovers"] = detect_passive_cname_takeovers(sub_items)
            if data["takeovers"]:
                log.warn(f"CNAME Takeover: {len(data['takeovers'])} potential candidate(s) found!")

        # 4. ASN / IP Grouping & Shodan InternetDB
        console.rule("[bold cyan]3. ASN / IP Grouping & Shodan InternetDB")
        with timed("IP Enrichment (ASN + Shodan)"):
            root_ips = data["dns"].get("A", [])
            data["asn_groups"], data["shodan_internetdb"] = await enrich_ips_passive(http, root_ips, sub_items)
            ip_asn_map = data["asn_groups"].get("ip_asn_map", {})
            for item in sub_items:
                item["asns"] = sorted({ip_asn_map[ip]["asn"] for ip in item["a"] if ip in ip_asn_map})

        # 5. Historical URL Discovery
        if not args.no_wayback:
            console.rule("[bold cyan]4. Historical URL Discovery (Wayback / OTX / CommonCrawl)")
            with timed("Historical URL Discovery"):
                try:
                    data["wayback"] = await collect_historical_urls(http, target)
                except Exception as exc:
                    log.warn(f"Historical URL module failed: {exc}")

        # 6. GitHub Dorking
        if not args.no_github:
            console.rule("[bold cyan]5. GitHub Dorking")
            with timed("GitHub Dorking"):
                try:
                    data["github"] = await run_github_dorking(http, target)
                except Exception as exc:
                    log.warn(f"GitHub Dorking failed: {exc}")

        # 7. Google Dorking
        if not args.no_dorks:
            with timed("Google Dorks"):
                data["google_dorks"] = generate_google_dorks(target)
                log.good(f"Google Dorks: generated {len(data['google_dorks'])} queries")

        data["api_http_stats"] = dict(http.stats)

    return data


# ============================================================================
# CLI ARGUMENTS & ENTRYPOINT
# ============================================================================
def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    """Parse command-line arguments."""
    parser = argparse.ArgumentParser(
        description=f"{TOOL_NAME} — Pure Passive Bug Bounty Reconnaissance Tool"
    )
    parser.add_argument("target", help="Target domain name (e.g., example.com)")
    parser.add_argument(
        "--skip-source",
        action="append",
        default=[],
        metavar="NAME",
        help=f"Skip passive source ({', '.join(name for name, _ in PASSIVE_SOURCES)})",
    )
    parser.add_argument("--no-wayback", action="store_true", help="Skip historical URL discovery")
    parser.add_argument("--no-github", action="store_true", help="Skip GitHub dorking")
    parser.add_argument("--no-dorks", action="store_true", help="Skip Google Dork generation")
    parser.add_argument(
        "--output-dir",
        default="xudumanirecon_output",
        metavar="PATH",
        help="Output directory (default: xudumanirecon_output)",
    )
    parser.add_argument("--verbose", action="store_true", help="Enable verbose debug output")
    parser.add_argument("--reset-skiplist", action="store_true", help="Reset cached 403/429 source skiplist")
    parser.add_argument("--source-timeout", type=float, default=CONFIG["source_timeout"], help="Per-source timeout in seconds (default: 20)")
    parser.add_argument("--dns-timeout", type=float, default=3.0, help="DNS resolver timeout in seconds (default: 3)")
    parser.add_argument("--dns-concurrency", type=int, default=150, help="Max concurrent DNS queries (default: 150)")
    parser.add_argument("--concurrency", type=int, default=20, help="Max concurrent third-party API requests (default: 20)")
    parser.add_argument("--proxy", metavar="URL", help="HTTP proxy for third-party API requests")
    parser.add_argument("--no-banner", action="store_true", help="Suppress startup banner")

    args = parser.parse_args(argv)
    args.target = clean_target(args.target)
    if is_ip(args.target):
        parser.error("Only domain names are supported for passive reconnaissance.")
    return args


def main() -> None:
    """Application entrypoint."""
    args = parse_args()
    log.verbose = args.verbose

    timestamp = time.strftime("%Y%m%d_%H%M%S")
    safe_target = re.sub(r"[^a-z0-9.-]", "_", args.target)
    run_dir = os.path.join(args.output_dir, f"{safe_target}_{timestamp}")
    os.makedirs(run_dir, exist_ok=True)

    log_path = os.path.join(run_dir, "xudumanirecon.log")
    log.fh = open(log_path, "w", encoding="utf-8")

    if not args.no_banner:
        show_banner()

    console.print(Text(f"Target: {args.target}  |  Mode: 100% PASSIVE RECON (Zero Direct Target Traffic)", style="bold green"))
    console.print(Text(f"Output directory: {run_dir}\n", style="dim"))

    t0 = time.perf_counter()
    try:
        data = asyncio.run(run_passive_recon(args))
    except KeyboardInterrupt:
        console.print("\n[red]Interrupted by user.[/red]")
        sys.exit(130)
    total_sec = time.perf_counter() - t0

    console.rule("[bold]Passive Reconnaissance Results")
    render_passive_tables(data)

    data["timings"] = {k: round(v, 3) for k, v in TIMINGS.items()}
    data["total_seconds"] = round(total_sec, 3)
    data["issues"] = list(log.issues)

    created_files = save_all_outputs(data, run_dir)
    created_files.append(log_path)
    print_summary(data, created_files, total_sec)

    if log.fh:
        log.fh.close()
    fix_sudo_ownership(args.output_dir)


if __name__ == "__main__":
    main()
