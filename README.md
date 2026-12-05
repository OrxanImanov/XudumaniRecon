# XudumaniRecon

**100% Passive Bug Bounty Reconnaissance Tool** — Zero direct packets sent to the target.

`XudumaniRecon` is an asynchronous Python reconnaissance framework designed for bug bounty hunters and security researchers who need fast, stealthy external attack surface mapping without touching target infrastructure.

## Core Principles

- **Zero Direct Target Traffic:** Never sends HTTP probes, TCP SYN packets, or port scans directly to the target domain or its IP addresses.
- **Built-in Scope Guard:** Enforces a strict network-level check inside `PassiveHttpClient` that blocks any accidental request aimed at the target domain.
- **Resilient Fallback Chains:** Automatically falls back across multiple intelligence providers when upstream APIs rate-limit or time out.
- **Zero External Binaries:** Pure Python (`asyncio` + `aiohttp` + `dnspython` + `rich`). No Go tools or root privileges required.

## Features

1. **Multi-Source Passive Subdomain Enumeration**
   - Certificate Transparency logs (`crt.sh` with automatic fallback to `CertSpotter` and `CertStream`)
   - Passive DNS & OSINT feeds (`Subdomain Center`, `AlienVault OTX`, `URLScan.io`, `RapidDNS`, `AnubisDB`, `HackerTarget`, `VirusTotal`)
   - Smart source skiplist caching for HTTP `403`/`429` responses
2. **Comprehensive DNS & Email Security Audit**
   - Collects `A`, `AAAA`, `CNAME`, `MX`, `NS`, `TXT`, `SOA`, `DMARC`, `CAA`, and `SRV` records
   - Parses `SPF` mechanisms (`ip4:`, `ip6:`, `include:`, `all` policy), `DMARC` enforcement, and common `DKIM` selectors to identify email spoofing risks
3. **Passive Subdomain Takeover Detection**
   - Identifies dangling `CNAME` records pointing to unclaimed cloud services (AWS S3, GitHub Pages, Heroku, Shopify, Fastly, Azure) without sending HTTP requests
4. **ASN Grouping & Shodan InternetDB Enrichment**
   - Maps unique resolved IPs to ASNs and organizations via `RIPEstat` / `ARIN RDAP` to separate core infrastructure from third-party SaaS/cloud providers
   - Queries keyless `Shodan InternetDB` for passively observed open ports and known CVEs
5. **Historical URL Discovery**
   - Aggregates archived endpoints from `Wayback Machine CDX API` with fallbacks to `AlienVault OTX` and `CommonCrawl`
   - Filters for parameterized URLs (`?param=`), sensitive file extensions (`.js`, `.json`, `.xml`), and API paths (`/api/`, `/v1/`, `/graphql`)
6. **GitHub & Google Dorking**
   - Searches GitHub Code API when `GITHUB_TOKEN` is configured, or generates ready-to-use dork links without authentication
   - Generates targeted Google Dork queries for exposed documents, admin panels, and configuration files

## Installation

```bash
git clone [https://github.com/orxanimanow/xudumanirecon.git](https://github.com/orxanimanow/xudumanirecon.git)
cd xudumanirecon
pip install -r requirements.txt
