#!/usr/bin/env python3
"""Build DNS-compatible sing-box rule sets from upstream blocklist definitions.

ABP parsing is delegated to AdGuard's Hostlist Compiler. Source-specific
exceptions are encoded in the same sing-box logical rule, not as a global
allow-list, so Hiddify's first-match routing cannot accidentally override
unrelated blocklists.
"""
import json
import re
import subprocess
import tempfile
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "rules"
OUT.mkdir(exist_ok=True)
UA = "Hiddify-Adblock-Builder/2.0"

NEXTDNS_RECOMMENDED = "https://raw.githubusercontent.com/nextdns/blocklists/main/blocklists/nextdns-recommended.json"
ADGUARD_DNS_DEF = "https://raw.githubusercontent.com/nextdns/blocklists/main/blocklists/adguard-dns-filter.json"
ADGUARD_MOBILE_DEF = "https://raw.githubusercontent.com/nextdns/blocklists/main/blocklists/adguard-mobile-ads-filter.json"
IANA_TLDS = "https://data.iana.org/TLD/tlds-alpha-by-domain.txt"

STATIC_SOURCES = {
    # Conservative app-specific ad endpoints; excludes shared media delivery hosts.
    "youtube-spotify-ads": [("https://raw.githubusercontent.com/atasalehi/Hiddify-Adblock/main/sources/youtube-spotify-ads.txt", "adblock")],
    # HaGeZi native tracker list; this is tracking protection, not guaranteed ad removal.
    "tiktok-tracker": [("https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/native.tiktok.txt", "adblock")],
    # HaGeZi native Apple tracker list; DNS-wide telemetry/ad endpoints for Apple services.
    "apple-native-tracking": [("https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/native.apple.txt", "adblock")],
    # HaGeZi Samsung-native tracker list; DNS-wide Samsung device/service telemetry and ad endpoints.
    "samsung-native-tracking": [("https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/native.samsung.txt", "adblock")],
    # HaGeZi native tracker feeds for additional Android OEM ecosystems.
    "xiaomi-native-tracking": [("https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/native.xiaomi.txt", "adblock")],
    "huawei-native-tracking": [("https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/native.huawei.txt", "adblock")],
    "oppo-realme-native-tracking": [("https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/native.oppo-realme.txt", "adblock")],
    "vivo-native-tracking": [("https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/native.vivo.txt", "adblock")],
    # App-audited Android ad SDK endpoints; domain-only host rules, excludes app APIs and shared content hosts.
    "android-app-ad-sdk-hosts": [("https://raw.githubusercontent.com/franciscoronel/adblocklist/main/hosts", "hosts")],
    # Curated, reviewed Android/iOS ad-measurement endpoints; global DNS host rules only.
    "mobile-platform-curated": [("https://raw.githubusercontent.com/atasalehi/Hiddify-Adblock/main/sources/mobile-platform-curated.txt", "hosts")],
    # Full Perflyst Android tracking list. Plain hostnames only; all valid domains are retained.
    "perflyst-android-tracking": [("https://raw.githubusercontent.com/Perflyst/PiHoleBlocklist/master/android-tracking.txt", "domain-list")],
    # Full BlackJack8 iOS regular-hosts list. DNS-wide domain blocks; may affect app telemetry and services.
    "iosadblocklist-regular-hosts": [("https://raw.githubusercontent.com/BlackJack8/iOSAdblockList/master/Regular%20Hosts.txt", "domain-list")],
    # Official AdGuard mobile spyware section; parser keeps only unscoped exact host rules.
    "adguard-mobile-spyware": [("https://raw.githubusercontent.com/AdguardTeam/AdguardFilters/master/SpywareFilter/sections/mobile.txt", "adguard-mobile-exact")],
    # AdGuard SpywareFilter mobile section lists plain X ad API domain rules without $app scope; SRS remains global.
    "x-ads-trackers": [("https://raw.githubusercontent.com/atasalehi/Hiddify-Adblock/main/sources/x-ads-trackers.txt", "adblock")],
    "social-app-trackers": [
        ("https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/native.tiktok.txt", "adblock"),
        ("https://raw.githubusercontent.com/atasalehi/Hiddify-Adblock/main/sources/x-ads-trackers.txt", "adblock"),
    ],
    # uBlock Origin default network-capable feeds (verified against gorhill/uBlock rulesets.json).
    "ublock-filters-ads": [("https://ublockorigin.github.io/uAssets/filters/filters.min.txt", "adblock")],
    "ublock-filters-privacy": [("https://ublockorigin.github.io/uAssets/filters/privacy.min.txt", "adblock")],
    "ublock-quick-fixes": [("https://ublockorigin.github.io/uAssets/filters/quick-fixes.min.txt", "adblock")],
    "ublock-badware": [("https://ublockorigin.github.io/uAssets/filters/badware.min.txt", "adblock")],
    "ublock-easylist": [("https://ublockorigin.github.io/uAssets/thirdparties/easylist.txt", "adblock")],
    "ublock-easyprivacy": [("https://ublockorigin.github.io/uAssets/thirdparties/easyprivacy.txt", "adblock")],
    "ublock-peter-lowe": [("https://pgl.yoyo.org/adservers/serverlist.php?hostformat=hosts&showintro=1&mimetype=plaintext", "hosts")],
    "ublock-urlhaus": [("https://malware-filter.gitlab.io/malware-filter/urlhaus-filter-hosts.txt", "hosts")],
    # Strictly DNS-wide uBO Lite host blocks only; scoped/cosmetic/script rules are excluded.
    "ublock-ubol-domains": [("https://raw.githubusercontent.com/uBlockOrigin/uAssets/master/filters/ubol-filters.txt", "ubol-domain-only")],
    "oisd": [("https://big.oisd.nl/", "adblock")],
    "goodbye-ads": [("https://raw.githubusercontent.com/jerryn70/GoodbyeAds/master/Hosts/GoodbyeAds.txt", "hosts")],
    "hagezi-multi-pro-plus-plus": [("https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/pro.plus.txt", "adblock")],
    "easylist-dns-subset": [("https://easylist.to/easylist/easylist.txt", "adblock")],
    "shadowwhisperer-tracking": [("https://adguardteam.github.io/HostlistsRegistry/assets/filter_69.txt", "adblock")],
}
DOMAIN = re.compile(r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{2,59})$", re.I)
# DNS SRS cannot preserve request-, app-, source-domain-, or priority-scoped
# modifiers. Accept only unmodified host rules and the DNS-safe $all modifier.
EXCEPTION_RULE = re.compile(r"^@@\|\|(?P<domain>(?:\*\.)?[a-z0-9.-]+)\^(?:\$all)?$", re.I)
BLOCK_RULE = re.compile(r"^\|\|(?P<domain>(?:\*\.)?[a-z0-9.-]+)\^(?:\$all)?$", re.I)


def get(url):
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    with urllib.request.urlopen(req, timeout=60) as response:
        if response.status != 200:
            raise RuntimeError(f"HTTP {response.status}: {url}")
        return response.read(50_000_000).decode("utf-8-sig", "replace")


def valid_domain(domain, allow_public_suffix=False):
    domain = domain.lower().rstrip(".")
    if len(domain) > 253:
        return False
    if allow_public_suffix and re.fullmatch(r"[a-z]{2,63}", domain, re.I):
        return True
    return bool(DOMAIN.fullmatch(domain))


def normalize_exception(pattern):
    pattern = pattern.strip().lower()
    if pattern.startswith("*."):
        pattern = pattern[2:]
    if not valid_domain(pattern, allow_public_suffix=True):
        raise RuntimeError(f"Unsupported official exclusion pattern: {pattern}")
    return pattern


def matches_exception(domain, exception):
    return domain == exception or domain.endswith("." + exception)


def compile_adblock(text, label, input_type="adblock"):
    """Use the upstream AdGuard parser/validator; return block, allow, skipped."""
    with tempfile.TemporaryDirectory(prefix="hiddify-adblock-") as tmp:
        source = Path(tmp) / "source.txt"
        output = Path(tmp) / "compiled.txt"
        source.write_text(text, encoding="utf-8")
        process = subprocess.run(
            ["hostlist-compiler", "-i", str(source), "-t", input_type, "-o", str(output)],
            check=False, capture_output=True, text=True, timeout=180,
        )
        if process.returncode != 0:
            raise RuntimeError(f"{label}: Hostlist Compiler failed: {process.stderr[-4000:]}")
        compiled = output.read_text(encoding="utf-8", errors="replace")

    blocked, allowed = set(), set()
    skipped = 0
    for raw in compiled.splitlines():
        line = raw.strip()
        if not line or line.startswith(("!", "#")):
            continue
        match = EXCEPTION_RULE.fullmatch(line)
        target = allowed
        if not match:
            match = BLOCK_RULE.fullmatch(line)
            target = blocked
        if not match:
            skipped += 1
            continue
        domain = match.group("domain").lower()
        if domain.startswith("*."):
            domain = domain[2:]
        if valid_domain(domain, allow_public_suffix=(target is allowed)):
            target.add(domain)
        else:
            skipped += 1
    if len(blocked) < 1:
        raise RuntimeError(f"{label}: compiler produced no DNS block rules")
    return blocked, allowed, skipped


UBOL_DNS_WIDE_RULE = re.compile(r"^\|\|(?P<domain>[a-z0-9.-]+)\^(?:\$all)?$", re.I)


def parse_ubol_dns_wide_rules(text, label):
    """Keep only unscoped host blocks whose meaning survives DNS conversion."""
    blocked, skipped = set(), 0
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith(("!", "#")):
            continue
        match = UBOL_DNS_WIDE_RULE.fullmatch(line)
        if not match:
            skipped += 1
            continue
        domain = match.group("domain").lower().rstrip(".")
        if valid_domain(domain):
            blocked.add(domain)
        else:
            skipped += 1
    if not blocked:
        raise RuntimeError(f"{label}: no DNS-wide uBOL host rules found")
    return blocked, set(), skipped


def parse_adguard_mobile_exact_rules(text, label):
    """Keep only exact, global host rules; never erase app/platform/path scope."""
    blocked, skipped = set(), 0
    skip_next_rule = False
    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        if line.startswith("!+"):
            # AdGuard platform directives apply to the following rule.
            skip_next_rule = True
            continue
        if line.startswith(("!", "#")):
            continue
        if skip_next_rule:
            skip_next_rule = False
            skipped += 1
            continue
        match = re.fullmatch(r"\|\|(?P<domain>[a-z0-9.-]+)\^", line, re.I)
        if not match:
            skipped += 1
            continue
        domain = match.group("domain").lower().rstrip(".")
        if valid_domain(domain):
            blocked.add(domain)
        else:
            skipped += 1
    if not blocked:
        raise RuntimeError(f"{label}: no unscoped exact host rules found")
    return blocked, set(), skipped



def parse_domain_list(text, label):
    """Parse plain domain lists and hosts-style lines into DNS-wide host blocks."""
    blocked, skipped = set(), 0
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith(("#", "!")):
            continue
        # Accept plain domains or hosts records (IPv4/IPv6 address followed by hostnames).
        fields = line.split()
        candidates = fields[1:] if len(fields) > 1 and (fields[0] in ("0.0.0.0", "127.0.0.1", "::", "::1") or ":" in fields[0]) else fields[:1]
        accepted = False
        for candidate in candidates:
            domain = candidate.strip().lower().rstrip(".")
            if valid_domain(domain):
                blocked.add(domain)
                accepted = True
        if not accepted:
            skipped += 1
    if not blocked:
        raise RuntimeError(f"{label}: no valid DNS domains found in domain-list input")
    return blocked, set(), skipped


def compile_sources(sources, name):
    blocked, allowed, skipped = set(), set(), 0
    source_records = []
    for url, fmt in sources:
        raw = get(url)
        if fmt == "ubol-domain-only":
            b, a, s = parse_ubol_dns_wide_rules(raw, name)
        elif fmt == "adguard-mobile-exact":
            b, a, s = parse_adguard_mobile_exact_rules(raw, name)
        elif fmt == "domain-list":
            b, a, s = parse_domain_list(raw, name)
        else:
            compiler_type = "hosts" if fmt == "hosts" else "adblock"
            b, a, s = compile_adblock(raw, name, input_type=compiler_type)
        if len(b) < 1:
            raise RuntimeError(f"Feed produced no DNS block rules: {name}: {url}")
        blocked.update(b)
        allowed.update(a)
        skipped += s
        source_records.append({
            "url": url,
            "format": fmt,
            "parsed_block_domains": len(b),
            "parsed_allow_rules": len(a),
            "unsupported_or_non_domain_rules": s,
        })
    return blocked, allowed, skipped, source_records


def apply_iana_tld_validation(domains, tlds):
    kept, removed = set(), set()
    for domain in domains:
        tld = domain.rsplit(".", 1)[-1].upper()
        (kept if tld in tlds else removed).add(domain)
    return kept, removed


def build_rule(blocked, exceptions):
    rule = {"domain_suffix": sorted(blocked)}
    if exceptions:
        return {
            "version": 3,
            "rules": [{
                "type": "logical",
                "mode": "and",
                "rules": [
                    rule,
                    {"domain_suffix": sorted(exceptions), "invert": True},
                ],
            }],
        }
    return {"version": 3, "rules": [rule]}


def main():
    # Remove old global allow-list artifacts; exceptions are now scoped per set.
    for stale in ("allow-exceptions.json", "allow-exceptions.srs"):
        path = OUT / stale
        if path.exists():
            path.unlink()

    manifest = {
        "format": "sing-box rule-set source JSON, version 3",
        "sets": {},
        "special_integrations": {
            "nextdns-youtube-ad-blocking": {
                "type": "provider_side_feature",
                "srs_supported": False,
                "status": "documented_not_convertible_to_standalone_srs",
                "delivery": "Enable the native feature in the user's NextDNS profile; it is not a public domain feed.",
                "conversion_strategy": "Do not synthesize domains or compile a guessed SRS. If this capability is required, use the same NextDNS profile as the active DNS provider and enable its native YouTube feature. This is separate from the nine local Hiddify SRS lists.",
                "source": "https://www.reddit.com/r/nextdns/comments/1xn0hce/youtube_ad_blocking_beta/"
            },
            "nextdns-reddit-ad-blocking": {
                "type": "provider_side_feature",
                "srs_supported": False,
                "status": "documented_not_convertible_to_standalone_srs",
                "delivery": "Enable the native feature in the user's NextDNS profile; it is not a public domain feed.",
                "conversion_strategy": "Do not synthesize domains or compile a guessed SRS. If this capability is required, use the same NextDNS profile as the active DNS provider and enable its native Reddit feature. This is separate from the nine local Hiddify SRS lists.",
                "source": "https://www.reddit.com/r/nextdns/comments/1xpcc3b/reddit_ad_blocking_beta/"
            }
        },
        "notes": [
            "Source-specific exceptions are embedded in each matching block rule-set using logical AND plus inverted exception match.",
            "No global allow-exceptions rule-set is generated: Hiddify uses first-match routing, so a global allow rule could override unrelated lists.",
            "YouTube and Reddit NextDNS beta ad-blocking are not public DNS feeds and are not fabricated as SRS files.",
            "ABP conversion uses AdGuard Hostlist Compiler; only validated domain-based rules are emitted as domain_suffix rules.",
            "Cosmetic, scriptlet, URL-path, regex, IP and other non-domain rules are not representable as domain_suffix rules and are counted as skipped.",
            "NextDNS definition declares url-shorteners, bin-hostnames, bin-domains and ddns sanitizers. Their exact upstream sanitizer datasets/algorithms are not publicly specified in the definition; this build does not claim full NextDNS parity for those stages.",
        ],
        "nextdns_sanitizers": {
            "iana-tlds": "applied using the live IANA root-zone TLD list",
            "url-shorteners": "not replicated; the public blocklist definition names the stage but does not specify its authoritative data snapshot, matching semantics, or version",
            "bin-hostnames": "not replicated; the public blocklist definition names the stage but does not specify its authoritative data snapshot, matching semantics, or version",
            "bin-domains": "not replicated; the public blocklist definition names the stage but does not specify its authoritative data snapshot, matching semantics, or version",
            "ddns": "not replicated; the public blocklist definition names the stage but does not specify its authoritative data snapshot, matching semantics, or version",
        },
    }

    nextdns_definition_text = get(NEXTDNS_RECOMMENDED)
    nextdns_def = json.loads(nextdns_definition_text)
    nextdns_sources = [(item["url"], item["format"]) for item in nextdns_def["sources"]]
    nextdns_exceptions = {normalize_exception(x) for x in nextdns_def.get("exclusions", [])}
    official_sanitizers = list(nextdns_def.get("sanitizers", []))
    implemented_sanitizers = ["iana-tlds"]
    manifest["nextdns_definition"] = {
        "url": NEXTDNS_RECOMMENDED,
        "source_count": len(nextdns_sources),
        "sources": [{"url": url, "format": fmt} for url, fmt in nextdns_sources],
        "official_exclusion_count": len(nextdns_exceptions),
        "official_exclusions": sorted(nextdns_exceptions),
        "official_sanitizers": official_sanitizers,
        "implemented_sanitizers": implemented_sanitizers,
        "not_replicated_sanitizers": [
            name for name in official_sanitizers if name not in implemented_sanitizers
        ],
        "parity": "partial; source feeds and official exclusions are imported, but not all upstream sanitizers are reproduced",
    }

    adguard_def = json.loads(get(ADGUARD_DNS_DEF))
    adguard_source = adguard_def["source"]
    adguard_exceptions = {normalize_exception(x) for x in adguard_def.get("exclusions", [])}

    mobile_def = json.loads(get(ADGUARD_MOBILE_DEF))
    mobile_source = mobile_def["source"]

    tld_lines = get(IANA_TLDS).splitlines()
    iana_tlds = {
        line.strip().upper() for line in tld_lines
        if line.strip() and not line.startswith("#")
    }
    if len(iana_tlds) < 1000:
        raise RuntimeError(f"IANA TLD dataset looks incomplete: {len(iana_tlds)} entries")

    sources_by_name = {
        "nextdns-ads-trackers": nextdns_sources,
        "adguard-dns-filter": [(adguard_source["url"], adguard_source["format"])],
        "adguard-mobile-ads": [
            (mobile_source["url"], mobile_source["format"]),
            ("https://raw.githubusercontent.com/AdAway/adaway.github.io/master/hosts.txt", "hosts"),
        ],
        **STATIC_SOURCES,
    }

    ublock_aggregate_groups = {}
    for name, feeds in sources_by_name.items():
        blocked, embedded_allow, skipped, records = compile_sources(feeds, name)
        exceptions = set(embedded_allow)
        if name == "nextdns-ads-trackers":
            exceptions.update(nextdns_exceptions)
            blocked, removed_tld = apply_iana_tld_validation(blocked, iana_tlds)
        else:
            removed_tld = set()
        if name == "adguard-dns-filter":
            exceptions.update(adguard_exceptions)

        before = len(blocked)
        blocked = {
            domain for domain in blocked
            if not any(matches_exception(domain, ex) for ex in exceptions)
        }
        if not blocked:
            raise RuntimeError(f"{name}: all domains removed after exclusions")
        payload = build_rule(blocked, exceptions)
        if name.startswith("ublock-"):
            # Keep each feed's exceptions scoped to its own domains. Merge domains
            # only when their exception sets are identical.
            key = frozenset(exceptions)
            ublock_aggregate_groups.setdefault(key, set()).update(blocked)
        (OUT / f"{name}.json").write_text(
            json.dumps(payload, separators=(",", ":")) + "\n", encoding="utf-8"
        )
        metadata_exclusions = (
            nextdns_exceptions if name == "nextdns-ads-trackers"
            else adguard_exceptions if name == "adguard-dns-filter"
            else set()
        )
        manifest["sets"][name] = {
            "sources": records,
            "block_domains_before_exclusions": before,
            "block_domains_after_exact_exclusion": len(blocked),
            "embedded_allow_rules": len(embedded_allow),
            "official_metadata_exclusions": len(metadata_exclusions),
            "iana_tld_removed": len(removed_tld),
            "unsupported_or_non_domain_rules": skipped,
            "exceptions_embedded_in_same_rule_set": len(exceptions),
        }

    aggregate_rules = []
    for exception_group, domains in sorted(ublock_aggregate_groups.items(), key=lambda item: sorted(item[0])):
        aggregate_rules.extend(build_rule(domains, set(exception_group))["rules"])
    if not aggregate_rules:
        raise RuntimeError("uBlock aggregate contains no rules")
    (OUT / "ublock-complete.json").write_text(
        json.dumps({"version": 3, "rules": aggregate_rules}, separators=(",", ":")) + "\n",
        encoding="utf-8",
    )
    manifest["sets"]["ublock-complete"] = {
        "aggregates": sorted(name for name in STATIC_SOURCES if name.startswith("ublock-")),
        "block_domains_after_exact_exclusion": sum(len(domains) for domains in ublock_aggregate_groups.values()),
        "exception_groups": len(ublock_aggregate_groups),
        "exceptions_preserved_per_source": True,
        "note": "Union of the nine uBlock DNS-compatible feeds; duplicate domains are removed within identical exception scopes. Distinct exception scopes remain separate to prevent one feed exclusion from overriding another feed block.",
    }

    # The mobile-specific sources are published together as one SRS.
    # Merge domains only when their exception scopes are identical. This removes
    # overlap between the social aggregate and its standalone TikTok/X source sets
    # without allowing an exception from one feed to weaken another feed.
    mobile_names = [
        "adguard-mobile-ads",
        "mobile-platform-curated",
        "perflyst-android-tracking",
        "iosadblocklist-regular-hosts",
        "apple-native-tracking",
        "samsung-native-tracking",
        "xiaomi-native-tracking",
        "huawei-native-tracking",
        "oppo-realme-native-tracking",
        "vivo-native-tracking",
        "android-app-ad-sdk-hosts",
        "adguard-mobile-spyware",
        "social-app-trackers",
        "tiktok-tracker",
        "x-ads-trackers",
        "youtube-spotify-ads",
    ]
    mobile_groups = {}
    mobile_domain_occurrences = 0
    for name in mobile_names:
        payload = json.loads((OUT / f"{name}.json").read_text(encoding="utf-8"))
        if not payload.get("rules"):
            raise RuntimeError(f"{name}: no rules available for mobile aggregate")
        for rule in payload["rules"]:
            if rule.get("type") == "logical" and rule.get("mode") == "and":
                block_rule = next(
                    (item for item in rule.get("rules", [])
                     if "domain_suffix" in item and not item.get("invert")),
                    None,
                )
                exception_rule = next(
                    (item for item in rule.get("rules", [])
                     if "domain_suffix" in item and item.get("invert")),
                    None,
                )
                if block_rule is None:
                    raise RuntimeError(f"{name}: unsupported logical rule in mobile aggregate")
                exceptions = frozenset(exception_rule["domain_suffix"]) if exception_rule else frozenset()
                domains = set(block_rule["domain_suffix"])
            elif "domain_suffix" in rule:
                exceptions = frozenset()
                domains = set(rule["domain_suffix"])
            else:
                raise RuntimeError(f"{name}: unsupported rule shape in mobile aggregate")
            mobile_domain_occurrences += len(domains)
            mobile_groups.setdefault(exceptions, set()).update(domains)

    mobile_rules = []
    for exception_group, domains in sorted(mobile_groups.items(), key=lambda item: sorted(item[0])):
        mobile_rules.extend(build_rule(domains, set(exception_group))["rules"])
    unique_mobile_domains = sum(len(domains) for domains in mobile_groups.values())
    duplicate_mobile_domains_removed = mobile_domain_occurrences - unique_mobile_domains
    if not mobile_rules:
        raise RuntimeError("Mobile aggregate contains no rules")
    (OUT / "mobile-adblock.json").write_text(
        json.dumps({"version": 3, "rules": mobile_rules}, separators=(",", ":")) + "\n",
        encoding="utf-8",
    )
    manifest["mobile_output"] = {
        "file": "mobile-adblock.srs",
        "source_sets": mobile_names,
        "source_set_count": len(mobile_names),
        "block_domain_occurrences_before_deduplication": mobile_domain_occurrences,
        "unique_block_domains_after_deduplication": unique_mobile_domains,
        "duplicate_domains_removed_within_identical_exception_scopes": duplicate_mobile_domains_removed,
        "exceptions_preserved_per_source": True,
        "note": "Overlapping domains are deduplicated only when their exception scopes are identical; distinct exception scopes remain separate.",
    }

    manifest["ublock_output"] = {
        "file": "ublock-complete.srs",
        "source_sets": sorted(name for name in STATIC_SOURCES if name.startswith("ublock-")),
        "exceptions_preserved_per_source": True,
        "note": "One combined SRS for the nine DNS-compatible uBlock feeds."
    }

    # The former all-in-one output is intentionally retired.
    legacy_combined = OUT / "hiddify-adblock.json"
    if legacy_combined.exists():
        legacy_combined.unlink()
    manifest.pop("combined_output", None)

    (OUT / "manifest.json").write_text(
        json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    print(json.dumps({
        name: {
            "blocked": item["block_domains_after_exact_exclusion"],
            "exceptions": item.get("exceptions_embedded_in_same_rule_set", item.get("exception_groups", 0)),
            "skipped": item.get("unsupported_or_non_domain_rules", 0),
        }
        for name, item in manifest["sets"].items()
    }, indent=2))


if __name__ == "__main__":
    main()
