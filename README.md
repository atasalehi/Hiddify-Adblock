# Hiddify AdBlock Rules

Generated sing-box binary rule sets (.srs) for Hiddify.

## Current scope

Eight DNS/domain rule sets are generated:

1. NextDNS Ads & Trackers (based on the public NextDNS Recommended definition)
2. OISD
3. AdGuard Mobile Ads
4. AdGuard DNS Filter
5. Goodbye Ads
6. HaGeZi Multi PRO++
7. EasyList DNS subset
8. ShadowWhisperer Tracking

YouTube and Reddit NextDNS ad-blocking beta features are **not** ordinary public DNS blocklists. They do not have a verified public source feed that can be compiled into these rule sets. This project deliberately does not create guessed or synthetic YouTube/Reddit SRS files.

## Exception handling

- NextDNS Recommended exclusions are read from the official public definition.
- AdGuard DNS Filter exclusions are read from the official public definition.
- Exceptions found inside AdGuard-style source filters are parsed separately from blocking rules.
- Exceptions are embedded in the same sing-box rule set as a logical AND with an inverted exception match. They are not published as a global allow-list.
- This matters in Hiddify because routing is first-match-wins. A global allow-list placed before all block lists could unintentionally bypass unrelated block rules.

The *.gov exclusion is preserved as the suffix gov; single-label public-suffix exclusions are validated separately from ordinary hostnames.

## Parser and conversion scope

ABP-style sources are processed by the official AdGuard Hostlist Compiler, not by a hand-written regular expression parser. Only validated domain-based rules that can be represented as sing-box domain_suffix rules are emitted.

Cosmetic selectors, scriptlets, URL-path rules, regex rules, IP rules, and other non-domain constructs cannot be represented faithfully as domain_suffix rules. Their skipped counts are recorded in rules/manifest.json.

The NextDNS Recommended definition lists five sanitizers: iana-tlds, url-shorteners, bin-hostnames, bin-domains, and ddns. This project applies IANA TLD validation. The public definition does not provide the canonical datasets/algorithms for the other four stages, so the manifest explicitly marks them as not replicated. Therefore this is a source-based approximation, not a byte-for-byte or behaviorally identical NextDNS service implementation.

## Build and validation

GitHub Actions:

- Uses Node.js 24 and the AdGuard Hostlist Compiler.
- Runs parser regression tests.
- Fetches the upstream definitions and feeds.
- Generates eight sing-box JSON rule sets.
- Compiles and decompiles every SRS with sing-box 1.14.8.
- Fails unless exactly eight SRS files pass validation.
- Checks out the latest branch head under serialized concurrency and pushes generated changes without rebasing stale binary artifacts.

## Hiddify usage

Open Actions → Build rule sets → Run workflow. After a successful run, use the raw URLs for the eight .srs files under rules/ in Hiddify's URLset rule editor. Set each list's outbound to Block.

Do not add a separate global allow-exceptions SRS. Exceptions are already scoped inside the corresponding rule set.

Enable lists incrementally and inspect Hiddify's query/connection logs for false positives before enabling all lists together.
