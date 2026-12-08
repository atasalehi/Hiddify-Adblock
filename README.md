# Hiddify AdBlock Rules

Generated sing-box binary rule sets (.srs) for Hiddify.

## Current scope

Eighteen DNS/domain SRS files are generated: eight existing selected lists, eight individual uBlock Origin default network-capable feeds, one combined `ublock-complete.srs` that merges those eight uBlock feeds, and one experimental `youtube-spotify-ads.srs` with conservative ad-only endpoints. The two NextDNS-only integrations remain documented in `rules/manifest.json`, not fabricated as SRS files:

1. NextDNS Ads & Trackers (based on the public NextDNS Recommended definition)
2. OISD
3. AdGuard Mobile Ads
4. AdGuard DNS Filter
5. Goodbye Ads
6. HaGeZi Multi PRO++
7. EasyList DNS subset
8. ShadowWhisperer Tracking
9. NextDNS YouTube Ad Blocking — native provider feature; no verified public feed or standalone SRS conversion.
10. NextDNS Reddit Ad Blocking — native provider feature; no verified public feed or standalone SRS conversion.

The NextDNS YouTube and Reddit ad-blocking features are provider-side features exposed inside NextDNS profiles, not ordinary public DNS feeds. They are documented as two of the ten selected items in the manifest, but are deliberately not emitted as SRS files. The dedicated method is native integration: use the same NextDNS profile as the active resolver and enable the corresponding feature in NextDNS. This does not reproduce those features inside local Hiddify SRS rules. If Hiddify is using another resolver, the native NextDNS feature will not be active for those DNS requests.

### Added uBlock Origin default feeds

The build additionally compiles these feeds from the upstream URLs listed in the official `gorhill/uBlock` `platform/mv3/rulesets.json`: uBlock filters – Ads, Privacy, Quick fixes, Badware risks, EasyList, EasyPrivacy, Peter Lowe's Ads and tracking server list, and URLhaus. The `Unbreak` list is intentionally not emitted as a blocking SRS: it is a compatibility/exception list, not a DNS blocklist. The generated `ublock-complete.srs` combines the eight DNS-compatible uBlock feeds. Duplicate domains are removed within identical exception scopes; different feeds’ exceptions remain scoped separately so an exception in one feed cannot accidentally unblock a domain blocked by another feed. uBlock's cosmetic selectors, scriptlets, request URL/path filters, and other browser-only behavior cannot be reproduced by a DNS rule set. The generated SRS files therefore provide a DNS-domain subset, not full uBlock Origin parity.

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
- Generates eighteen sing-box JSON rule sets (eight selected lists, eight individual uBlock Origin feeds, one combined uBlock set, and one experimental YouTube/Spotify set).
- Compiles and decompiles every SRS with sing-box 1.14.8.
- Fails unless exactly eighteen SRS files pass validation; the two NextDNS-native features are explicitly recorded as native-only integrations.
- Checks out the latest branch head under serialized concurrency and pushes generated changes without rebasing stale binary artifacts.

## Hiddify usage

Open Actions → Build rule sets → Run workflow. After a successful run, use the raw URLs for the eighteen `.srs` files under `rules/` in Hiddify's URLset rule editor. The two NextDNS-native features must be enabled in NextDNS itself and cannot be imported as Hiddify SRS files. The experimental YouTube/Spotify set avoids `googlevideo.com` and Spotify audio-delivery endpoints; it reduces third-party ad/tracking requests but cannot guarantee removal of in-stream ads in the official apps. Set each list's outbound to Block.

Do not add a separate global allow-exceptions SRS. Exceptions are already scoped inside the corresponding rule set.

Enable lists incrementally and inspect Hiddify's query/connection logs for false positives before enabling all lists together.


<!-- uBlock Origin DNS-feed build trigger -->

## YouTube + Spotify experimental rule set

`rules/youtube-spotify-ads.srs` compiles `sources/youtube-spotify-ads.txt`. It includes selected third-party ad domains plus the Spotify ad endpoints `ads-fa.spotify.com` and `adeventtracker.spotify.com`. It intentionally excludes `googlevideo.com`, Spotify audio delivery hosts, analytics, crash reporting, and other service-critical endpoints. This is a conservative DNS experiment, not a promise of ad-free playback; monitor app playback and Hiddify logs after enabling it.
