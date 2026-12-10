# Hiddify AdBlock Rules

Generated sing-box binary rule sets (.srs) for Hiddify.

## Current scope

The build publishes three kinds of outputs: one combined mobile SRS containing the mobile ad-provider, mobile spyware, and selected app-tracker rules built for this project; one combined uBlock SRS containing the nine DNS-compatible uBlock feeds; and separate SRS files for every other list. Source JSON files and `rules/manifest.json` remain available for audit. The two NextDNS-only integrations remain documented in `rules/manifest.json`, not fabricated as SRS files:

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

The NextDNS YouTube and Reddit ad-blocking features are provider-side traffic-routing integrations exposed inside NextDNS profiles, not ordinary public DNS feeds. Public testing reports indicate that the YouTube feature routes YouTube delivery through Albania, where YouTube ads are not served; this is not equivalent to blocking a list of ad domains. The Reddit feature is likewise reported as a traffic redirect rather than a conventional DNS blocklist. These integrations are deliberately not emitted as SRS files. An SRS cannot reproduce provider-side routing or its geographic/egress behavior. Enabling the native feature requires the same NextDNS profile/resolver to handle the device's DNS traffic; using a different resolver in Hiddify bypasses that provider-side integration.

### Added uBlock Origin default feeds

The build additionally compiles these feeds from the upstream URLs listed in the official `gorhill/uBlock` `platform/mv3/rulesets.json`: uBlock filters – Ads, Privacy, Quick fixes, Badware risks, EasyList, EasyPrivacy, Peter Lowe's Ads and tracking server list, and URLhaus, plus the strictly DNS-wide host-block subset extracted from `ubol-filters.txt`. Only unscoped `||domain^` rules and their `$all` equivalents are kept; URL-, resource-, script-, document-, and site-scoped rules, cosmetic selectors, scriptlets, and exceptions are skipped because their semantics cannot be preserved by DNS. The `Unbreak` list is intentionally not emitted as a blocking SRS: it is a compatibility/exception list, not a DNS blocklist. The single generated `ublock-complete.srs` combines the nine DNS-compatible uBlock feeds. Duplicate domains are removed within identical exception scopes; different feeds’ exceptions remain scoped separately so an exception in one feed cannot accidentally unblock a domain blocked by another feed. uBlock's cosmetic selectors, scriptlets, request URL/path filters, and other browser-only behavior cannot be reproduced by a DNS rule set. The generated SRS files therefore provide a DNS-domain subset, not full uBlock Origin parity.

## Exception handling

- NextDNS Recommended exclusions are read from the official public definition.
- AdGuard DNS Filter exclusions are read from the official public definition.
- Exceptions found inside AdGuard-style source filters are parsed separately from blocking rules.
- Exceptions are embedded in the same sing-box rule set as a logical AND with an inverted exception match. They are not published as a global allow-list.
- This matters in Hiddify because routing is first-match-wins. A global allow-list placed before all block lists could unintentionally bypass unrelated block rules.

The *.gov exclusion is preserved as the suffix gov; single-label public-suffix exclusions are validated separately from ordinary hostnames.

Important: an exception is local to the SRS that contains it. If another separately enabled SRS blocks the same domain, an exception in this SRS does not globally override that other list. There is deliberately no universal allow-list because it could weaken unrelated protections; diagnose conflicts in Hiddify logs and disable or adjust the specific conflicting list.

## Parser and conversion scope

ABP-style sources are processed by the official AdGuard Hostlist Compiler, not by a hand-written regular expression parser. Only validated, unscoped domain rules (plus the DNS-safe `$all` form) that can be represented as sing-box domain_suffix rules are emitted. App-, source-domain-, request-type-, priority-, and other modifier-scoped rules are skipped rather than silently widened into global DNS blocks.

Cosmetic selectors, scriptlets, URL-path rules, regex rules, IP rules, and other non-domain constructs cannot be represented faithfully as domain_suffix rules. Their skipped counts are recorded in rules/manifest.json.

The build imports every source URL, format, and exclusion from the live official NextDNS Recommended definition and records that exact definition, its source count, exclusions, and sanitizer coverage in `rules/manifest.json`. It applies the IANA root-zone TLD sanitizer. The definition also names `url-shorteners`, `bin-hostnames`, `bin-domains`, and `ddns`, but does not specify their authoritative data snapshots, matching rules, or versioning. Public third-party lists with similar names are not proof of parity, so they are not substituted. The manifest explicitly reports these four stages as not replicated. Consequently `nextdns-ads-trackers.srs` is a reproducible conversion of the published feeds and exclusions with partial sanitizer parity—not an exact clone of NextDNS's hosted service. Do not label it fully equivalent.

## Build and validation

The mobile aggregate records source-set count, pre-deduplication domain occurrences, unique domains, and the number of duplicate domains removed within identical exception scopes. CI checks that these counts reconcile and that no X source URL depends on the retired feature branch.

GitHub Actions:

- Uses Node.js 24 and the AdGuard Hostlist Compiler.
- Runs parser regression tests.
- Fetches the upstream definitions and feeds.
- Generates source-specific sing-box JSON rule sets, then creates `mobile-adblock.json` from only the nine mobile-specific sources and `ublock-complete.json` from the nine uBlock feeds, preserving each source's exception scope.
- Compiles `mobile-adblock.srs` and `ublock-complete.srs`, plus one independent SRS for each remaining list; validates every SRS with sing-box 1.14.8.
- Fails unless the expected nine SRS files pass validation; the two NextDNS-native features are explicitly recorded as native-only integrations.
- Checks out the latest branch head under serialized concurrency and pushes generated changes without rebasing stale binary artifacts.

## Hiddify usage

Open Actions → Build rule sets → Run workflow. After a successful run, import `mobile-adblock.srs` for the combined mobile rules, `ublock-complete.srs` for all uBlock DNS-compatible feeds, and the individual SRS files for the other lists. The two NextDNS-native features must be enabled in NextDNS itself and cannot be imported as Hiddify SRS files. The combined YouTube/Spotify/Reddit SRS avoids `googlevideo.com` and Spotify audio-delivery endpoints; it reduces selected third-party ad/tracking requests but cannot reproduce NextDNS's special YouTube or Reddit ad-removal behavior. Set each list's outbound to Block.

Do not add a separate global allow-exceptions SRS. Exceptions are already scoped inside the corresponding rule set.

Enable lists incrementally and inspect Hiddify's query/connection logs for false positives before enabling all lists together.

<!-- uBlock Origin DNS-feed build trigger -->

## Social app tracker rule sets

- The TikTok tracker source is compiled from HaGeZi's official `native.tiktok.txt` and included in the combined SRS. It targets native tracking/fingerprinting endpoints and is not a guarantee of removing TikTok feed ads. The upstream list also contains ByteDance/CapCut-related endpoints; test the apps you use.
- The X tracker source includes the two X ad API hostnames listed in AdGuard's `SpywareFilter/sections/mobile.txt`: `ads-api.x.com` and `ads-api.twitter.com`. These upstream entries are plain domain rules without an `$app` modifier; they are not Android-app-scoped. The generated DNS SRS blocks both hostnames globally for every app using this DNS path. The source is stored on `main` (no feature-branch dependency). Treat it as experimental and test X login, posting, media and notifications.
- The combined mobile SRS also includes the official AdGuard SpywareFilter mobile section as a DNS-safe subset. The parser keeps only exact, unscoped `||domain^` rules; it deliberately drops `$app`, `$domain`, `$third-party`, platform directives, wildcard hosts, URL paths and other scoped rules because DNS SRS cannot preserve those conditions. This adds mobile-app telemetry/tracker endpoints, not a promise of removing first-party feed ads. These domains are global for all apps using Hiddify DNS and may affect analytics, attribution or some app features; test after enabling.
- The combined mobile SRS also includes HaGeZi's official `native.samsung.txt` feed for Samsung-native ad and telemetry endpoints. This is DNS-wide rather than scoped to Samsung Android phones: it can affect Samsung services on other devices using the SRS. Validate Samsung Account sign-in, Galaxy Store, SmartThings, Samsung Health, Find, Pass, push notifications and device diagnostics after enabling. The source is maintained by HaGeZi and is also listed in AdGuard's Hostlists Registry.
- The combined mobile SRS now also includes HaGeZi's official `native.apple.txt` feed for Apple/iOS native ad and telemetry endpoints. This is DNS-wide rather than iOS-app-scoped: it can affect Apple services on any device using the SRS, so test iCloud, App Store, push notifications, Apple Music and device analytics after enabling. Android OEM-specific feeds (Samsung, Xiaomi, Huawei, OPPO/Realme and Vivo) are not bundled until the device brand is known, because their native tracker rules can affect manufacturer services.
- The combined mobile SRS includes the official AdGuard mobile ads definition, the AdAway default hosts feed (documented by AdAway as blocking mobile ad providers and some analytics providers), and the official AdGuard mobile spyware section, plus TikTok and X tracker sources. AdAway is converted from hosts format into DNS domain rules and applies to all apps using this DNS path on Android and iOS; it is not an app-specific rule set. Overlapping domains across the social aggregate and individual TikTok/X sources are deduplicated only when their exception scopes match; distinct exception scopes remain separate.
- Snapchat has limited ad-endpoint coverage through the official AdGuard Mobile Ads filter (including `adsapi.snapchat.com`); this is a general mobile feed, not an app-scoped Snapchat ruleset, so it must be tested for false positives. Instagram and Telegram do not currently have a verified, safe, app-exclusive DNS feed in this project. Their core domains and shared APIs are intentionally not blocked. Telegram sponsored messages and Instagram feed ads cannot be reliably removed by a generic DNS SRS.
- Mobile games: the existing AdGuard Mobile Ads source is included in the single combined SRS. Creating another copy under a games-only name would duplicate the same feed and DNS cannot retain per-game app scope.

Enable these lists individually, inspect Hiddify query logs, and verify sign-in, feed loading, notifications, media playback and rewarded-ad behavior before keeping them enabled.

## YouTube + Spotify + Reddit experimental rule set

The YouTube/Spotify source is included in `rules/mobile-adblock.srs`. It includes selected third-party ad domains plus Spotify endpoints `ads-fa.spotify.com` and `adeventtracker.spotify.com`. It also includes `events.reddit.com` and `events.redditmedia.com`, which EasyPrivacy identifies as Reddit event/telemetry hosts. Those two Reddit entries are tracker/telemetry filtering only; they are not a verified way to remove promoted posts from the official Reddit app. We deliberately do not block broad Reddit content/API/CDN hosts, `googlevideo.com`, Spotify audio delivery, analytics, crash reporting, or other service-critical endpoints. This is a conservative DNS experiment, not a promise of ad-free playback or feeds; monitor app behavior and Hiddify logs after enabling it.


### Curated Android/iOS ad endpoints

A small reviewed subset from [Perflyst Android Tracking](https://github.com/Perflyst/PiHoleBlocklist/blob/master/android-tracking.txt) and [BlackJack8/iOSAdblockList](https://github.com/BlackJack8/iOSAdblockList) is included in the single mobile aggregate as `mobile-platform-curated`. It keeps selected advertising and ad-measurement endpoints (including selected Snapchat, Apple advertising SDK, ad-network and attribution hosts) and excludes known login/core API, crash-reporting and shared content-delivery hosts. The iOS list is older and very broad; only overlapping or clearly ad-related entries were considered, not imported wholesale. The retained rules are global DNS blocks, not Android/iOS app-scoped rules, and may affect attribution, analytics, rewarded ads or ad-supported app features. Validate sign-in, notifications, media, in-app purchases and game/reward flows after enabling. The source snapshot is intentionally curated rather than automatically mirroring either upstream list.
