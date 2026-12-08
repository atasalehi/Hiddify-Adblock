# Hiddify AdBlock Rules

Generated sing-box binary rule sets (`.srs`) for Hiddify routing.

## Important limitations
- DNS rule sets block domains, not cosmetic browser rules. EasyList is converted to a DNS-compatible domain subset only.
- NextDNS YouTube Ad Blocking and Reddit Ad Blocking are NextDNS-managed beta features. No verified public feed has been found, so this project does not fabricate SRS files for them.
- Official NextDNS Recommended and AdGuard DNS Filter exclusions are exported to `allow-exceptions.srs`. This preserves listed exclusions, but does not reproduce NextDNS's full sanitizer pipeline.
- HaGeZi Multi PRO++ is aggressive. Combining all lists creates overlap and can increase false positives.

## Rule sets
Eight domain feeds are generated, plus the exception set:
1. NextDNS Ads & Trackers (source-based approximation)
2. OISD
3. AdGuard Mobile Ads
4. AdGuard DNS Filter
5. Goodbye Ads
6. HaGeZi Multi PRO++
7. EasyList DNS subset
8. ShadowWhisperer Tracking
9. Allow exceptions (put before block rules)

## Hiddify
After the first successful GitHub Actions run, open **Actions → Build rule sets → Run workflow** if it has not run automatically. Then use the raw URLs under `rules/` in Hiddify's custom rule-set URL field.

Add `allow-exceptions.srs` before the block lists and give it the normal/allowed route for your configuration. Add the block lists afterward and set their action to Block if your Hiddify version exposes that action. Start with one list and test before enabling all of them.

## Conversion scope
Only domain-level rules supported by sing-box are retained. ABP cosmetic selectors, scriptlets, element hiding, and unsupported modifiers are omitted. Each build validates the generated JSON and compiles/decompiles each SRS with sing-box.

GitHub Actions refreshes feeds daily and can be run manually.
