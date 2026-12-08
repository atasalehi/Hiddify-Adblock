#!/usr/bin/env python3
import json, re, urllib.request
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "rules"
OUT.mkdir(exist_ok=True)
UA = "Hiddify-Adblock-Builder/1.0"
SOURCES = {
 "nextdns-ads-trackers": [
  ("https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts","hosts"),
  ("https://raw.githubusercontent.com/jdlingyu/ad-wars/master/hosts","hosts"),
  ("https://raw.githubusercontent.com/tiuxo/hosts/master/ads","hosts")],
 "oisd": [("https://big.oisd.nl/","auto")],
 "adguard-mobile-ads": [("https://filters.adtidy.org/windows/filters/11.txt","abp")],
 "adguard-dns-filter": [("https://adguardteam.github.io/HostlistsRegistry/assets/filter_1.txt","abp")],
 "goodbye-ads": [("https://raw.githubusercontent.com/jerryn70/GoodbyeAds/master/Hosts/GoodbyeAds.txt","hosts")],
 "hagezi-multi-pro-plus-plus": [("https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/pro.plus.txt","abp")],
 "easylist-dns-subset": [("https://easylist.to/easylist/easylist.txt","abp")],
 "shadowwhisperer-tracking": [("https://adguardteam.github.io/HostlistsRegistry/assets/filter_69.txt","abp")]
}
DEFS = [
 "https://raw.githubusercontent.com/nextdns/blocklists/main/blocklists/nextdns-recommended.json",
 "https://raw.githubusercontent.com/nextdns/blocklists/main/blocklists/adguard-dns-filter.json"
]
DOMAIN = re.compile(r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$",re.I)
ABP = re.compile(r"^\|\|([a-z0-9.*_-]+\.[a-z]{2,})(?:\^|\$|$)",re.I)

def get(url):
 req=urllib.request.Request(url,headers={"User-Agent":UA})
 with urllib.request.urlopen(req,timeout=50) as r:
  if r.status != 200: raise RuntimeError(f"HTTP {r.status}: {url}")
  return r.read(30_000_000).decode("utf-8-sig","replace")

def valid(d):
 d=d.lower().rstrip(".")
 return len(d)<=253 and bool(DOMAIN.fullmatch(d))

def parse(text,fmt):
 found=set()
 for raw in text.splitlines():
  s=raw.strip()
  if not s or s.startswith(("!","#","[","@@")): continue
  if fmt=="abp":
   m=ABP.match(s)
   if m:
    d=m.group(1).lower().lstrip("*.")
    if valid(d): found.add(d)
   continue
  parts=s.split()
  if fmt=="hosts" or (fmt=="auto" and len(parts)>1 and parts[0] in ("0.0.0.0","127.0.0.1","::","::1")):
   if len(parts)>1 and parts[0] in ("0.0.0.0","127.0.0.1","::","::1"):
    for d in parts[1:]:
     if valid(d): found.add(d)
   continue
  d=s.lower().rstrip(".")
  if d.startswith("||"): d=d[2:].split("^",1)[0]
  if d.startswith("*."): d=d[2:]
  if valid(d): found.add(d)
 return found

def rule(domains):
 return {"version":3,"rules":[{"domain_suffix":sorted(domains)}]}

manifest={"generated_utc":datetime.now(timezone.utc).isoformat(),"sources":{},"counts":{},"notes":[]}
for name,feeds in SOURCES.items():
 domains=set()
 for url,fmt in feeds:
  parsed=parse(get(url),fmt)
  if len(parsed)<10: raise RuntimeError(f"Feed too small or unsupported: {name} ({len(parsed)}): {url}")
  domains.update(parsed)
  manifest["sources"].setdefault(name,[]).append({"url":url,"parsed_domains":len(parsed)})
 if len(domains)<10: raise RuntimeError(f"Not enough domains in {name}")
 (OUT/f"{name}.json").write_text(json.dumps(rule(domains),separators=(",",":"))+"\n")
 manifest["counts"][name]=len(domains)

allow=set()
for url in DEFS:
 obj=json.loads(get(url))
 for item in obj.get("exclusions",[]):
  d=item.strip().lower()
  if d.startswith("*."): d=d[2:]
  if valid(d): allow.add(d)
if not allow: raise RuntimeError("Official exception sources returned no valid exclusions")
(OUT/"allow-exceptions.json").write_text(json.dumps(rule(allow),separators=(",",":"))+"\n")
manifest["counts"]["allow-exceptions"]=len(allow)
manifest["exclusion_sources"]=DEFS
manifest["notes"]=[
 "YouTube and Reddit NextDNS beta features have no verified public feed; no synthetic SRS files are generated.",
 "EasyList is reduced to domain-only DNS-compatible rules; cosmetic rules are omitted.",
 "NextDNS exclusions are preserved, but its sanitizer pipeline is not replicated.",
 "Place allow-exceptions before all blocking rules in Hiddify."
]
(OUT/"manifest.json").write_text(json.dumps(manifest,indent=2)+"\n")
print(json.dumps(manifest["counts"],indent=2))
