#!/usr/bin/env python3
"""Builds Graphite Veil's block rules from EasyList, EasyPrivacy, the EasyList Cookie List and
a set of hostname blocklists.

Build tooling only. It runs AdGuard's SafariConverterLib (GPL-3.0) as a separate
program; nothing from the converter is linked into the app.

Steps:
  1. Download the filter lists (plain GET, no cookies, generic user agent).
  2. Convert each Adblock-syntax list to WebKit content-rule JSON with ConverterTool.
     Hostname lists (hosts or plain-domain files, the kind a Pi-hole uses) are converted here:
     one block rule per host, covering its subdomains, for every request except opening the
     host as a page, so links through such hosts still work.
  3. Split each list into chunks of at most CHUNK_SIZE rules. WebKit's
     "ignore-previous-rules" exceptions only apply inside their own list, so every
     chunk repeats all of its list's exceptions at the end.
  4. Write the chunks, a manifest.json (version, sha256 and rule count per file)
     and ATTRIBUTION.md to the output folder.

Usage:
  build_rules.py --converter /path/to/ConverterTool --out <folder> [--cache <folder>]

Licenses: see ATTRIBUTION (below). Only lists whose own license allows commercial use and
redistribution are used; aggregated lists that include non-commercial sources are not.
"""

import argparse
import carve_out
import datetime
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import urllib.request

SOURCES = {
    # category: (url, display name)
    "ads": ("https://easylist.to/easylist/easylist.txt", "EasyList"),
    "privacy": ("https://easylist.to/easylist/easyprivacy.txt", "EasyPrivacy"),
    "cookies": ("https://secure.fanboy.co.nz/fanboy-cookiemonster.txt", "EasyList Cookie List"),
}

# Hostname lists, merged into the "hosts" lists. Each one's own license allows commercial use.
HOST_SOURCES = [
    # (url, display name, license)
    ("https://raw.githubusercontent.com/AdAway/adaway.github.io/master/hosts.txt", "AdAway default blocklist", "CC BY 3.0"),
    ("https://raw.githubusercontent.com/StevenBlack/hosts/master/data/StevenBlack/hosts", "Steven Black's ad-hoc list", "MIT"),
    ("https://raw.githubusercontent.com/FadeMind/hosts.extras/master/add.2o7Net/hosts", "FadeMind add.2o7Net", "MIT"),
    ("https://raw.githubusercontent.com/tiuxo/hosts/master/ads", "Tiuxo hostlist (ads)", "CC BY 4.0"),
    ("https://raw.githubusercontent.com/AdguardTeam/cname-trackers/master/data/combined_disguised_ads_justdomains.txt",
     "AdGuard CNAME-disguised ad domains", "MIT"),
]

# Never block these as hosts, even if a list names them (would break pages or the system).
HOST_ALLOWLIST = {"localhost", "localhost.localdomain", "local", "broadcasthost", "ip6-localhost", "ip6-loopback",
                  "0.0.0.0", "127.0.0.1"}

# Hosts a hostname list names that serve pages' own stylesheets, scripts or images; blocking them
# breaks the page. EasyList's path rules still apply to them. Each entry says which site it broke.
PAGE_ASSET_HOSTS = {
    "assets.minutemediacdn.com": "si.com and other Minute Media sites: their only stylesheet",
    "images2.minutemediacdn.com": "si.com and other Minute Media sites: article images",
}

# Every resource type except "document", so following a link through a listed host still opens.
HOST_RESOURCE_TYPES = ["image", "style-sheet", "script", "font", "media", "svg-document", "ping", "fetch",
                       "websocket", "other", "popup"]

# Rules per chunk before exceptions are appended. Smaller chunks compile faster,
# use less memory while compiling, and a bad chunk only loses its own slice.
CHUNK_SIZE = 40_000
# WebKit refuses a list longer than this.
WEBKIT_LIMIT = 150_000
SAFARI_VERSION = "26"

ATTRIBUTION = """# Graphite Veil block rules

## Filter lists (ads-*, privacy-*, cookies-*)

Converted from the following filter lists. Credit: The EasyList authors (https://easylist.to/).

- EasyList (ads-*) and EasyPrivacy (privacy-*): licensed under the Creative Commons
  Attribution-ShareAlike 3.0 Unported license (https://creativecommons.org/licenses/by-sa/3.0/),
  chosen from the lists' dual license (GPLv3 or CC BY-SA 3.0).
  - https://easylist.to/easylist/easylist.txt
  - https://easylist.to/easylist/easyprivacy.txt
- EasyList Cookie List (cookies-*): licensed under the Creative Commons Attribution 3.0 license
  (https://creativecommons.org/licenses/by/3.0/), as stated in the list.
  - https://secure.fanboy.co.nz/fanboy-cookiemonster.txt

Changes: the lists were converted to WebKit content-blocking JSON with AdGuard's
SafariConverterLib and split into chunks of at most {chunk_size} rules, with the
exception rules repeated in every chunk. No filters were added or edited by hand.

## Hostname lists (hosts-*)

Merged from these lists, each under its own license:

{host_credits}

Changes: hostnames were lower-cased, de-duplicated, and dropped when a parent domain is
already listed; each remaining host became one WebKit block rule. No hosts were added by hand.
These hosts were left out because they serve pages' own files:

{page_asset_hosts}

Source versions:
{versions}
"""


def download(url: str) -> bytes:
    request = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0", "Accept": "text/plain"})
    with urllib.request.urlopen(request, timeout=60) as response:
        return response.read()


def list_version(text: str) -> str:
    for line in text.splitlines()[:40]:
        if line.startswith("! Version:") or line.startswith("! Last modified:"):
            return line[2:].strip()
    return "unknown"


def convert(converter: str, rules_path: str) -> list:
    with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as out:
        out_path = out.name
    try:
        subprocess.run(
            [converter, "convert", "--safari-version", SAFARI_VERSION, "--advanced-blocking", "false",
             "--input-path", rules_path, "--safari-rules-json-path", out_path],
            check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        with open(out_path, encoding="utf-8") as f:
            return json.load(f)
    finally:
        os.unlink(out_path)


def parse_hosts(text: str) -> set:
    """Hostnames from a hosts file, a plain domain list or an Adblock-style ||domain^ list."""
    import re
    valid = re.compile(r"^(?=.{1,253}$)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z][a-z0-9-]{1,62}$")
    hosts = set()
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip().lower()
        if not line or line.startswith("!"):
            continue
        parts = line.split()
        host = parts[1] if len(parts) > 1 and parts[0] in ("0.0.0.0", "127.0.0.1", "::", "::1") else parts[0]
        host = host.removeprefix("||").removesuffix("^").removeprefix("*.").rstrip(".")
        if host not in HOST_ALLOWLIST and host not in PAGE_ASSET_HOSTS and valid.match(host):
            hosts.add(host)
    return hosts


def collapse(hosts: set) -> list:
    """Drops hosts whose parent domain is also listed (the parent's rule covers them)."""
    kept = []
    for host in sorted(hosts, key=lambda h: h.count(".")):
        labels = host.split(".")
        if not any(".".join(labels[i:]) in hosts for i in range(1, len(labels) - 1)):
            kept.append(host)
    return sorted(kept)


def host_rule(host: str) -> dict:
    escaped = host.replace(".", "\\.")
    return {"trigger": {"url-filter": f"^[^:]+://+([^:/]+\\.)?{escaped}[:/]", "resource-type": HOST_RESOURCE_TYPES},
            "action": {"type": "block"}}


def chunk(rules: list, category: str) -> list:
    exceptions = [r for r in rules if r["action"]["type"] == "ignore-previous-rules"]
    others = [r for r in rules if r["action"]["type"] != "ignore-previous-rules"]
    if len(exceptions) + CHUNK_SIZE > WEBKIT_LIMIT:
        sys.exit(f"{category}: {len(exceptions)} exceptions leave no room for rules in a chunk")
    chunks = []
    for index, start in enumerate(range(0, max(len(others), 1), CHUNK_SIZE), start=1):
        chunks.append((f"{category}-{index}", others[start:start + CHUNK_SIZE] + exceptions))
    return chunks


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--converter", required=True, help="path to SafariConverterLib's ConverterTool")
    parser.add_argument("--out", required=True, help="output folder (replaced)")
    parser.add_argument("--cache", help="folder with already-downloaded Adblock-syntax lists, by file name")
    parser.add_argument("--autoconsent-rules", help="autoconsent's rules.json; its selectors are carved out of the cookie list "
                                                    "(see carve_out.py)")
    args = parser.parse_args()

    os.makedirs(args.out, exist_ok=True)
    for name in os.listdir(args.out):
        if name.endswith(".json") or name == "ATTRIBUTION.md":
            os.unlink(os.path.join(args.out, name))

    files, versions, digest = [], [], hashlib.sha256()
    with tempfile.TemporaryDirectory() as work:
        for category, (url, display) in SOURCES.items():
            filename = os.path.basename(url)
            cached = os.path.join(args.cache, filename) if args.cache else None
            data = open(cached, "rb").read() if cached and os.path.exists(cached) else download(url)
            text = data.decode("utf-8", errors="replace")
            versions.append(f"- {display}: {list_version(text)}")
            source_path = os.path.join(work, filename)
            with open(source_path, "w", encoding="utf-8") as f:
                f.write(text)

            rules = convert(args.converter, source_path)
            if category == "cookies" and args.autoconsent_rules:
                rules, dropped = carve_out.carve(
                    rules, carve_out.selectors_from_autoconsent(json.load(open(args.autoconsent_rules, encoding="utf-8"))))
                print(f"cookies: carved {dropped:,} selectors that autoconsent acts on")
            for list_id, rules_in_chunk in chunk(rules, category):
                encoded = json.dumps(rules_in_chunk, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
                file_name = f"{list_id}.json"
                with open(os.path.join(args.out, file_name), "wb") as f:
                    f.write(encoded)
                sha = hashlib.sha256(encoded).hexdigest()
                digest.update(sha.encode())
                files.append({"id": list_id, "file": file_name, "sha256": sha, "ruleCount": len(rules_in_chunk)})
                print(f"{list_id}: {len(rules_in_chunk):,} rules, {len(encoded) / 1e6:.1f} MB")

        hosts, host_credits = set(), []
        for url, display, license_name in HOST_SOURCES:
            found = parse_hosts(download(url).decode("utf-8", errors="replace"))
            hosts |= found
            host_credits.append(f"- {display} ({license_name}): {url} ({len(found):,} hosts)")
        host_rules = [host_rule(h) for h in collapse(hosts)]
        for list_id, rules_in_chunk in chunk(host_rules, "hosts"):
            encoded = json.dumps(rules_in_chunk, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
            file_name = f"{list_id}.json"
            with open(os.path.join(args.out, file_name), "wb") as f:
                f.write(encoded)
            sha = hashlib.sha256(encoded).hexdigest()
            digest.update(sha.encode())
            files.append({"id": list_id, "file": file_name, "sha256": sha, "ruleCount": len(rules_in_chunk)})
            print(f"{list_id}: {len(rules_in_chunk):,} rules, {len(encoded) / 1e6:.1f} MB")

    now = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)
    manifest = {
        "version": now.strftime("%Y%m%d") + "-" + digest.hexdigest()[:12],
        "generatedAt": now.isoformat().replace("+00:00", "Z"),
        "lists": files,
    }
    with open(os.path.join(args.out, "manifest.json"), "w", encoding="utf-8") as f:
        json.dump(manifest, f, indent=2)
        f.write("\n")
    with open(os.path.join(args.out, "ATTRIBUTION.md"), "w", encoding="utf-8") as f:
        f.write(ATTRIBUTION.format(chunk_size=f"{CHUNK_SIZE:,}", versions="\n".join(versions),
                                    host_credits="\n".join(host_credits),
                                    page_asset_hosts="\n".join(f"- {h} ({why})" for h, why in sorted(PAGE_ASSET_HOSTS.items()))))
    print(f"version {manifest['version']}, {sum(f['ruleCount'] for f in files):,} rules in {len(files)} files")


if __name__ == "__main__":
    main()
