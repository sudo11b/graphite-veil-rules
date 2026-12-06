#!/usr/bin/env python3
"""Builds Graphite Veil's block rules from EasyList and EasyPrivacy.

Build tooling only. It runs AdGuard's SafariConverterLib (GPL-3.0) as a separate
program; nothing from the converter is linked into the app.

Steps:
  1. Download EasyList and EasyPrivacy (plain GET, no cookies, generic user agent).
  2. Convert each list to WebKit content-rule JSON with ConverterTool.
  3. Split each list into chunks of at most CHUNK_SIZE rules. WebKit's
     "ignore-previous-rules" exceptions only apply inside their own list, so every
     chunk repeats all of its list's exceptions at the end.
  4. Write the chunks, a manifest.json (version, sha256 and rule count per file)
     and ATTRIBUTION.md to the output folder.

Usage:
  build_rules.py --converter /path/to/ConverterTool --out <folder> [--cache <folder>]

The rule lists are licensed CC BY-SA 3.0 (chosen from the EasyList dual license).
Credit: The EasyList authors (https://easylist.to/).
"""

import argparse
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
}

# Rules per chunk before exceptions are appended. Smaller chunks compile faster,
# use less memory while compiling, and a bad chunk only loses its own slice.
CHUNK_SIZE = 40_000
# WebKit refuses a list longer than this.
WEBKIT_LIMIT = 150_000
SAFARI_VERSION = "26"

ATTRIBUTION = """# Graphite Veil block rules

These files are converted from the following filter lists and are licensed under the
Creative Commons Attribution-ShareAlike 3.0 Unported license
(https://creativecommons.org/licenses/by-sa/3.0/), chosen from the lists' dual license
(GPLv3 or CC BY-SA 3.0).

Credit: The EasyList authors (https://easylist.to/).

- EasyList: https://easylist.to/easylist/easylist.txt
- EasyPrivacy: https://easylist.to/easylist/easyprivacy.txt

Changes: the lists were converted to WebKit content-blocking JSON with AdGuard's
SafariConverterLib and split into chunks of at most {chunk_size} rules, with the
exception rules repeated in every chunk. No filters were added or edited by hand.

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
    parser.add_argument("--cache", help="folder with easylist.txt / easyprivacy.txt to use instead of downloading")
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
            for list_id, rules_in_chunk in chunk(rules, category):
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
        f.write(ATTRIBUTION.format(chunk_size=f"{CHUNK_SIZE:,}", versions="\n".join(versions)))
    print(f"version {manifest['version']}, {sum(f['ruleCount'] for f in files):,} rules in {len(files)} files")


if __name__ == "__main__":
    main()
