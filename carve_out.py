#!/usr/bin/env python3
"""Removes from the EasyList Cookie List rules the selectors DuckDuckGo autoconsent acts on.

The cookie list hides banners with CSS. autoconsent can only answer a banner it can see, so a banner
hidden by the list never gets its required-only choice recorded. This drops, from each hide rule,
exactly the selectors that autoconsent's rules look for or click (visible, waitForVisible,
waitForThenClick, click, prehideSelectors). Everything else in the list stays: site-specific banners
autoconsent does not know about are still hidden. Block rules are not touched: a consent script the
list stops from loading shows no banner at all.

As a program, rewrites an existing rules folder in place (cookies-*.json and manifest.json):

    carve_out.py <rules folder> <autoconsent rules.json>

build_rules.py calls carve() itself when given --autoconsent-rules.
"""
import hashlib
import json
import os
import sys

ACTION_KEYS = ("visible", "waitForVisible", "waitForThenClick", "click")


def selectors_from_autoconsent(rules: dict) -> set:
    """Every selector autoconsent's CMP rules need to see or click, whitespace-normalised."""
    found = set()

    def add(value):
        if isinstance(value, str):
            found.add(normalise(value))
        elif isinstance(value, list):
            for item in value:
                add(item)

    def walk(node):
        if isinstance(node, dict):
            for key, value in node.items():
                if key in ACTION_KEYS or key == "prehideSelectors":
                    add(value)
                walk(value)
        elif isinstance(node, list):
            for item in node:
                walk(item)

    for cmp in rules.get("autoconsent", []):
        walk(cmp)
    found.discard("")
    return found


def normalise(selector: str) -> str:
    return " ".join(selector.split())


def split_selector_list(selectors: str) -> list:
    """Splits a CSS selector list at top-level commas (not inside brackets, parentheses or quotes)."""
    parts, depth, quote, current = [], 0, "", []
    for ch in selectors:
        if quote:
            current.append(ch)
            if ch == quote:
                quote = ""
        elif ch in "\"'":
            quote = ch
            current.append(ch)
        elif ch in "([":
            depth += 1
            current.append(ch)
        elif ch in ")]":
            depth -= 1
            current.append(ch)
        elif ch == "," and depth == 0:
            parts.append("".join(current))
            current = []
        else:
            current.append(ch)
    parts.append("".join(current))
    return [p.strip() for p in parts if p.strip()]


def carve(rules: list, autoconsent_selectors: set) -> tuple:
    """Returns (rules without autoconsent's selectors, number of selectors dropped)."""
    kept, dropped = [], 0
    for rule in rules:
        action = rule.get("action", {})
        if action.get("type") != "css-display-none":
            kept.append(rule)
            continue
        parts = split_selector_list(action.get("selector", ""))
        remaining = [p for p in parts if normalise(p) not in autoconsent_selectors]
        dropped += len(parts) - len(remaining)
        if not remaining:
            continue
        if len(remaining) != len(parts):
            rule = {**rule, "action": {**action, "selector": ", ".join(remaining)}}
        kept.append(rule)
    return kept, dropped


def rewrite_folder(folder: str, autoconsent_rules_path: str) -> None:
    selectors = selectors_from_autoconsent(json.load(open(autoconsent_rules_path, encoding="utf-8")))
    manifest_path = os.path.join(folder, "manifest.json")
    manifest = json.load(open(manifest_path, encoding="utf-8"))
    digest, total_dropped = hashlib.sha256(), 0
    for entry in manifest["lists"]:
        if entry["id"].startswith("cookies"):
            path = os.path.join(folder, entry["file"])
            rules, dropped = carve(json.load(open(path, encoding="utf-8")), selectors)
            total_dropped += dropped
            encoded = json.dumps(rules, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
            open(path, "wb").write(encoded)
            entry["sha256"] = hashlib.sha256(encoded).hexdigest()
            entry["ruleCount"] = len(rules)
        digest.update(entry["sha256"].encode())
    manifest["version"] = manifest["version"].split("-")[0] + "-" + digest.hexdigest()[:12]
    with open(manifest_path, "w", encoding="utf-8") as f:
        json.dump(manifest, f, indent=2)
        f.write("\n")
    print(f"dropped {total_dropped:,} selectors; version {manifest['version']}, "
          f"{sum(e['ruleCount'] for e in manifest['lists']):,} rules")


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    rewrite_folder(sys.argv[1], sys.argv[2])
