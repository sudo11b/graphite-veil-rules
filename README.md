# Graphite Veil block rules

This folder holds the tooling that builds Graphite Veil's tracker and ad block rules. It is
meant to be published as its own **public** repository, together with a nightly job that puts
the converted files on a public static host. Nothing in it is linked into the app.

## What it does

1. Downloads [EasyList](https://easylist.to/easylist/easylist.txt),
   [EasyPrivacy](https://easylist.to/easylist/easyprivacy.txt), the
   [EasyList Cookie List](https://secure.fanboy.co.nz/fanboy-cookiemonster.txt) and a set of
   hostname blocklists (the kind a Pi-hole uses, listed in `build_rules.py`).
2. Converts the filter lists to WebKit content-blocking JSON with AdGuard's
   [SafariConverterLib](https://github.com/AdguardTeam/SafariConverterLib) (GPL-3.0), run as a
   separate program. Hostname lists are merged into one block rule per host, covering its
   subdomains, for every request except opening the host as a page. A few hosts that serve
   pages' own stylesheets or images are left out (`PAGE_ASSET_HOSTS`, each with the site it broke).
3. Splits each list into chunks of at most 40,000 rules (WebKit's limit is 150,000 per list).
   Exception rules only apply inside their own list, so every chunk repeats them.
4. Writes the chunks, a `manifest.json` (version, SHA-256 and rule count per file) and
   `ATTRIBUTION.md`.

The app downloads `manifest.json`, fetches only the files whose checksum changed, verifies every
checksum, and compiles them on the device. The requests carry no cookies, identifiers or device
details.

## Run it locally

```sh
git clone --depth 1 --branch v4.3.2 https://github.com/AdguardTeam/SafariConverterLib.git
(cd SafariConverterLib && swift build -c release --product ConverterTool)
python3 build_rules.py --converter SafariConverterLib/.build/release/ConverterTool --out out
```

## Licenses

- `ads-*` and `privacy-*` are licensed **CC BY-SA 3.0**, chosen from EasyList's dual license
  (GPLv3 or CC BY-SA 3.0). Credit: The EasyList authors (https://easylist.to/). They stay publicly
  downloadable under the same license, which is one reason this repository and the host are public.
- `cookies-*` comes from the EasyList Cookie List, **CC BY 3.0**. The hide rules for banner elements that DuckDuckGo autoconsent (MPL-2.0) answers in the app are removed from it, so the banner stays visible long enough to be answered (`carve_out.py`; the list of elements comes from autoconsent's published `rules.json`).
- `hosts-*` is merged from hostname lists, each under its own license (MIT, CC BY 3.0, CC BY 4.0);
  `ATTRIBUTION.md` names every source. A list is only added when its own license allows
  commercial use and redistribution. Popular aggregated lists that include non-commercial
  sources (for example MVPS or Dan Pollock's hosts) or GPL lists are not used.
- SafariConverterLib is GPL-3.0 and is only used here, never in the app.
- `build_rules.py` and the workflow are © CarbonCode.

## Files

- `build_rules.py`: the build script.
- `nightly.yml`: the GitHub Actions workflow (goes in `.github/workflows/` of the public repo).
