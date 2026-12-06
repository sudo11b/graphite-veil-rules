# Graphite Veil block rules

This folder holds the tooling that builds Graphite Veil's tracker and ad block rules. It is
meant to be published as its own **public** repository, together with a nightly job that puts
the converted files on a public static host. Nothing in it is linked into the app.

## What it does

1. Downloads [EasyList](https://easylist.to/easylist/easylist.txt) and
   [EasyPrivacy](https://easylist.to/easylist/easyprivacy.txt).
2. Converts them to WebKit content-blocking JSON with AdGuard's
   [SafariConverterLib](https://github.com/AdguardTeam/SafariConverterLib) (GPL-3.0), run as a
   separate program.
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

- The converted rule files are licensed **CC BY-SA 3.0**, chosen from EasyList's dual license
  (GPLv3 or CC BY-SA 3.0). Credit: The EasyList authors (https://easylist.to/). They stay publicly
  downloadable under the same license, which is one reason this repository and the host are public.
- SafariConverterLib is GPL-3.0 and is only used here, never in the app.
- `build_rules.py` and the workflow are © CarbonCode.

## Files

- `build_rules.py`: the build script.
- `.github/workflows/nightly.yml`: the nightly job that builds the rules and publishes them to https://rules.carboncode.app/v1/.
