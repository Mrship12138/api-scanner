# URL API Scanner

Zero-dependency Node.js CLI for discovering JavaScript assets and API endpoints from modern web apps.

The script is kept as a single file, but internally follows an adapter-style structure:

- Config adapters: discover API base config from common fields such as `apiUrl`, `baseURL`, `apiPrefix`, `VITE_API_BASE_URL`, `REACT_APP_API_BASE_URL`.
- Bundler adapters: discover JavaScript from HTML, Webpack/Vue CLI chunks, Vite assets, Next.js `_next/static`, Nuxt `_nuxt`, browser runtime requests, and optional HAR files.
- API extractor adapters: detect `axios`, `request/service`, `fetch`, `jQuery.ajax`, Angular-style `httpClient`, `superagent`, GraphQL, `url` properties, and string literals.

## Usage

```bash
node api-scanner.js https://example.com/
```

Safer static mode, without browser clicking:

```bash
node api-scanner.js https://example.com/ --no-browser
```

Browser runtime mode:

```bash
node api-scanner.js https://example.com/ --browser --crawl --browser-wait 20000
```

Import HAR:

```bash
node api-scanner.js https://example.com/ --har network.har
```

## Options

- `--out <dir>`: output directory, default `scan-results`.
- `--max-apps <n>`: max child apps to scan, default `20`.
- `--include-cross`: also download cross-origin JS.
- `--min-confidence <low|medium|high>`: output threshold for API docs and TXT, default `medium`.
- `--browser` / `--no-browser`: enable or disable headless Chrome/Edge collection. Browser is enabled by default.
- `--crawl` / `--no-crawl`: click visible elements in browser mode. Crawl is enabled by default.
- `--crawl-rounds <n>`: click rounds per app, default `2`.
- `--route-chunks` / `--no-route-chunks`: enable or disable static lazy chunk extraction. Enabled by default.
- `--sourcemap-scan` / `--no-sourcemap-scan`: scan restored sourcemap source code for APIs. Enabled by default.
- `--har <file>`: import JS/API URLs from a Chrome HAR export.
- `--chrome <path>`: specify Chrome/Edge executable.
- `--no-sources`: do not save sourcemap or webpack source artifacts.
- `--timeout <ms>`: request timeout, default `20000`.

## Outputs

Files are written to:

```text
scan-results/<domain>/
```

- `<domain>.txt`: API URI list with API prefix only, for example `/api/user/login`.
- `<domain>-js.txt`: verified JavaScript URLs only.
- `<domain>-js-skipped.txt`: candidate JS URLs skipped because they returned non-JS content such as HTML fallback.
- `<domain>-js-duplicates.txt`: URLs skipped because another URL had identical SHA256 content.
- `API_DOC.md`: Markdown API report with detected stack, JS stats, and endpoint tables.
- `scan.json`: full structured output for further processing.
- `<domain>-sourcemap/`: restored sourcemap files and `sourcesContent`.
- `<domain>-webpackage/`: saved webpack bundles.

## Notes

This is static plus first-page runtime analysis. It does not guarantee complete coverage for apps that require login, permissions, business clicks, encrypted payloads, or server-generated route menus.
