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

Logged-in scan with headers/cookies:

```bash
node api-scanner.js https://example.com/ --cookie "token=xxx; JSESSIONID=xxx" --header "Authorization: Bearer xxx"
```

Concurrent download and known-status filtering:

```bash
node api-scanner.js https://example.com/ --concurrency 16 --status 200,401,403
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
- `--header <name: value>`: add a custom HTTP header. Can be used multiple times.
- `--cookie <value>`: add a Cookie header for logged-in pages and JS/API discovery.
- `--status <rules>`: keep APIs with known status matching codes or ranges, such as `200,401,403`, `2xx`, or `200-299`. Static endpoints without a real response status are kept.
- `--concurrency <n>`: concurrent JS downloads, default `8`, max `64`.
- `--found-by` / `--no-found-by`: show or hide discovery source columns in reports. Enabled by default.
- `--chrome <path>`: specify Chrome/Edge executable.
- `--no-sources`: do not save sourcemap or webpack source artifacts.
- `--timeout <ms>`: request timeout, default `20000`.
- `--quiet`: reduce progress logging.

## Outputs

Files are written to:

```text
scan-results/<domain>/
```

- `<domain>.txt`: API URI list with API prefix only, for example `/api/user/login`.
- `<domain>-GET.txt`, `<domain>-POST.txt`, etc.: API URI lists grouped by request method.
- `<domain>-runtime-api.txt`: API URI list observed from browser runtime XHR/fetch network traffic.
- `<domain>-runtime-GET.txt`, `<domain>-runtime-POST.txt`, etc.: runtime API URI lists grouped by request method.
- `<domain>-api-sources.tsv`: endpoint source evidence, including method, status, URI, found-by, and source chain.
- `<domain>-js.txt`: verified JavaScript URLs only.
- `<domain>-js-skipped.txt`: candidate JS URLs skipped because they returned non-JS content such as HTML fallback.
- `<domain>-js-duplicates.txt`: URLs skipped because another URL had identical SHA256 content.
- `API_DOC.md`: Markdown API report with detected stack, JS stats, and endpoint tables.
- `API_DOC.html`: searchable/filterable HTML report. Interfaces, JavaScript files, sourcemap restored sources, and webpack bundles are collapsible sections.
- `scan.json`: full structured output for further processing.
- `<domain>-sourcemap/`: restored sourcemap files and `sourcesContent`.
- `<domain>-webpackage/`: saved webpack bundles.

## Notes

This is static plus first-page runtime analysis. It does not guarantee complete coverage for apps that require login, permissions, business clicks, encrypted payloads, or server-generated route menus.

When an HTTPS certificate is expired or self-signed, the scanner first tries normal verification, then automatically retries with certificate verification disabled for that scan.
