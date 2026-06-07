#!/usr/bin/env node
'use strict';

const fs = require('fs/promises');
const crypto = require('crypto');
const { spawn } = require('child_process');
const http = require('http');
const https = require('https');
const path = require('path');
const os = require('os');
const zlib = require('zlib');

const DEFAULT_OUTPUT_DIR = 'scan-results';
const DEFAULT_MAX_APPS = 20;
const USER_AGENT =
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 API-Scanner/1.0';

const HTTP_METHODS = ['GET', 'POST', 'PUT', 'DELETE', 'PATCH', 'OPTIONS', 'HEAD'];

const CONFIG_ADAPTERS = [
  {
    name: 'common-api-config',
    fields: {
      apiUrl: ['apiUrl', 'baseURL', 'baseUrl', 'apiBaseUrl', 'API_BASE_URL', 'VITE_API_BASE_URL', 'REACT_APP_API_BASE_URL'],
      requestPrefix: ['requestPrefix', 'apiPrefix', 'baseApi', 'BASE_API', 'VITE_API_PREFIX', 'REACT_APP_API_PREFIX'],
      projectPrefix: ['projectPrefix', 'publicPath', 'base', 'assetsPublicPath']
    }
  }
];

const API_EXTRACTOR_ADAPTERS = [
  { name: 'axios-method', confidence: 'high' },
  { name: 'fetch', confidence: 'high' },
  { name: 'request-object', confidence: 'high' },
  { name: 'jquery-ajax', confidence: 'high' },
  { name: 'graphql', confidence: 'medium' },
  { name: 'url-property', confidence: 'medium' },
  { name: 'string-literal', confidence: 'low' }
];

function usage() {
  console.log(`
Usage:
  node api-scanner.js <url> [options]

Options:
  --out <dir>          Output directory. Default: scan-results
  --max-apps <n>       Max child apps to scan. Default: 20
  --include-cross      Also download cross-origin JS files
  --min-confidence <v> Output threshold: low, medium, high. Default: medium
  --browser            Use local headless Chrome/Edge to collect runtime JS
  --no-browser         Disable browser collection
  --route-chunks       Extract lazy JS chunks from route/webpack bundles. Default: on
  --no-route-chunks    Disable route/webpack chunk extraction
  --sourcemap-scan     Scan restored sourcemap source code for APIs. Default: on
  --no-sourcemap-scan  Disable API scan on restored sourcemap sources
  --crawl              Click all visible page elements in headless browser. Default: on
  --no-crawl           Disable browser auto-click crawl
  --crawl-rounds <n>   Click crawl rounds per page. Default: 2
  --har <file>         Import JS/API URLs from Chrome HAR/Network export
  --header <k:v>       Add HTTP header. Can be used multiple times
  --cookie <value>     Add Cookie header for logged-in pages
  --status <rules>     Keep known-status APIs by code/range, e.g. 200,401,403 or 2xx,3xx
  --concurrency <n>    Concurrent JS downloads. Default: 8
  --found-by           Include discovery source columns in reports. Default: on
  --no-found-by        Hide discovery source columns in reports
  --quiet              Reduce progress logging
  --browser-wait <ms>  Wait after page load when --browser is used. Default: 15000
  --chrome <path>      Chrome/Edge executable path
  --no-sources         Do not save sourcemap/webpack source files
  --timeout <ms>       Request timeout. Default: 20000
  --help               Show help

Examples:
  node api-scanner.js https://meikang-humagmc.msuncloud.cn/
  node api-scanner.js https://example.com/app/ --out reports --include-cross
`);
}

function parseArgs(argv) {
  const args = {
    url: null,
    outDir: DEFAULT_OUTPUT_DIR,
    maxApps: DEFAULT_MAX_APPS,
    includeCross: false,
    minConfidence: 'medium',
    browser: true,
    routeChunks: true,
    sourcemapScan: true,
    crawl: true,
    crawlRounds: 2,
    harPath: '',
    headers: {},
    cookie: '',
    ignoreCertErrors: false,
    statusRules: '',
    statusFilter: null,
    concurrency: 8,
    foundBy: true,
    quiet: false,
    browserWait: 15000,
    chromePath: '',
    saveSources: true,
    timeout: 20000
  };

  for (let i = 2; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--help' || arg === '-h') {
      args.help = true;
    } else if (arg === '--out') {
      args.outDir = argv[++i];
    } else if (arg === '--max-apps') {
      args.maxApps = Number(argv[++i]);
    } else if (arg === '--include-cross') {
      args.includeCross = true;
    } else if (arg === '--min-confidence') {
      args.minConfidence = argv[++i];
    } else if (arg === '--browser') {
      args.browser = true;
    } else if (arg === '--no-browser') {
      args.browser = false;
    } else if (arg === '--route-chunks') {
      args.routeChunks = true;
    } else if (arg === '--no-route-chunks') {
      args.routeChunks = false;
    } else if (arg === '--sourcemap-scan') {
      args.sourcemapScan = true;
    } else if (arg === '--no-sourcemap-scan') {
      args.sourcemapScan = false;
    } else if (arg === '--crawl') {
      args.crawl = true;
    } else if (arg === '--no-crawl') {
      args.crawl = false;
    } else if (arg === '--crawl-rounds') {
      args.crawlRounds = Number(argv[++i]);
    } else if (arg === '--har') {
      args.harPath = argv[++i];
    } else if (arg === '--header') {
      const header = argv[++i] || '';
      const splitAt = header.indexOf(':');
      if (splitAt <= 0) throw new Error('--header must be formatted as "Name: value"');
      args.headers[header.slice(0, splitAt).trim().toLowerCase()] = header.slice(splitAt + 1).trim();
    } else if (arg === '--cookie') {
      args.cookie = argv[++i] || '';
      if (args.cookie) args.headers.cookie = args.cookie;
    } else if (arg === '--ignore-cert-errors') {
      args.ignoreCertErrors = true;
    } else if (arg === '--status') {
      args.statusRules = argv[++i] || '';
    } else if (arg === '--concurrency') {
      args.concurrency = Number(argv[++i]);
    } else if (arg === '--found-by') {
      args.foundBy = true;
    } else if (arg === '--no-found-by') {
      args.foundBy = false;
    } else if (arg === '--quiet') {
      args.quiet = true;
    } else if (arg === '--browser-wait') {
      args.browserWait = Number(argv[++i]);
    } else if (arg === '--chrome') {
      args.chromePath = argv[++i];
    } else if (arg === '--no-sources') {
      args.saveSources = false;
    } else if (arg === '--timeout') {
      args.timeout = Number(argv[++i]);
    } else if (!args.url) {
      args.url = arg;
    } else {
      throw new Error(`Unknown argument: ${arg}`);
    }
  }

  if (!args.help && !args.url) {
    throw new Error('Missing url');
  }
  if (!['low', 'medium', 'high'].includes(args.minConfidence)) {
    throw new Error('--min-confidence must be one of: low, medium, high');
  }
  if (!Number.isFinite(args.concurrency) || args.concurrency < 1) {
    throw new Error('--concurrency must be a positive number');
  }
  args.concurrency = Math.min(64, Math.floor(args.concurrency));
  args.statusFilter = parseStatusFilter(args.statusRules);
  return args;
}

function logProgress(options, message) {
  if (options?.quiet) return;
  const now = new Date().toISOString().slice(11, 19);
  console.log(`[${now}] ${message}`);
}

function parseStatusFilter(value) {
  const raw = String(value || '').trim();
  if (!raw) return null;
  const rules = raw.split(',').map((item) => item.trim()).filter(Boolean);
  if (!rules.length) return null;
  return (status) => {
    const code = Number(status);
    if (!Number.isFinite(code) || code <= 0) return true;
    return rules.some((rule) => {
      const range = rule.match(/^(\d{3})-(\d{3})$/);
      if (range) return code >= Number(range[1]) && code <= Number(range[2]);
      const family = rule.match(/^([1-5])xx$/i);
      if (family) return Math.floor(code / 100) === Number(family[1]);
      return code === Number(rule);
    });
  };
}

function statusAllowed(status, options) {
  return !options?.statusFilter || options.statusFilter(status);
}

function mergeHeaders(options) {
  return {
    'user-agent': USER_AGENT,
    accept: '*/*',
    'accept-encoding': 'gzip, deflate, br',
    ...(options?.headers || {})
  };
}

function normalizeBaseUrl(input) {
  const url = new URL(input);
  url.hash = '';
  return url.href;
}

function sanitizeName(value) {
  return value.replace(/[^a-zA-Z0-9._-]+/g, '_').replace(/^_+|_+$/g, '') || 'site';
}

function safeFilePath(value) {
  return value
    .replace(/^[a-zA-Z]+:\/\//, '')
    .replace(/[?#].*$/, '')
    .replace(/^[\\/]+/, '')
    .replace(/[<>:"|?*\x00-\x1F]/g, '_')
    .replace(/\.\.+/g, '_');
}

function hashShort(value) {
  return crypto.createHash('sha1').update(value).digest('hex').slice(0, 10);
}

function ensureTrailingSlash(value) {
  return value.endsWith('/') ? value : `${value}/`;
}

function joinUrlPath(...parts) {
  const joined = parts
    .filter((part) => part !== undefined && part !== null && `${part}` !== '')
    .map((part) => `${part}`.replace(/^\/+|\/+$/g, ''))
    .filter(Boolean)
    .join('/');
  return joined ? `/${joined}` : '';
}

function uniqueBy(items, keyFn) {
  const seen = new Set();
  const result = [];
  for (const item of items) {
    const key = keyFn(item);
    if (!seen.has(key)) {
      seen.add(key);
      result.push(item);
    }
  }
  return result;
}

function confidenceRank(value) {
  return { low: 1, medium: 2, high: 3 }[value] || 0;
}

function filterByConfidence(endpoints, minConfidence) {
  const min = confidenceRank(minConfidence);
  return endpoints.filter((endpoint) => confidenceRank(endpoint.confidence) >= min);
}

function endpointPathWithPrefix(endpointUrl, apiBase) {
  try {
    const endpoint = new URL(endpointUrl);
    const base = new URL(apiBase);
    const prefix = base.pathname.replace(/\/$/, '') || '/';
    if (prefix !== '/' && endpoint.pathname !== prefix && !endpoint.pathname.startsWith(`${prefix}/`)) {
      return '';
    }
    return `${endpoint.pathname}${endpoint.search}`;
  } catch {
    return '';
  }
}

function normalizeMethod(method) {
  const normalized = String(method || '').trim().toUpperCase();
  return HTTP_METHODS.includes(normalized) ? normalized : 'UNKNOWN';
}

function groupEndpointsByMethod(items) {
  const groups = new Map();
  for (const item of items) {
    const method = normalizeMethod(item.method);
    if (!groups.has(method)) groups.set(method, []);
    groups.get(method).push(item);
  }
  const order = [...HTTP_METHODS, 'UNKNOWN'];
  return order
    .filter((method) => groups.has(method))
    .map((method) => [method, groups.get(method)]);
}

async function fetchText(url, timeoutMs, options = {}) {
  try {
    return await requestText(url, timeoutMs, 0, options);
  } catch (error) {
    if (!options.ignoreCertErrors && isCertificateError(error)) {
      options.ignoreCertErrors = true;
      options.autoIgnoredCertErrors = true;
      logProgress(options, `certificate: ${error.code || error.message}; retry with certificate verification disabled`);
      return requestText(url, timeoutMs, 0, options);
    }
    throw error;
  }
}

function isCertificateError(error) {
  const code = String(error?.code || '');
  const message = String(error?.message || '');
  return [
    'CERT_HAS_EXPIRED',
    'DEPTH_ZERO_SELF_SIGNED_CERT',
    'SELF_SIGNED_CERT_IN_CHAIN',
    'UNABLE_TO_VERIFY_LEAF_SIGNATURE',
    'UNABLE_TO_GET_ISSUER_CERT',
    'ERR_TLS_CERT_ALTNAME_INVALID'
  ].includes(code) || /certificate|cert|self[- ]signed|expired|unable to verify/i.test(message);
}

function requestText(url, timeoutMs, redirectCount, options) {
  return new Promise((resolve, reject) => {
    const parsed = new URL(url);
    const client = parsed.protocol === 'https:' ? https : http;
    const requestOptions = {
      method: 'GET',
      timeout: timeoutMs,
      headers: mergeHeaders(options)
    };
    if (parsed.protocol === 'https:' && options?.ignoreCertErrors) {
      requestOptions.rejectUnauthorized = false;
    }
    const req = client.request(parsed, requestOptions, (res) => {
      const status = res.statusCode || 0;
      const location = res.headers.location;
      if ([301, 302, 303, 307, 308].includes(status) && location && redirectCount < 5) {
        res.resume();
        resolve(requestText(new URL(location, parsed).href, timeoutMs, redirectCount + 1, options));
        return;
      }

      const chunks = [];
      res.on('data', (chunk) => chunks.push(chunk));
      res.on('end', () => {
        const buffer = Buffer.concat(chunks);
        decodeBody(buffer, res.headers['content-encoding'])
          .then((decoded) => {
            resolve({
              ok: status >= 200 && status < 300,
              status,
              url,
              contentType: String(res.headers['content-type'] || ''),
              server: String(res.headers.server || ''),
              byteLength: decoded.length,
              text: decoded.toString(detectCharset(res.headers['content-type']))
            });
          })
          .catch(reject);
      });
    });

    req.on('timeout', () => {
      req.destroy(new Error(`Request timeout after ${timeoutMs}ms: ${url}`));
    });
    req.on('error', reject);
    req.end();
  });
}

function decodeBody(buffer, encoding) {
  const normalized = String(encoding || '').toLowerCase();
  if (normalized.includes('br')) return new Promise((resolve, reject) => zlib.brotliDecompress(buffer, (err, out) => err ? reject(err) : resolve(out)));
  if (normalized.includes('gzip')) return new Promise((resolve, reject) => zlib.gunzip(buffer, (err, out) => err ? reject(err) : resolve(out)));
  if (normalized.includes('deflate')) return new Promise((resolve, reject) => zlib.inflate(buffer, (err, out) => err ? reject(err) : resolve(out)));
  return Promise.resolve(buffer);
}

function detectCharset(contentType) {
  const charset = String(contentType || '').match(/charset=([^;]+)/i)?.[1]?.trim().toLowerCase();
  if (!charset || charset === 'utf-8' || charset === 'utf8') return 'utf8';
  if (charset === 'latin1' || charset === 'iso-8859-1') return 'latin1';
  return 'utf8';
}

function isJavaScriptResponse(resp) {
  const contentType = String(resp.contentType || '').toLowerCase();
  if (/javascript|ecmascript|application\/x-javascript|text\/js/.test(contentType)) return true;
  if (/text\/html|application\/json|text\/css|image\//.test(contentType)) return false;
  const sample = String(resp.text || '').slice(0, 500).trim();
  if (/^<!doctype html/i.test(sample) || /^<html[\s>]/i.test(sample)) return false;
  return /(?:webpackJsonp|__webpack_require__|webpackChunk|import\(|export\s+|function\s*\(|var\s+|let\s+|const\s+)/.test(sample);
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function findChromePath(explicitPath) {
  const candidates = [
    explicitPath,
    'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe',
    'C:\\Program Files (x86)\\Google\\Chrome\\Application\\chrome.exe',
    'C:\\Program Files\\Microsoft\\Edge\\Application\\msedge.exe',
    'C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe'
  ].filter(Boolean);
  return candidates.find((candidate) => {
    try {
      require('fs').accessSync(candidate);
      return true;
    } catch {
      return false;
    }
  }) || '';
}

function getFreePort() {
  return new Promise((resolve, reject) => {
    const server = require('net').createServer();
    server.listen(0, '127.0.0.1', () => {
      const port = server.address().port;
      server.close(() => resolve(port));
    });
    server.on('error', reject);
  });
}

async function collectBrowserJs(pageUrl, options, apiBase = '') {
  if (!options.browser) return { jsUrls: [], apiRequests: [], errors: [] };
  if (typeof WebSocket === 'undefined') {
    return { jsUrls: [], apiRequests: [], errors: ['Node.js WebSocket is unavailable; browser mode skipped'] };
  }

  const chromePath = findChromePath(options.chromePath);
  if (!chromePath) {
    return { jsUrls: [], apiRequests: [], errors: ['Chrome/Edge executable not found; browser mode skipped'] };
  }

  const port = await getFreePort();
  const profileDir = path.join(os.tmpdir(), `api-scanner-chrome-${process.pid}-${port}`);
  const args = [
    '--headless=new',
    '--disable-gpu',
    '--disable-extensions',
    '--disable-background-networking',
    '--disable-dev-shm-usage',
    '--no-first-run',
    '--no-default-browser-check',
    `--remote-debugging-port=${port}`,
    `--user-data-dir=${profileDir}`,
    'about:blank'
  ];
  if (options.ignoreCertErrors) {
    args.splice(args.length - 1, 0, '--ignore-certificate-errors', '--allow-insecure-localhost');
  }
  const child = spawn(chromePath, args, { stdio: 'ignore', windowsHide: true });
  const errors = [];
  logProgress(options, `browser: launch headless Chrome for ${pageUrl}`);

  try {
    let version;
    for (let i = 0; i < 60; i += 1) {
      try {
        version = JSON.parse((await fetchText(`http://127.0.0.1:${port}/json/version`, 2000, options)).text);
        break;
      } catch {
        await sleep(250);
      }
    }
    if (!version) throw new Error('Chrome DevTools endpoint did not become ready');

    const targets = JSON.parse((await fetchText(`http://127.0.0.1:${port}/json/list`, 3000, options)).text);
    const target = targets.find((item) => item.type === 'page' && item.webSocketDebuggerUrl) || targets[0];
    if (!target?.webSocketDebuggerUrl) throw new Error('No debuggable page target found');

    const jsUrls = new Set();
    const apiRequests = new Map();
    const pendingRequests = new Map();
    await withCdp(target.webSocketDebuggerUrl, async (cdp) => {
      cdp.on('Network.requestWillBeSent', (params) => {
        if (!params?.requestId || !params?.request) return;
        pendingRequests.set(params.requestId, {
          url: params.request.url,
          method: params.request.method || '',
          postData: params.request.postData || '',
          resourceType: params.type || ''
        });
      });
      cdp.on('Network.responseReceived', (params) => {
        const responseUrl = params?.response?.url || '';
        const mime = params?.response?.mimeType || '';
        const type = params?.type || '';
        if (/\.js(?:[?#].*)?$/i.test(responseUrl) || type === 'Script' || /javascript/i.test(mime)) {
          if (isPlausibleScriptUrl(responseUrl)) jsUrls.add(responseUrl);
        }
        const req = pendingRequests.get(params.requestId) || {};
        if (isLikelyApiRuntimeRequest(responseUrl, type, mime, apiBase)) {
          apiRequests.set(`${req.method || ''} ${responseUrl}`, {
            url: responseUrl,
            method: req.method || '',
            status: params.response?.status || 0,
            resourceType: type,
            mime,
            postData: req.postData || ''
          });
        }
      });
      await cdp.send('Network.enable');
      if (Object.keys(options.headers || {}).length) {
        await cdp.send('Network.setExtraHTTPHeaders', { headers: options.headers });
      }
      await cdp.send('Page.enable');
      logProgress(options, `browser: navigate ${pageUrl}`);
      await cdp.send('Page.navigate', { url: pageUrl });
      logProgress(options, `browser: wait ${options.browserWait}ms`);
      await sleep(options.browserWait);

      for (const url of await collectRuntimeJs(cdp)) {
        if (isPlausibleScriptUrl(url)) jsUrls.add(url);
      }
      logProgress(options, `browser: initial resources js=${jsUrls.size}, api=${apiRequests.size}`);

      if (options.crawl) {
        for (let round = 0; round < options.crawlRounds; round += 1) {
          const clicked = await clickAllVisibleElements(cdp);
          logProgress(options, `browser: crawl round ${round + 1}/${options.crawlRounds}, clicked=${clicked}`);
          await sleep(Math.max(2000, Math.floor(options.browserWait / 3)));
          for (const url of await collectRuntimeJs(cdp)) {
            if (isPlausibleScriptUrl(url)) jsUrls.add(url);
          }
          logProgress(options, `browser: after crawl round ${round + 1}, js=${jsUrls.size}, api=${apiRequests.size}`);
          if (!clicked) break;
        }
      }
    });

    return { jsUrls: [...jsUrls], apiRequests: [...apiRequests.values()], errors };
  } catch (error) {
    errors.push(`Browser JS collection failed for ${pageUrl}: ${error.message}`);
    return { jsUrls: [], apiRequests: [], errors };
  } finally {
    child.kill();
    await fs.rm(profileDir, { recursive: true, force: true }).catch(() => {});
  }
}

function isLikelyApiRuntimeRequest(url, resourceType, mime, apiBase) {
  if (!url) return false;
  if (/\.(js|css|png|jpe?g|gif|svg|ico|woff2?|ttf|map|html?)(?:[?#].*)?$/i.test(url)) return false;
  if (resourceType && !/XHR|Fetch|Document|Other/i.test(resourceType)) return false;
  if (/javascript|css|image|font/i.test(mime || '')) return false;
  if (apiBase) {
    const uri = endpointPathWithPrefix(url, apiBase);
    if (uri) return true;
  }
  try {
    const parsed = new URL(url);
    return /\/(api|auth|oauth|graphql|rest|gateway|service)\b/i.test(parsed.pathname);
  } catch {
    return false;
  }
}

async function collectRuntimeJs(cdp) {
  const result = await cdp.send('Runtime.evaluate', {
    returnByValue: true,
    expression: `(() => {
      const urls = new Set();
      for (const entry of performance.getEntriesByType('resource')) {
        if (/\\.js(?:[?#].*)?$/i.test(entry.name) || /javascript/i.test(entry.initiatorType || '')) urls.add(entry.name);
      }
      for (const script of document.scripts) {
        if (script.src) urls.add(script.src);
      }
      return [...urls];
    })()`
  });
  return result?.result?.value || [];
}

async function clickAllVisibleElements(cdp) {
  const result = await cdp.send('Runtime.evaluate', {
    returnByValue: true,
    awaitPromise: true,
    expression: `(async () => {
      const selectors = [
        'a[href]',
        'button',
        '[role="button"]',
        '[role="menuitem"]',
        '[role="tab"]',
        '.el-menu-item',
        '.el-submenu__title',
        '.el-tabs__item',
        '.ant-menu-item',
        '.ant-tabs-tab',
        '[onclick]'
      ];
      const seen = new Set();
      const elements = [];
      for (const selector of selectors) {
        for (const el of document.querySelectorAll(selector)) {
          if (seen.has(el)) continue;
          seen.add(el);
          const rect = el.getBoundingClientRect();
          const style = getComputedStyle(el);
          if (rect.width <= 0 || rect.height <= 0) continue;
          if (style.visibility === 'hidden' || style.display === 'none' || style.pointerEvents === 'none') continue;
          elements.push(el);
        }
      }
      let clicked = 0;
      for (const el of elements.slice(0, 300)) {
        try {
          el.scrollIntoView({ block: 'center', inline: 'center' });
          await new Promise(resolve => setTimeout(resolve, 60));
          el.click();
          clicked += 1;
          await new Promise(resolve => setTimeout(resolve, 180));
        } catch {}
      }
      return clicked;
    })()`
  });
  return Number(result?.result?.value || 0);
}

function withCdp(wsUrl, callback) {
  return new Promise((resolve, reject) => {
    const ws = new WebSocket(wsUrl);
    let nextId = 1;
    const pending = new Map();
    const handlers = new Map();
    const cdp = {
      send(method, params = {}) {
        const id = nextId++;
        ws.send(JSON.stringify({ id, method, params }));
        return new Promise((res, rej) => pending.set(id, { res, rej, method }));
      },
      on(method, handler) {
        handlers.set(method, handler);
      }
    };

    ws.onopen = async () => {
      try {
        await callback(cdp);
        ws.close();
        resolve();
      } catch (error) {
        ws.close();
        reject(error);
      }
    };
    ws.onerror = () => reject(new Error(`WebSocket failed: ${wsUrl}`));
    ws.onmessage = (event) => {
      const message = JSON.parse(event.data);
      if (message.id && pending.has(message.id)) {
        const item = pending.get(message.id);
        pending.delete(message.id);
        if (message.error) item.rej(new Error(`${item.method}: ${message.error.message}`));
        else item.res(message.result);
      } else if (message.method && handlers.has(message.method)) {
        handlers.get(message.method)(message.params);
      }
    };
  });
}

function extractAttr(tag, name) {
  const quoted = new RegExp(`${name}\\s*=\\s*(['"])(.*?)\\1`, 'i');
  const quotedMatch = tag.match(quoted);
  if (quotedMatch) return quotedMatch[2];
  const unquoted = new RegExp(`${name}\\s*=\\s*([^\\s"'=<>` + '`' + `]+)`, 'i');
  return tag.match(unquoted)?.[1] || null;
}

function isPlausibleScriptUrl(url) {
  try {
    const decoded = decodeURIComponent(url);
    return decoded.length <= 500
      && !/^webpack:\/\//i.test(decoded)
      && !/\\n|sourceURL|sourceMappingURL/i.test(decoded)
      && !/[\r\n\t<>]|['"]\s*\+|\+\s*['"]/.test(decoded);
  } catch {
    return url.length <= 500
      && !/^webpack:\/\//i.test(url)
      && !/\\n|sourceURL|sourceMappingURL/i.test(url)
      && !/[\r\n\t<>]|['"]\s*\+|\+\s*['"]/.test(url);
  }
}

function extractHtmlAssets(html, pageUrl) {
  const scripts = [];
  const dynamicScripts = [];
  const jsLinks = [];
  const cssLinks = [];

  for (const match of html.matchAll(/<script\b[^>]*>/gi)) {
    const src = extractAttr(match[0], 'src');
    if (src && isPlausibleScriptUrl(src)) scripts.push(new URL(src, pageUrl).href);
  }

  for (const match of html.matchAll(/<script\b[^>]*>([\s\S]*?)<\/script>/gi)) {
    const body = match[1];
    for (const srcMatch of body.matchAll(/src\s*=\s*['"]([^'"]+\.js[^'"]*)['"]/gi)) {
      if (isPlausibleScriptUrl(srcMatch[1])) {
        dynamicScripts.push(new URL(srcMatch[1], pageUrl).href);
      }
    }
    for (const staticJs of body.matchAll(/['"]((?:https?:\/\/|\/)[^'"\s]+\.js(?:[?#][^'"\s]*)?)['"]/gi)) {
      if (isPlausibleScriptUrl(staticJs[1])) {
        dynamicScripts.push(new URL(staticJs[1], pageUrl).href);
      }
    }
    for (const writeMatch of body.matchAll(/document\.write\(([\s\S]{0,500}?)\)/gi)) {
      const scriptPath = writeMatch[1].match(/src=['"][^'"]*['"]\s*\+\s*([^;]+)/i)
        ? null
        : writeMatch[1].match(/src=['"]([^'"]+\.js[^'"]*)['"]/i)?.[1];
      if (scriptPath && isPlausibleScriptUrl(scriptPath)) dynamicScripts.push(new URL(scriptPath, pageUrl).href);
    }
    const serverInfo = body.match(/src=.*?['"]([^'"]*server-info\.js[^'"]*)['"]/i)?.[1];
    if (serverInfo && isPlausibleScriptUrl(serverInfo)) dynamicScripts.push(new URL(serverInfo, pageUrl).href);
  }

  for (const match of html.matchAll(/<link\b[^>]*>/gi)) {
    const href = extractAttr(match[0], 'href');
    if (!href) continue;
    const absolute = new URL(href, pageUrl).href;
    if (/\.js(?:[?#].*)?$/i.test(href) && isPlausibleScriptUrl(href)) jsLinks.push(absolute);
    if (/\.css(?:[?#].*)?$/i.test(href)) cssLinks.push(absolute);
  }

  return {
    scripts: uniqueBy([...scripts, ...dynamicScripts, ...jsLinks], (x) => x),
    css: uniqueBy(cssLinks, (x) => x)
  };
}

function stripComments(text) {
  return text
    .replace(/\/\*[\s\S]*?\*\//g, '')
    .replace(/(^|[^:])\/\/.*$/gm, '$1');
}

function extractConfig(jsText) {
  const text = stripComments(jsText);
  const config = { adapters: [] };
  const boolFields = ['isOpenNewWindow'];

  for (const adapter of CONFIG_ADAPTERS) {
    let matched = false;
    for (const [targetField, aliases] of Object.entries(adapter.fields)) {
      for (const alias of aliases) {
        const patterns = [
          new RegExp(`${alias}\\s*:\\s*(['"])(.*?)\\1`),
          new RegExp(`${alias}\\s*=\\s*(['"])(.*?)\\1`),
          new RegExp(`['"]${alias}['"]\\s*:\\s*(['"])(.*?)\\1`)
        ];
        for (const re of patterns) {
          const value = text.match(re)?.[2];
          if (value !== undefined && config[targetField] === undefined) {
            config[targetField] = value;
            matched = true;
          }
        }
      }
    }
    if (matched) config.adapters.push(adapter.name);
  }

  for (const field of boolFields) {
    const re = new RegExp(`${field}\\s*:\\s*(true|false)`);
    const value = text.match(re)?.[1];
    if (value !== undefined) config[field] = value === 'true';
  }

  const microApps = [];
  for (const match of text.matchAll(/name\s*:\s*(['"])(.*?)\1\s*,\s*entry\s*:\s*(['"])(.*?)\3/g)) {
    microApps.push({ name: match[2], entry: match[4] });
  }
  if (microApps.length) config.microApps = microApps;

  if (!config.adapters.length) delete config.adapters;
  return config;
}

function inferApiBase(appUrl, config) {
  const app = new URL(appUrl);
  const apiUrl = config.apiUrl || config.baseURL || '';
  const requestPrefix = config.requestPrefix || config.apiPrefix || '';
  const projectPrefix = config.projectPrefix || '';

  if (/^https?:\/\//i.test(apiUrl)) {
    return new URL(joinUrlPath('', requestPrefix), ensureTrailingSlash(apiUrl)).href.replace(/\/$/, '');
  }

  const prefixPath = joinUrlPath(projectPrefix, apiUrl, requestPrefix);
  if (prefixPath) {
    return `${app.origin}${prefixPath}`;
  }

  return app.origin;
}

function detectTechnologies(html, jsSamples, config) {
  const text = `${html || ''}\n${jsSamples.join('\n').slice(0, 3_000_000)}`;
  const frameworks = [];
  const bundlers = [];
  const libraries = [];

  const addIf = (list, name, re) => {
    if (re.test(text) && !list.includes(name)) list.push(name);
  };

  addIf(frameworks, 'Vue', /\bnew Vue\b|\bVue\.use\b|vue-router|vuex|__VUE__/i);
  addIf(frameworks, 'React', /\bReactDOM\.render\b|\bcreateRoot\s*\(|__REACT_DEVTOOLS_GLOBAL_HOOK__|\/react(?:-dom)?\//i);
  addIf(frameworks, 'Angular', /\bng-version\b|@angular\/core|\bplatformBrowserDynamic\b/i);
  addIf(frameworks, 'qiankun', /\bqiankun\b|registerMicroApps|single-spa/i);

  addIf(bundlers, 'Webpack', /webpackJsonp|__webpack_require__|webpackChunk|webpackBootstrap/i);
  addIf(bundlers, 'Vite', /\/@vite\/client|import\.meta\.env|__vite__|vite\/preload-helper/i);
  addIf(bundlers, 'Next.js', /__NEXT_DATA__|\/_next\/static\//i);
  addIf(bundlers, 'Nuxt', /__NUXT__|\/_nuxt\//i);
  addIf(bundlers, 'Umi', /umi\.(?:js|css)|\/umi\./i);

  addIf(libraries, 'axios', /\baxios\b/i);
  addIf(libraries, 'fetch', /\bfetch\s*\(/i);
  addIf(libraries, 'Element UI', /\.el-button|element-ui/i);
  addIf(libraries, 'Ant Design', /ant-design|\.ant-btn/i);
  addIf(libraries, 'ECharts', /\becharts\b/i);

  return {
    frameworks,
    bundlers,
    libraries,
    configAdapters: config.adapters || []
  };
}

function looksLikeEndpoint(value) {
  if (!value || value.length > 300) return false;
  if (value === '//:0' || /^https?:\/\/[:/]/i.test(value) || /^\/\/[:/]/.test(value)) return false;
  if (/^(https?:)?\/\//i.test(value)) return true;
  if (!value.startsWith('/')) return false;
  if (/\.(js|css|png|jpe?g|gif|svg|ico|woff2?|ttf|map|html?|json|pdf|xlsx?)(?:[?#].*)?$/i.test(value)) {
    return false;
  }
  if (/^\/(js|css|img|images|assets|static|fonts|favicon|PASSTools)\b/i.test(value)) {
    return false;
  }
  return /\/[a-zA-Z0-9_-]/.test(value);
}

function resolveEndpoint(rawUrl, apiBase, appUrl) {
  const cleaned = rawUrl.trim();
  if (/^https?:\/\//i.test(cleaned)) return cleaned;
  if (/^\/\//.test(cleaned)) return new URL(appUrl).protocol + cleaned;
  if (cleaned.startsWith('/')) {
    const base = new URL(apiBase);
    const basePath = base.pathname.replace(/\/$/, '');
    const candidate = cleaned.startsWith(`${basePath}/`) || cleaned === basePath
      ? cleaned
      : joinUrlPath(basePath, cleaned);
    return `${base.origin}${candidate}`;
  }
  return new URL(cleaned, apiBase.endsWith('/') ? apiBase : `${apiBase}/`).href;
}

function snippet(text, index, size = 260) {
  const start = Math.max(0, index - size);
  const end = Math.min(text.length, index + size);
  return text.slice(start, end).replace(/\s+/g, ' ').trim();
}

function inferContentType(context) {
  const lowered = context.toLowerCase();
  if (lowered.includes('multipart/form-data')) return 'multipart/form-data';
  if (lowered.includes('application/x-www-form-urlencoded')) return 'application/x-www-form-urlencoded';
  if (lowered.includes('application/json')) return 'application/json';
  if (/new\s+formdata\s*\(/i.test(context)) return 'multipart/form-data';
  return '';
}

function inferParams(context) {
  const params = new Set();
  const patterns = [
    /\bparams\s*:\s*\{([^{}]{0,500})\}/gi,
    /\bdata\s*:\s*\{([^{}]{0,500})\}/gi,
    /\bbody\s*:\s*JSON\.stringify\s*\(\s*\{([^{}]{0,500})\}/gi
  ];

  for (const re of patterns) {
    for (const match of context.matchAll(re)) {
      for (const key of match[1].matchAll(/([a-zA-Z_$][\w$]*)\s*:/g)) {
        params.add(key[1]);
      }
    }
  }

  for (const query of context.matchAll(/[?&]([a-zA-Z_$][\w$-]*)=/g)) {
    params.add(query[1]);
  }

  return [...params].slice(0, 50);
}

function addEndpoint(results, endpoint) {
  const key = `${endpoint.method || ''} ${endpoint.url}`;
  const existing = results.get(key);
  if (!existing) {
    results.set(key, endpoint);
    return;
  }

  existing.sources = uniqueBy([...existing.sources, ...endpoint.sources], (source) => `${source.file}:${source.pattern}`);
  existing.params = uniqueBy([...(existing.params || []), ...(endpoint.params || [])], (x) => x);
  if (!existing.contentType && endpoint.contentType) existing.contentType = endpoint.contentType;
  if (!existing.raw && endpoint.raw) existing.raw = endpoint.raw;
  if (!existing.status && endpoint.status) existing.status = endpoint.status;
  existing.foundBy = uniqueBy([...(existing.foundBy || []), ...(endpoint.foundBy || [])], (x) => x);
  existing.sourceChain = uniqueBy([...(existing.sourceChain || []), ...(endpoint.sourceChain || [])], (x) => x);
}

function asArray(value) {
  if (Array.isArray(value)) return value;
  return value ? [value] : [];
}

function extractEndpointsFromJs(jsText, sourceUrl, appUrl, apiBase, sourceMeta = {}) {
  const results = new Map();
  const text = jsText;
  const add = (rawUrl, method, index, pattern, confidence = 'medium') => {
    if (!rawUrl || rawUrl.includes('${')) return;
    const raw = rawUrl.replace(/\\\//g, '/');
    if (!looksLikeEndpoint(raw)) return;
    const context = snippet(text, index);
    addEndpoint(results, {
      method: method || inferMethod(context),
      raw,
      url: resolveEndpoint(raw, apiBase, appUrl),
      contentType: inferContentType(context),
      params: inferParams(context),
      confidence,
      status: 0,
      foundBy: uniqueBy([...asArray(sourceMeta.foundBy), pattern].filter(Boolean), (x) => x),
      sourceChain: uniqueBy([...asArray(sourceMeta.sourceChain), sourceUrl].filter(Boolean), (x) => x),
      sources: [{ file: sourceUrl, pattern, context }]
    });
  };

  for (const match of text.matchAll(/\b(?:axios|request|service|\$http|http)\s*\.\s*(get|post|put|delete|patch|head|options)\s*\(\s*(['"`])([^'"`]+)\2/gi)) {
    add(match[3], match[1].toUpperCase(), match.index, 'method-call', 'high');
  }

  for (const match of text.matchAll(/\b(?:this\.)?(?:http|httpClient|request|umiRequest)\s*\.\s*(get|post|put|delete|patch|head|options)\s*\(\s*(['"`])([^'"`]+)\2/gi)) {
    add(match[3], match[1].toUpperCase(), match.index, 'http-client-method', 'high');
  }

  for (const match of text.matchAll(/\b(?:superagent|request)\s*\.\s*(get|post|put|delete|patch|head|options)\s*\(\s*(['"`])([^'"`]+)\2/gi)) {
    add(match[3], match[1].toUpperCase(), match.index, 'superagent-method', 'high');
  }

  for (const match of text.matchAll(/\bfetch\s*\(\s*(['"`])([^'"`]+)\1/gi)) {
    add(match[2], inferMethod(snippet(text, match.index)), match.index, 'fetch', 'high');
  }

  for (const match of text.matchAll(/\b(?:axios|request|service|\$http|http)\s*\(\s*\{([\s\S]{0,1800}?)\}\s*\)/gi)) {
    const obj = match[1];
    const url = obj.match(/\burl\s*:\s*(['"`])([^'"`]+)\1/i)?.[2];
    const method = obj.match(/\bmethod\s*:\s*(['"`])([^'"`]+)\1/i)?.[2]?.toUpperCase();
    add(url, method, match.index, 'request-object', url ? 'high' : 'low');
  }

  for (const match of text.matchAll(/\$\.ajax\s*\(\s*\{([\s\S]{0,1800}?)\}\s*\)/gi)) {
    const obj = match[1];
    const url = obj.match(/\burl\s*:\s*(['"`])([^'"`]+)\1/i)?.[2];
    const method = obj.match(/\b(?:type|method)\s*:\s*(['"`])([^'"`]+)\1/i)?.[2]?.toUpperCase();
    add(url, method, match.index, 'jquery-ajax', url ? 'high' : 'low');
  }

  for (const match of text.matchAll(/\b(?:gql|graphql)\s*(?:\(|`)/gi)) {
    const context = snippet(text, match.index, 800);
    const graphUrl = context.match(/\burl\s*:\s*(['"`])([^'"`]+)\1/i)?.[2]
      || context.match(/\bendpoint\s*:\s*(['"`])([^'"`]+)\1/i)?.[2]
      || '/graphql';
    add(graphUrl, 'POST', match.index, 'graphql', 'medium');
  }

  for (const match of text.matchAll(/\burl\s*:\s*(['"`])([^'"`]+)\1/gi)) {
    add(match[2], inferMethod(snippet(text, match.index)), match.index, 'url-property', 'medium');
  }

  for (const match of text.matchAll(/(['"`])((?:\/api\/|\/[a-zA-Z0-9_-]+\/)[^'"`?#\s]{2,}(?:\?[^'"`\s]*)?)\1/g)) {
    add(match[2], inferMethod(snippet(text, match.index)), match.index, 'string-literal', 'low');
  }

  return [...results.values()];
}

function extractJsUrlsFromJs(jsText, sourceUrl) {
  const urls = [];
  const patterns = [
    /["'`]([^"'`]+\.js(?:\?[^"'`]*)?)["'`]/gi,
    /u\s*\(\s*([^)]+)\s*\)\s*\+\s*["'`](\.js(?:\?[^"'`]*)?)["'`]/gi
  ];

  for (const match of jsText.matchAll(patterns[0])) {
    const raw = match[1].replace(/\\\//g, '/');
    if (!isPlausibleScriptUrl(raw)) continue;
    try {
      urls.push(new URL(raw, sourceUrl).href);
    } catch {}
  }

  const publicPathCandidates = [];
  for (const match of jsText.matchAll(/(?:p|publicPath)\s*=\s*["'`]([^"'`]+)["'`]/gi)) {
    try {
      publicPathCandidates.push(new URL(match[1], sourceUrl).href);
    } catch {}
  }
  const sourceBase = publicPathCandidates[0] || sourceUrl;

  for (const match of jsText.matchAll(/([A-Za-z0-9_-]+)\s*:\s*["'`]([A-Za-z0-9._-]+)["'`]/g)) {
    const file = match[2].endsWith('.js') ? match[2] : `${match[2]}.js`;
    if (!/^[A-Za-z0-9._-]+\.js(?:\?.*)?$/.test(file)) continue;
    try {
      urls.push(new URL(file, sourceBase).href);
    } catch {}
  }

  return uniqueBy(urls, (x) => x);
}

function isLikelyWebpackChunkUrl(candidateUrl, sourceUrl) {
  try {
    const candidate = new URL(candidateUrl);
    const source = new URL(sourceUrl);
    if (candidate.origin !== source.origin) return false;
    if (!/\.js$/i.test(candidate.pathname)) return false;
    const file = path.posix.basename(candidate.pathname);
    if (/^(chunk-|app\.|runtime\.|vendors?\.|chunk-vendors\.|noprefetch-|[0-9]+\.)/i.test(file)) return true;
    if (/\/js\//i.test(candidate.pathname) && /^[A-Za-z0-9._-]+\.[a-f0-9]{6,}\.js$/i.test(file)) return true;
    if (/\/(?:_next|_nuxt|assets|static)\//i.test(candidate.pathname)) return true;
    if (/\/assets\/[A-Za-z0-9._-]+-[A-Za-z0-9_-]{6,}\.js$/i.test(candidate.pathname)) return true;
    return false;
  } catch {
    return false;
  }
}

async function readHarFile(harPath) {
  if (!harPath) return { jsUrls: [], endpointRequests: [], errors: [] };
  try {
    const har = JSON.parse(await fs.readFile(harPath, 'utf8'));
    const entries = har.log?.entries || [];
    const jsUrls = [];
    const endpointRequests = [];
    for (const entry of entries) {
      const requestUrl = entry.request?.url || '';
      const mime = entry.response?.content?.mimeType || '';
      const method = entry.request?.method || '';
      const status = entry.response?.status || 0;
      const postData = entry.request?.postData?.text || '';
      if (!requestUrl) continue;
      if (/\.js(?:[?#].*)?$/i.test(requestUrl) || /javascript/i.test(mime)) jsUrls.push(requestUrl);
      else endpointRequests.push({ url: requestUrl, method, status, mime, postData });
    }
    return {
      jsUrls: uniqueBy(jsUrls, (x) => x),
      endpointRequests: uniqueBy(endpointRequests, (x) => `${x.method} ${x.url}`),
      errors: []
    };
  } catch (error) {
    return { jsUrls: [], endpointRequests: [], errors: [`Failed HAR import ${harPath}: ${error.message}`] };
  }
}

function inferMethod(context) {
  const methodMatch = context.match(/\bmethod\s*:\s*['"]?(GET|POST|PUT|DELETE|PATCH|OPTIONS|HEAD)['"]?/i)
    || context.match(/\btype\s*:\s*['"]?(GET|POST|PUT|DELETE|PATCH|OPTIONS|HEAD)['"]?/i);
  if (methodMatch) return methodMatch[1].toUpperCase();
  return '';
}

function isWebpackBundle(jsText) {
  return /webpackJsonp|__webpack_require__|webpackChunk|webpackBootstrap|\/\/# sourceMappingURL=/i.test(jsText);
}

function sourceMapUrlFromJs(jsText, jsUrl) {
  const match = jsText.match(/\/\/[#@]\s*sourceMappingURL=([^\s]+)/);
  if (!match) return '';
  if (match[1].startsWith('data:')) return match[1];
  return new URL(match[1], jsUrl).href;
}

async function saveSourceArtifacts(jsUrl, jsText, options, errors) {
  const restoredSources = [];
  const artifacts = { webpackage: null, sourcemap: null, restoredSources };
  if (!options.saveSources || !options.sourceDirs) return artifacts;
  const jsPath = safeFilePath(new URL(jsUrl).pathname) || `${hashShort(jsUrl)}.js`;

  if (isWebpackBundle(jsText)) {
    const target = path.join(options.sourceDirs.webpackage, jsPath);
    await fs.mkdir(path.dirname(target), { recursive: true });
    await fs.writeFile(target, jsText, 'utf8');
    artifacts.webpackage = { sourceJs: jsUrl, savedPath: target, jsPath: new URL(jsUrl).pathname };
  }

  const mapUrl = sourceMapUrlFromJs(jsText, jsUrl);
  if (!mapUrl) return artifacts;

  try {
    let mapText = '';
    if (mapUrl.startsWith('data:')) {
      const data = mapUrl.slice(mapUrl.indexOf(',') + 1);
      mapText = mapUrl.includes(';base64,')
        ? Buffer.from(data, 'base64').toString('utf8')
        : decodeURIComponent(data);
    } else {
      const mapResp = await fetchText(mapUrl, options.timeout, options);
      if (!mapResp.ok) {
        errors.push(`Failed sourcemap ${mapUrl}: HTTP ${mapResp.status}`);
        return artifacts;
      }
      mapText = mapResp.text;
    }

    const sourceMap = JSON.parse(mapText);
    const mapTarget = path.join(options.sourceDirs.sourcemap, `${jsPath}.map`);
    await fs.mkdir(path.dirname(mapTarget), { recursive: true });
    await fs.writeFile(mapTarget, mapText, 'utf8');
    artifacts.sourcemap = { sourceJs: jsUrl, mapUrl, savedPath: mapTarget, jsPath: new URL(jsUrl).pathname };

    const sources = Array.isArray(sourceMap.sources) ? sourceMap.sources : [];
    const contents = Array.isArray(sourceMap.sourcesContent) ? sourceMap.sourcesContent : [];
    for (let i = 0; i < sources.length; i += 1) {
      if (contents[i] === undefined || contents[i] === null) continue;
      const sourceName = safeFilePath(sources[i]) || `source-${i}.js`;
      const sourceTarget = path.join(options.sourceDirs.sourcemap, sourceName);
      await fs.mkdir(path.dirname(sourceTarget), { recursive: true });
      await fs.writeFile(sourceTarget, contents[i], 'utf8');
      restoredSources.push({
        url: `sourcemap:${jsUrl}:${sources[i]}`,
        sourceJs: jsUrl,
        sourceName: sources[i],
        savedPath: sourceTarget,
        jsPath: new URL(jsUrl).pathname,
        text: contents[i]
      });
    }
  } catch (error) {
    errors.push(`Failed sourcemap restore for ${jsUrl}: ${error.message}`);
  }
  return artifacts;
}

function buildMarkdownReport(scan) {
  const lines = [];
  lines.push(`# API Scan Report`);
  lines.push('');
  lines.push(`- Root URL: ${scan.rootUrl}`);
  lines.push(`- Generated At: ${new Date().toISOString()}`);
  lines.push(`- Apps Scanned: ${scan.apps.length}`);
  lines.push(`- Output Min Confidence: ${scan.minConfidence}`);
  lines.push(`- Certificate Verification Disabled: ${scan.ignoreCertErrors ? (scan.autoIgnoredCertErrors ? 'auto' : 'yes') : 'no'}`);
  lines.push('');

  for (const app of scan.apps) {
    lines.push(`## ${app.name}`);
    lines.push('');
    lines.push(`- URL: ${app.url}`);
    lines.push(`- API Base: ${app.apiBase}`);
    lines.push(`- HTML Status: ${app.status}`);
    if (app.server) lines.push(`- Server: ${app.server}`);
    lines.push(`- JS Files Found: ${app.jsStats.total}`);
    lines.push(`- JS Files Accessible: ${app.jsStats.accessible}`);
    lines.push(`- JS Files Failed: ${app.jsStats.failed}`);
    lines.push(`- JS Files Skipped Non-JS: ${app.jsStats.notJs || 0}`);
    lines.push(`- JS Files Found By Browser: ${app.jsStats.browserDiscovered || 0}`);
    lines.push(`- JS Files Found By HAR: ${app.jsStats.harDiscovered || 0}`);
    lines.push(`- Sourcemap Sources Restored: ${app.jsStats.restoredSources || 0}`);
    lines.push(`- Runtime APIs Found: ${app.apiStats?.runtime || 0}`);
    lines.push(`- Endpoints Found: ${app.endpoints.length}`);
    lines.push(`- Endpoints In This Report: ${app.reportEndpoints.length}`);
    if (app.errors.length) lines.push(`- Errors: ${app.errors.length}`);
    lines.push('');

    if (app.config && Object.keys(app.config).length) {
      lines.push(`### Public Config`);
      lines.push('');
      lines.push('```json');
      lines.push(JSON.stringify(app.config, null, 2));
      lines.push('```');
      lines.push('');
    }

    if (app.technologies) {
      lines.push(`### Detected Stack`);
      lines.push('');
      lines.push(`- Frameworks: ${(app.technologies.frameworks || []).join(', ') || 'Unknown'}`);
      lines.push(`- Bundlers: ${(app.technologies.bundlers || []).join(', ') || 'Unknown'}`);
      lines.push(`- Libraries: ${(app.technologies.libraries || []).join(', ') || 'Unknown'}`);
      lines.push(`- Config Adapters: ${(app.technologies.configAdapters || []).join(', ') || 'None'}`);
      lines.push('');
    }

    lines.push(`### JavaScript Files`);
    lines.push('');
    const realJsFiles = app.jsFiles.filter((item) => item.ok && item.isJavaScript);
    if (!realJsFiles.length) {
      lines.push('No JavaScript files found.');
      lines.push('');
    } else {
      lines.push(optionsFoundBy(scan) ? '| No. | Status | HTTP | Bytes | Found By | Source Chain | URL |' : '| No. | Status | HTTP | Bytes | URL |');
      lines.push(optionsFoundBy(scan) ? '| ---: | --- | --- | ---: | --- | --- | --- |' : '| ---: | --- | --- | ---: | --- |');
      for (const [index, jsFile] of realJsFiles.entries()) {
        if (optionsFoundBy(scan)) {
          lines.push(`| ${index + 1} | ${jsFile.ok ? 'OK' : 'FAIL'} | ${escapeMd(jsFile.status || '')} | ${jsFile.byteLength || 0} | ${escapeMd((jsFile.foundBy || []).join(', '))} | ${escapeMd((jsFile.sourceChain || []).join(' -> '))} | ${escapeMd(jsFile.url)} |`);
        } else {
          lines.push(`| ${index + 1} | ${jsFile.ok ? 'OK' : 'FAIL'} | ${escapeMd(jsFile.status || '')} | ${jsFile.byteLength || 0} | ${escapeMd(jsFile.url)} |`);
        }
      }
      lines.push('');
    }

    lines.push(`### Interfaces`);
    lines.push('');
    if (!app.reportEndpoints.length) {
      lines.push('No endpoints found by static scan.');
      lines.push('');
    } else {
      for (const [method, endpoints] of groupEndpointsByMethod(app.reportEndpoints)) {
        lines.push(`#### ${method}`);
        lines.push('');
        lines.push(optionsFoundBy(scan) ? '| No. | Method | Status | URI | URL | Content-Type | Params | Confidence | Found By | Source Chain | Source |' : '| No. | Method | Status | URI | URL | Content-Type | Params | Confidence | Source |');
        lines.push(optionsFoundBy(scan) ? '| ---: | --- | ---: | --- | --- | --- | --- | --- | --- | --- | --- |' : '| ---: | --- | ---: | --- | --- | --- | --- | --- | --- |');
        for (const [index, endpoint] of endpoints.entries()) {
          const source = endpoint.sources[0];
          const uri = endpointPathWithPrefix(endpoint.url, app.apiBase) || endpoint.raw || '';
          const sourceName = sourceDisplayName(source.file);
          if (optionsFoundBy(scan)) {
            lines.push(`| ${index + 1} | ${escapeMd(normalizeMethod(endpoint.method))} | ${escapeMd(endpoint.status || '')} | ${escapeMd(uri)} | ${escapeMd(endpoint.url)} | ${escapeMd(endpoint.contentType || '')} | ${escapeMd((endpoint.params || []).join(', '))} | ${escapeMd(endpoint.confidence)} | ${escapeMd((endpoint.foundBy || []).join(', '))} | ${escapeMd((endpoint.sourceChain || []).join(' -> '))} | ${escapeMd(sourceName)} |`);
          } else {
            lines.push(`| ${index + 1} | ${escapeMd(normalizeMethod(endpoint.method))} | ${escapeMd(endpoint.status || '')} | ${escapeMd(uri)} | ${escapeMd(endpoint.url)} | ${escapeMd(endpoint.contentType || '')} | ${escapeMd((endpoint.params || []).join(', '))} | ${escapeMd(endpoint.confidence)} | ${escapeMd(sourceName)} |`);
          }
        }
        lines.push('');
      }
    }

    if (app.errors.length) {
      lines.push(`### Errors`);
      lines.push('');
      for (const error of app.errors) {
        lines.push(`- ${error}`);
      }
      lines.push('');
    }
  }

  return lines.join('\n');
}

function escapeMd(value) {
  return String(value).replace(/\|/g, '\\|').replace(/\n/g, ' ');
}

function sourceDisplayName(value) {
  const raw = String(value || '');
  if (raw.startsWith('sourcemap:')) return raw;
  try {
    return path.basename(new URL(raw).pathname) || raw;
  } catch {
    return path.basename(raw) || raw;
  }
}

function jsPathFromUrl(value) {
  try {
    return new URL(value).pathname;
  } catch {
    return String(value || '');
  }
}

function optionsFoundBy(scan) {
  return scan.foundBy !== false;
}

function escapeHtml(value) {
  return String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function buildHtmlReport(scan) {
  const endpointRows = [];
  const jsRows = [];
  const sourcemapRows = [];
  const webpackageRows = [];
  for (const app of scan.apps) {
    for (const endpoint of app.reportEndpoints || []) {
      endpointRows.push({
        app: app.name,
        method: normalizeMethod(endpoint.method),
        status: endpoint.status || '',
        uri: endpointPathWithPrefix(endpoint.url, app.apiBase) || endpoint.raw || '',
        url: endpoint.url,
        contentType: endpoint.contentType || '',
        params: (endpoint.params || []).join(', '),
        confidence: endpoint.confidence || '',
        foundBy: (endpoint.foundBy || []).join(', '),
        sourceChain: (endpoint.sourceChain || []).join(' -> '),
        source: (endpoint.sources || []).map((source) => source.file).join(' | ')
      });
    }
    for (const jsFile of (app.jsFiles || []).filter((item) => item.ok && item.isJavaScript)) {
      jsRows.push({
        app: app.name,
        status: jsFile.status || '',
        bytes: jsFile.byteLength || 0,
        jsPath: jsPathFromUrl(jsFile.url),
        foundBy: (jsFile.foundBy || []).join(', '),
        sourceChain: (jsFile.sourceChain || []).join(' -> '),
        url: jsFile.url
      });
    }
    for (const item of app.sourceArtifacts?.sourcemapSources || []) {
      sourcemapRows.push({
        app: app.name,
        jsPath: item.jsPath || jsPathFromUrl(item.sourceJs),
        sourceName: item.sourceName || '',
        sourceJs: item.sourceJs || '',
        savedPath: item.savedPath || ''
      });
    }
    for (const item of app.sourceArtifacts?.webpackBundles || []) {
      webpackageRows.push({
        app: app.name,
        jsPath: item.jsPath || jsPathFromUrl(item.sourceJs),
        sourceJs: item.sourceJs || '',
        savedPath: item.savedPath || ''
      });
    }
  }

  const endpointHeaders = ['No.', 'App', 'Method', 'Status', 'URI', 'URL', 'Content-Type', 'Params', 'Confidence'];
  const jsHeaders = ['No.', 'App', 'Status', 'Bytes', 'JS Path'];
  const sourcemapHeaders = ['No.', 'App', 'JS Path', 'Restored Source', 'Source JS', 'Saved Path'];
  const webpackageHeaders = ['No.', 'App', 'JS Path', 'Source JS', 'Saved Path'];
  if (optionsFoundBy(scan)) {
    endpointHeaders.push('Found By', 'Source Chain');
    jsHeaders.push('Found By', 'Source Chain');
  }
  endpointHeaders.push('Source');
  jsHeaders.push('URL');

  const renderTable = (id, headers, rows, mapper) => `
    <div class="table-wrap">
      <table id="${id}">
        <thead>
          <tr>${headers.map((header) => `<th>${escapeHtml(header)}</th>`).join('')}</tr>
          <tr class="filters">${headers.map((header, index) => `<th><input data-table="${id}" data-col="${index}" placeholder="${escapeHtml(index === 0 ? 'No.' : `Filter ${header}`)}"></th>`).join('')}</tr>
        </thead>
        <tbody>
          ${rows.map((row, index) => `<tr>${mapper(row, index).map((cell) => `<td>${escapeHtml(cell)}</td>`).join('')}</tr>`).join('\n')}
        </tbody>
      </table>
    </div>`;

  const endpointMapper = (row, index) => {
    const cells = [index + 1, row.app, row.method, row.status, row.uri, row.url, row.contentType, row.params, row.confidence];
    if (optionsFoundBy(scan)) cells.push(row.foundBy, row.sourceChain);
    cells.push(row.source);
    return cells;
  };
  const jsMapper = (row, index) => {
    const cells = [index + 1, row.app, row.status, row.bytes, row.jsPath];
    if (optionsFoundBy(scan)) cells.push(row.foundBy, row.sourceChain);
    cells.push(row.url);
    return cells;
  };
  const sourcemapMapper = (row, index) => [index + 1, row.app, row.jsPath, row.sourceName, row.sourceJs, row.savedPath];
  const webpackageMapper = (row, index) => [index + 1, row.app, row.jsPath, row.sourceJs, row.savedPath];

  return `<!doctype html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>API Scan Report</title>
  <style>
    body { margin: 0; font-family: Arial, "Microsoft YaHei", sans-serif; color: #1f2937; background: #f6f7f9; }
    header { position: sticky; top: 0; z-index: 2; background: #ffffff; border-bottom: 1px solid #d7dce2; padding: 14px 20px; }
    h1 { margin: 0 0 8px; font-size: 20px; }
    main { padding: 18px 20px 36px; }
    .meta, .stats { display: flex; flex-wrap: wrap; gap: 10px; margin: 10px 0; }
    .pill { border: 1px solid #d7dce2; background: #ffffff; border-radius: 6px; padding: 6px 10px; font-size: 13px; }
    .search { width: min(680px, 100%); box-sizing: border-box; border: 1px solid #b8c0cc; border-radius: 6px; padding: 8px 10px; font-size: 14px; }
    section { margin-top: 20px; }
    h2 { font-size: 16px; margin: 0 0 10px; }
    .table-wrap { overflow: auto; border: 1px solid #d7dce2; background: #ffffff; }
    table { width: 100%; border-collapse: collapse; font-size: 13px; }
    th, td { border-bottom: 1px solid #e5e9ef; border-right: 1px solid #eef1f5; padding: 7px 8px; text-align: left; vertical-align: top; white-space: nowrap; }
    th { background: #eef2f6; }
    .filters th { background: #ffffff; }
    details { margin-top: 20px; }
    summary { cursor: pointer; user-select: none; font-size: 16px; font-weight: 700; margin-bottom: 10px; }
    .filters input { width: 100%; min-width: 0; box-sizing: border-box; border: 1px solid #cbd3dd; border-radius: 4px; padding: 5px 6px; font-size: 12px; }
    th:first-child, td:first-child { width: 64px; min-width: 64px; }
    th:nth-child(2), td:nth-child(2) { min-width: 260px; }
    th:nth-child(3), td:nth-child(3), th:nth-child(4), td:nth-child(4) { min-width: 80px; }
    td:nth-child(5), td:nth-child(6), td:last-child { white-space: normal; min-width: 240px; }
    .hidden { display: none; }
  </style>
</head>
<body>
  <header>
    <h1>API Scan Report</h1>
    <input id="globalSearch" class="search" placeholder="Search all fields">
  </header>
  <main>
    <div class="meta">
      <span class="pill">Root: ${escapeHtml(scan.rootUrl)}</span>
      <span class="pill">Generated: ${escapeHtml(new Date().toISOString())}</span>
      <span class="pill">Apps: ${scan.apps.length}</span>
      <span class="pill">Min Confidence: ${escapeHtml(scan.minConfidence)}</span>
      <span class="pill">Cert Verification Disabled: ${scan.ignoreCertErrors ? (scan.autoIgnoredCertErrors ? 'auto' : 'yes') : 'no'}</span>
    </div>
    <div class="stats">
      <span class="pill">Interfaces: ${endpointRows.length}</span>
      <span class="pill">JavaScript: ${jsRows.length}</span>
      <span class="pill">Status Filter: ${escapeHtml(scan.statusRules || 'none')}</span>
    </div>
    <details open>
      <summary>Interfaces (${endpointRows.length})</summary>
      ${renderTable('endpointTable', endpointHeaders, endpointRows, endpointMapper)}
    </details>
    <details open>
      <summary>JavaScript Files (${jsRows.length})</summary>
      ${renderTable('jsTable', jsHeaders, jsRows, jsMapper)}
    </details>
    <details>
      <summary>Sourcemap Restored Sources (${sourcemapRows.length})</summary>
      ${renderTable('sourcemapTable', sourcemapHeaders, sourcemapRows, sourcemapMapper)}
    </details>
    <details>
      <summary>Webpack Bundles (${webpackageRows.length})</summary>
      ${renderTable('webpackageTable', webpackageHeaders, webpackageRows, webpackageMapper)}
    </details>
  </main>
  <script>
    const globalSearch = document.getElementById('globalSearch');
    const filters = Array.from(document.querySelectorAll('thead input[data-table]'));
    function rowText(row) {
      return Array.from(row.cells).map((cell) => cell.textContent.toLowerCase()).join(' ');
    }
    function applyFilters() {
      const globalValue = globalSearch.value.trim().toLowerCase();
      for (const table of document.querySelectorAll('table')) {
        const tableFilters = filters.filter((input) => input.dataset.table === table.id && input.value.trim());
        for (const row of table.tBodies[0].rows) {
          const text = rowText(row);
          const globalOk = !globalValue || text.includes(globalValue);
          const columnOk = tableFilters.every((input) => {
            const cell = row.cells[Number(input.dataset.col)];
            return cell && cell.textContent.toLowerCase().includes(input.value.trim().toLowerCase());
          });
          row.classList.toggle('hidden', !(globalOk && columnOk));
        }
      }
    }
    globalSearch.addEventListener('input', applyFilters);
    filters.forEach((input) => input.addEventListener('input', applyFilters));
  </script>
</body>
</html>`;
}

async function scanApp(app, options, visitedApps) {
  const errors = [];
  logProgress(options, `${app.name}: fetch HTML`);
  const htmlResp = await fetchText(app.url, options.timeout, options);
  const actualUrl = htmlResp.url || app.url;
  const assets = extractHtmlAssets(htmlResp.text, actualUrl);
  logProgress(options, `${app.name}: HTML ${htmlResp.status}, static JS candidates=${assets.scripts.length}`);

  const configUrls = uniqueBy([
    new URL('/server-info.js', actualUrl).href,
    ...assets.scripts.filter((url) => /server-info\.js/i.test(url))
  ], (x) => x);

  let config = {};
  logProgress(options, `${app.name}: load config candidates=${configUrls.length}`);
  for (const configUrl of configUrls) {
    try {
      const resp = await fetchText(configUrl, options.timeout, options);
      if (resp.ok) {
        config = { ...config, ...extractConfig(resp.text) };
      }
    } catch (error) {
      errors.push(`Failed config ${configUrl}: ${error.message}`);
    }
  }

  const apiBase = inferApiBase(actualUrl, config);
  const origin = new URL(actualUrl).origin;
  logProgress(options, `${app.name}: apiBase=${apiBase}`);
  const browserResult = await collectBrowserJs(actualUrl, options, apiBase);
  errors.push(...browserResult.errors);
  logProgress(options, `${app.name}: browser discovered js=${browserResult.jsUrls.length}, runtime api=${browserResult.apiRequests.length}`);
  const harJsUrls = (options.harData?.jsUrls || []).filter((url) => {
    try {
      return new URL(url).origin === origin;
    } catch {
      return false;
    }
  });
  const jsSources = new Map();
  const rememberJsSource = (url, foundBy, sourceUrl) => {
    if (!url) return;
    if (!jsSources.has(url)) jsSources.set(url, []);
    jsSources.get(url).push({ foundBy, sourceUrl });
  };
  for (const url of assets.scripts) rememberJsSource(url, 'html-script', actualUrl);
  for (const url of browserResult.jsUrls) rememberJsSource(url, 'browser-runtime', actualUrl);
  for (const url of harJsUrls) rememberJsSource(url, 'har', options.harPath);

  const initialJsUrls = uniqueBy([...assets.scripts, ...browserResult.jsUrls, ...harJsUrls], (x) => x)
    .filter((url) => options.includeCross || new URL(url).origin === origin);
  logProgress(options, `${app.name}: initial JS queue=${initialJsUrls.length}`);

  const endpoints = new Map();
  const jsFiles = [];
  const jsSamples = [];
  const jsQueue = [...initialJsUrls];
  const queued = new Set(jsQueue);
  const sourceArtifacts = {
    sourcemaps: [],
    sourcemapSources: [],
    webpackBundles: []
  };
  let restoredSourceCount = 0;
  let cursor = 0;
  while (cursor < jsQueue.length) {
    const start = cursor;
    const batch = jsQueue.slice(cursor, cursor + options.concurrency);
    cursor += batch.length;
    logProgress(options, `${app.name}: downloading JS ${start + 1}-${cursor}/${jsQueue.length}, concurrency=${options.concurrency}, endpoints=${endpoints.size}`);
    await Promise.all(batch.map(async (jsUrl) => {
      const sourceMetaItems = jsSources.get(jsUrl) || [];
      const foundBy = uniqueBy(sourceMetaItems.map((item) => item.foundBy).filter(Boolean), (x) => x);
      const sourceChain = uniqueBy(sourceMetaItems.map((item) => item.sourceUrl).filter(Boolean), (x) => x);
    try {
      const resp = await fetchText(jsUrl, options.timeout, options);
      const jsFile = {
        url: jsUrl,
        finalUrl: resp.url,
        ok: resp.ok,
        isJavaScript: resp.ok && isJavaScriptResponse(resp),
        contentHash: resp.ok ? crypto.createHash('sha256').update(resp.text).digest('hex') : '',
        status: resp.status,
        contentType: resp.contentType,
        byteLength: resp.byteLength || 0,
        foundBy,
        sourceChain,
        error: ''
      };
      jsFiles.push(jsFile);
      if (!resp.ok) {
        errors.push(`Failed JS ${jsUrl}: HTTP ${resp.status}`);
        return;
      }
      if (!jsFile.isJavaScript) {
        errors.push(`Skipped non-JS response ${jsUrl}: ${resp.contentType || 'unknown content-type'}`);
        return;
      }
      if (jsSamples.length < 8) jsSamples.push(resp.text.slice(0, 500000));
      if (options.routeChunks) {
        for (const discoveredUrl of extractJsUrlsFromJs(resp.text, jsUrl)) {
          if (!isLikelyWebpackChunkUrl(discoveredUrl, jsUrl)) continue;
          if (!options.includeCross && new URL(discoveredUrl).origin !== origin) continue;
          if (!queued.has(discoveredUrl)) {
            queued.add(discoveredUrl);
            rememberJsSource(discoveredUrl, 'route-chunk', jsUrl);
            jsQueue.push(discoveredUrl);
          }
        }
        logProgress(options, `${app.name}: JS queue expanded to ${jsQueue.length}`);
      }
      const artifacts = await saveSourceArtifacts(jsUrl, resp.text, options, errors);
      const restoredSources = artifacts.restoredSources || [];
      if (artifacts.webpackage) sourceArtifacts.webpackBundles.push(artifacts.webpackage);
      if (artifacts.sourcemap) sourceArtifacts.sourcemaps.push(artifacts.sourcemap);
      sourceArtifacts.sourcemapSources.push(...restoredSources.map(({ text, ...source }) => source));
      restoredSourceCount += restoredSources.length;
      for (const endpoint of extractEndpointsFromJs(resp.text, jsUrl, actualUrl, apiBase, { foundBy, sourceChain: [...sourceChain, jsUrl] })) {
        addEndpoint(endpoints, endpoint);
      }
      if (options.sourcemapScan) {
        for (const source of restoredSources) {
          for (const endpoint of extractEndpointsFromJs(source.text, source.url, actualUrl, apiBase, { foundBy: ['sourcemap-source'], sourceChain: [...sourceChain, jsUrl, source.url] })) {
            addEndpoint(endpoints, endpoint);
          }
        }
      }
    } catch (error) {
      jsFiles.push({
        url: jsUrl,
        finalUrl: jsUrl,
        ok: false,
        isJavaScript: false,
        status: 0,
        contentType: '',
        byteLength: 0,
        foundBy,
        sourceChain,
        error: error.message
      });
      errors.push(`Failed JS ${jsUrl}: ${error.message}`);
    }
    }));
  }

  for (const request of browserResult.apiRequests) {
    if (!statusAllowed(request.status, options)) continue;
    const uri = endpointPathWithPrefix(request.url, apiBase);
    if (!uri && !looksLikeEndpoint(new URL(request.url).pathname)) continue;
    addEndpoint(endpoints, {
      method: request.method || '',
      raw: uri || new URL(request.url).pathname,
      url: request.url,
      contentType: request.mime || '',
      params: inferParams(`${request.url} ${request.postData || ''}`),
      confidence: 'high',
      status: request.status || 0,
      foundBy: ['runtime-network'],
      sourceChain: [actualUrl],
      sources: [{ file: actualUrl, pattern: 'runtime-network', context: `${request.method || ''} ${request.url}` }]
    });
  }
  logProgress(options, `${app.name}: runtime API merged=${browserResult.apiRequests.length}, endpoints=${endpoints.size}`);

  for (const request of options.harData?.endpointRequests || []) {
    if (!statusAllowed(request.status, options)) continue;
    const endpointUrl = request.url;
    const uri = endpointPathWithPrefix(endpointUrl, apiBase);
    if (!uri) continue;
    addEndpoint(endpoints, {
      method: request.method || '',
      raw: uri,
      url: endpointUrl,
      contentType: request.mime || '',
      params: inferParams(`${endpointUrl} ${request.postData || ''}`),
      confidence: 'medium',
      status: request.status || 0,
      foundBy: ['har'],
      sourceChain: [options.harPath],
      sources: [{ file: options.harPath, pattern: 'har', context: endpointUrl }]
    });
  }
  logProgress(options, `${app.name}: finished js=${jsFiles.length}, real=${jsFiles.filter((item) => item.ok && item.isJavaScript).length}, endpoints=${endpoints.size}`);

  const childApps = [];
  for (const microApp of config.microApps || []) {
    if (childApps.length >= options.maxApps) break;
    const childUrl = new URL(microApp.entry, actualUrl).href;
    if (!visitedApps.has(childUrl)) {
      childApps.push({ name: microApp.name || childUrl, url: childUrl });
    }
  }

  return {
    name: app.name,
    url: actualUrl,
    status: htmlResp.status,
    server: htmlResp.server,
    apiBase,
    config,
    technologies: detectTechnologies(htmlResp.text, jsSamples, config),
    jsFiles,
    jsStats: {
      total: jsFiles.length,
      accessible: jsFiles.filter((item) => item.ok && item.isJavaScript).length,
      failed: jsFiles.filter((item) => !item.ok).length,
      notJs: jsFiles.filter((item) => item.ok && !item.isJavaScript).length,
      browserDiscovered: browserResult.jsUrls.length,
      harDiscovered: harJsUrls.length,
      restoredSources: restoredSourceCount
    },
    apiStats: {
      runtime: browserResult.apiRequests.length
    },
    sourceArtifacts,
    endpoints: [...endpoints.values()].sort((a, b) => a.url.localeCompare(b.url)),
    errors,
    childApps
  };
}

async function main() {
  const options = parseArgs(process.argv);
  if (options.help) {
    usage();
    return;
  }

  const rootUrl = normalizeBaseUrl(options.url);
  const root = new URL(rootUrl);
  const outputRoot = path.resolve(process.cwd(), options.outDir, sanitizeName(root.hostname));
  options.sourceDirs = {
    sourcemap: path.join(outputRoot, `${sanitizeName(root.hostname)}-sourcemap`),
    webpackage: path.join(outputRoot, `${sanitizeName(root.hostname)}-webpackage`)
  };
  await fs.mkdir(outputRoot, { recursive: true });
  if (options.saveSources) {
    await fs.mkdir(options.sourceDirs.sourcemap, { recursive: true });
    await fs.mkdir(options.sourceDirs.webpackage, { recursive: true });
  }
  options.harData = await readHarFile(options.harPath);
  for (const error of options.harData.errors) {
    console.warn(`[warn] ${error}`);
  }

  const queue = [{ name: root.hostname, url: rootUrl }];
  const visitedApps = new Set();
  const apps = [];

  while (queue.length && apps.length < options.maxApps + 1) {
    const app = queue.shift();
    const appUrl = normalizeBaseUrl(app.url);
    if (visitedApps.has(appUrl)) continue;
    visitedApps.add(appUrl);

    console.log(`[scan] ${app.name}: ${appUrl}`);
    try {
      const result = await scanApp({ ...app, url: appUrl }, options, visitedApps);
      apps.push(result);
      for (const child of result.childApps) {
        if (apps.length + queue.length >= options.maxApps + 1) break;
        queue.push(child);
      }
    } catch (error) {
      apps.push({
        name: app.name,
        url: appUrl,
        status: 0,
        server: '',
        apiBase: '',
        config: {},
        jsFiles: [],
        jsStats: { total: 0, accessible: 0, failed: 0, notJs: 0, browserDiscovered: 0, harDiscovered: 0, restoredSources: 0 },
        apiStats: { runtime: 0 },
        sourceArtifacts: { sourcemaps: [], sourcemapSources: [], webpackBundles: [] },
        endpoints: [],
        errors: [error.stack || error.message],
        childApps: []
      });
    }
  }

  const reportApps = apps.map((app) => ({
    ...app,
    reportEndpoints: filterByConfidence(app.endpoints, options.minConfidence)
  }));
  const scan = {
    rootUrl,
    minConfidence: options.minConfidence,
    statusRules: options.statusRules,
    foundBy: options.foundBy,
    ignoreCertErrors: options.ignoreCertErrors,
    autoIgnoredCertErrors: options.autoIgnoredCertErrors,
    apps: reportApps
  };
  const allEndpoints = uniqueBy(
    reportApps.flatMap((app) => app.reportEndpoints
      .map((endpoint) => endpointPathWithPrefix(endpoint.url, app.apiBase))
      .filter(Boolean)),
    (x) => x
  ).sort();
  const runtimeEndpoints = uniqueBy(
    reportApps.flatMap((app) => app.reportEndpoints
      .filter((endpoint) => endpoint.sources.some((source) => source.pattern === 'runtime-network'))
      .map((endpoint) => endpointPathWithPrefix(endpoint.url, app.apiBase))
      .filter(Boolean)),
    (x) => x
  ).sort();
  const endpointsByMethod = new Map();
  const runtimeEndpointsByMethod = new Map();
  for (const app of reportApps) {
    for (const endpoint of app.reportEndpoints) {
      const uri = endpointPathWithPrefix(endpoint.url, app.apiBase);
      if (!uri) continue;
      const method = normalizeMethod(endpoint.method);
      if (!endpointsByMethod.has(method)) endpointsByMethod.set(method, new Set());
      endpointsByMethod.get(method).add(uri);
      if (endpoint.sources.some((source) => source.pattern === 'runtime-network')) {
        if (!runtimeEndpointsByMethod.has(method)) runtimeEndpointsByMethod.set(method, new Set());
        runtimeEndpointsByMethod.get(method).add(uri);
      }
    }
  }

  const txtPath = path.join(outputRoot, `${sanitizeName(root.hostname)}.txt`);
  const runtimeTxtPath = path.join(outputRoot, `${sanitizeName(root.hostname)}-runtime-api.txt`);
  const jsTxtPath = path.join(outputRoot, `${sanitizeName(root.hostname)}-js.txt`);
  const jsDuplicatesPath = path.join(outputRoot, `${sanitizeName(root.hostname)}-js-duplicates.txt`);
  const reportPath = path.join(outputRoot, 'API_DOC.md');
  const htmlReportPath = path.join(outputRoot, 'API_DOC.html');
  const apiSourcesPath = path.join(outputRoot, `${sanitizeName(root.hostname)}-api-sources.tsv`);
  const jsonPath = path.join(outputRoot, 'scan.json');
  const allRealJsFiles = reportApps.flatMap((app) => app.jsFiles
    .filter((jsFile) => jsFile.ok && jsFile.isJavaScript)
    .map((jsFile) => ({
    app: app.name,
    ...jsFile
  })));
  const allJsFiles = [];
  const duplicateJsFiles = [];
  const seenJsUrls = new Set();
  const seenJsHashes = new Map();
  for (const jsFile of allRealJsFiles) {
    if (seenJsUrls.has(jsFile.url)) continue;
    seenJsUrls.add(jsFile.url);
    const hashKey = jsFile.contentHash || `${jsFile.byteLength}:${jsFile.url}`;
    if (seenJsHashes.has(hashKey)) {
      duplicateJsFiles.push({
        ...jsFile,
        duplicateOf: seenJsHashes.get(hashKey)
      });
      continue;
    }
    seenJsHashes.set(hashKey, jsFile.url);
    allJsFiles.push(jsFile);
  }
  const skippedJsFiles = reportApps.flatMap((app) => app.jsFiles
    .filter((jsFile) => jsFile.ok && !jsFile.isJavaScript)
    .map((jsFile) => ({
      app: app.name,
      ...jsFile
    })));
  const jsTxt = [
    'app\tstatus\thttp_status\tbytes\tsha256\turl',
    ...allJsFiles.map((jsFile) => [
      jsFile.app,
      jsFile.ok ? 'OK' : 'FAIL',
      jsFile.status || '',
      jsFile.byteLength || 0,
      jsFile.contentHash || '',
      jsFile.url
    ].join('\t'))
  ].join('\n');
  const duplicateJsTxt = [
    'app\tstatus\thttp_status\tbytes\tsha256\turl\tduplicate_of',
    ...duplicateJsFiles.map((jsFile) => [
      jsFile.app,
      'DUPLICATE',
      jsFile.status || '',
      jsFile.byteLength || 0,
      jsFile.contentHash || '',
      jsFile.url,
      jsFile.duplicateOf
    ].join('\t'))
  ].join('\n');
  const skippedJsTxt = [
    'app\tstatus\thttp_status\tcontent_type\tbytes\turl',
    ...skippedJsFiles.map((jsFile) => [
      jsFile.app,
      'NOT_JS',
      jsFile.status || '',
      jsFile.contentType || '',
      jsFile.byteLength || 0,
      jsFile.url
    ].join('\t'))
  ].join('\n');
  const apiSourcesTxt = [
    'app\tmethod\tstatus\turi\turl\tconfidence\tfound_by\tsource_chain\tsources',
    ...reportApps.flatMap((app) => app.reportEndpoints.map((endpoint) => [
      app.name,
      normalizeMethod(endpoint.method),
      endpoint.status || '',
      endpointPathWithPrefix(endpoint.url, app.apiBase) || endpoint.raw || '',
      endpoint.url,
      endpoint.confidence || '',
      (endpoint.foundBy || []).join(', '),
      (endpoint.sourceChain || []).join(' -> '),
      (endpoint.sources || []).map((source) => `${source.pattern}:${source.file}`).join(' | ')
    ].join('\t')))
  ].join('\n');

  await fs.writeFile(txtPath, `${allEndpoints.join('\n')}\n`, 'utf8');
  await fs.writeFile(runtimeTxtPath, `${runtimeEndpoints.join('\n')}\n`, 'utf8');
  for (const method of [...HTTP_METHODS, 'UNKNOWN']) {
    const values = [...(endpointsByMethod.get(method) || [])].sort();
    if (values.length) {
      await fs.writeFile(path.join(outputRoot, `${sanitizeName(root.hostname)}-${method}.txt`), `${values.join('\n')}\n`, 'utf8');
    }
    const runtimeValues = [...(runtimeEndpointsByMethod.get(method) || [])].sort();
    if (runtimeValues.length) {
      await fs.writeFile(path.join(outputRoot, `${sanitizeName(root.hostname)}-runtime-${method}.txt`), `${runtimeValues.join('\n')}\n`, 'utf8');
    }
  }
  await fs.writeFile(jsTxtPath, `${jsTxt}\n`, 'utf8');
  await fs.writeFile(jsDuplicatesPath, `${duplicateJsTxt}\n`, 'utf8');
  await fs.writeFile(path.join(outputRoot, `${sanitizeName(root.hostname)}-js-skipped.txt`), `${skippedJsTxt}\n`, 'utf8');
  await fs.writeFile(apiSourcesPath, `${apiSourcesTxt}\n`, 'utf8');
  await fs.writeFile(reportPath, buildMarkdownReport(scan), 'utf8');
  await fs.writeFile(htmlReportPath, buildHtmlReport(scan), 'utf8');
  await fs.writeFile(jsonPath, JSON.stringify(scan, null, 2), 'utf8');

  const jsTotal = allJsFiles.length;
  const jsAccessible = allJsFiles.filter((item) => item.ok).length;
  const jsSkipped = skippedJsFiles.length;
  console.log('');
  console.log(`Done.`);
  console.log(`Apps scanned: ${apps.length}`);
  console.log(`JS files found: ${jsTotal}`);
  console.log(`JS files accessible: ${jsAccessible}`);
  console.log(`JS duplicate content skipped: ${duplicateJsFiles.length}`);
  console.log(`JS files skipped non-JS: ${jsSkipped}`);
  console.log(`JS files failed: ${reportApps.flatMap((app) => app.jsFiles).filter((item) => !item.ok).length}`);
  console.log(`Endpoints found: ${allEndpoints.length}`);
  console.log(`Endpoints by method: ${[...endpointsByMethod.entries()].map(([method, values]) => `${method}=${values.size}`).join(', ') || 'none'}`);
  console.log(`Runtime endpoints found: ${runtimeEndpoints.length}`);
  console.log(`TXT: ${txtPath}`);
  console.log(`Runtime API TXT: ${runtimeTxtPath}`);
  console.log(`JS TXT: ${jsTxtPath}`);
  console.log(`Report: ${reportPath}`);
  console.log(`HTML Report: ${htmlReportPath}`);
  console.log(`API Sources: ${apiSourcesPath}`);
  console.log(`JSON: ${jsonPath}`);
}

main().catch((error) => {
  console.error(error.stack || error.message);
  process.exitCode = 1;
});
