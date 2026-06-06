# URL API Scanner

零依赖 Node.js CLI，用于静态分析和浏览器运行时分析公开 Web 站点的前端产物。

## 功能

- 读取入口 URL 的 HTML。
- 发现接口前缀，例如 `/api`。
- 下载并校验所有发现的 JS 完整 URL。
- 可选使用本机无头 Chrome/Edge 实际加载页面，收集运行时网络里的 JS。
- 默认从路由表/webpack runtime 静态提取懒加载 chunk。
- 默认扫描 sourcemap 还原出的源码，继续补充接口。
- 默认使用无头浏览器自动点击页面上的可见元素，触发路由懒加载。
- 可选导入 Chrome HAR/Network 日志。
- 从 JS 中抽取常见接口调用、请求方法、Content-Type 和可见参数。
- 生成接口文档。
- 将带接口前缀的接口路径保存为以域名命名的 `.txt`，例如 `/api/cdyl/getComps`。
- 如果公开配置中存在微前端子应用入口，会继续访问子应用并重复扫描。
- 遇到 sourcemap 时，尝试还原 `sourcesContent` 到 `<domain>-sourcemap`。
- 遇到 webpack bundle 时，保存 bundle 到 `<domain>-webpackage`。

## 使用

```bash
node api-scanner.js https://example.com/
```

使用无头浏览器加载页面：

```bash
node api-scanner.js https://example.com/ --browser --browser-wait 20000
```

默认执行 1、2、3 三种增强方式：

```text
1. --route-chunks     从路由表/webpack runtime 静态提取懒加载 JS
2. --sourcemap-scan   sourcemap 还原后继续扫描源码接口
3. --crawl            无头浏览器自动点击页面元素触发懒加载
```

第 4 种方式需要显式指定 HAR：

```bash
node api-scanner.js https://example.com/ --har network.har
```

可选参数：

- `--out <dir>`：输出目录，默认 `scan-results`。
- `--max-apps <n>`：最多扫描多少个子应用，默认 `20`。
- `--include-cross`：同时下载跨域 JS。默认只下载同源 JS，避免误扫 CDN 第三方库。
- `--min-confidence <low|medium|high>`：输出到 `.txt` 和 `API_DOC.md` 的最低置信度，默认 `medium`。低置信度命中仍会保存在 `scan.json`。
- `--browser`：使用本机 Chrome/Edge 无头浏览器加载页面并收集运行时 JS。
- `--no-browser`：关闭浏览器网络采集。
- `--route-chunks` / `--no-route-chunks`：开启/关闭路由表和 webpack 懒加载 chunk 提取，默认开启。
- `--sourcemap-scan` / `--no-sourcemap-scan`：开启/关闭 sourcemap 还原源码后的接口扫描，默认开启。
- `--crawl` / `--no-crawl`：开启/关闭无头浏览器自动点击遍历，默认开启。
- `--crawl-rounds <n>`：页面自动点击轮数，默认 `2`。
- `--har <file>`：导入 Chrome HAR/Network 日志里的 JS 和接口 URL。
- `--browser-wait <ms>`：浏览器页面加载后的等待时间，默认 `15000`。
- `--chrome <path>`：指定 Chrome/Edge 可执行文件路径。
- `--no-sources`：不保存 sourcemap/webpack 源码产物。
- `--timeout <ms>`：单个请求超时时间，默认 `20000`。

## 输出

扫描结果会写到：

```text
scan-results/<domain>/
```

包含：

- `<domain>.txt`：去重后的接口路径列表，只保留带接口前缀的路径，例如 `/api/cdyl/getComps`。
- `<domain>-js.txt`：所有发现的 JS 完整 URL 清单，包含所属应用、可访问状态、HTTP 状态码和字节数。
- `API_DOC.md`：接口文档，包含应用 URL、接口前缀、JS 数量、接口方法、Content-Type、参数、来源文件和置信度。
- `scan.json`：完整结构化结果，方便二次处理。
- `<domain>-sourcemap/`：可还原 sourcemap 时保存 `.map` 和原始源码。
- `<domain>-webpackage/`：保存发现的 webpack bundle 完整代码。

## 局限

这是静态分析加首屏运行时采集工具，不会自动登录、点击页面或遍历所有业务路由。因此下面情况只能部分识别：

- 接口路径由变量、多段字符串或运行时配置动态拼接。
- 参数来自复杂对象、类型定义、加密/压缩后的 payload。
- JS 经过强混淆。
- 接口或 JS 只在登录后、特定权限、特定菜单点击后懒加载。
- 浏览器 Network 面板如果包含重复请求、缓存历史、source map、非 JS 资源，数量会和本工具的“去重 JS URL 数量”不同。
