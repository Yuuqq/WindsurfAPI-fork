# WindsurfAPI Code Review

This document summarizes the findings from a thorough code review of the WindsurfAPI repository. The findings are categorized by severity.

## CRITICAL

### 1. Shell Injection via Unsanitized Environment Variables / Template Literals
- **Path**: `src/index.js` (Lines 50, 71)
- **Impact**: The application passes template literals directly to `child_process.execSync` without adequate sanitization. In line 50, `scriptPath` is executed inside a `bash` command. In line 71, `process.env.HOSTNAME` is used to build `wsBase`, which is then passed unescaped to `execSync("mkdir -p ...")`. If `process.env.HOSTNAME` or `scriptPath` can be controlled by an attacker, they can execute arbitrary commands on the server.
- **Fix**: Avoid using `execSync` with shell invocation where possible.
  - For line 50: Use `child_process.execFile("bash", [scriptPath], { ... })` instead of `execSync("bash " + scriptPath)`.
  - For line 71: Replace the shell command entirely with Node.js built-in `fs.mkdirSync` and `fs.rmSync` using the `{ recursive: true }` option.

### 2. Information Leakage via Unmasked API Keys in Dashboard
- **Path**: `src/auth.js` -> `getAccountList()` (Line 788)
- **Impact**: The `getAccountList()` function includes the full `apiKey` of all configured accounts in its returned objects. This data is serialized and exposed via the dashboard API (`GET /dashboard/api/accounts`). This means anyone with access to the dashboard can retrieve the raw tokens (including Codeium/Windsurf credentials). While there is a dedicated POST endpoint for revealing keys (`/account/:id/reveal-key`), the list endpoint leaks them indiscriminately.
- **Fix**: Remove `apiKey: a.apiKey` from the object returned by `getAccountList()`. Ensure the frontend only receives the `keyPrefix` or `apiKey_masked` for the dashboard list, and relies on the dedicated `/reveal-key` endpoint when explicit viewing is requested by the admin.

## HIGH

### 1. Unsafe Defaults for Dashboard Authentication
- **Path**: `src/dashboard/api.js` -> `checkAuth(req)`
- **Impact**: In `checkAuth`, if `config.dashboardPassword` and `config.apiKey` are not set (the default state since `.env.example` has them empty), it simply returns `true`. This means the dashboard—and by extension, the ability to view stats, manage accounts, read chat logs, and change configuration—is fully open and unauthenticated by default. If a user deploys this on a public IP, anyone can take control of their proxy.
- **Fix**: Require `dashboardPassword` to be set to access the dashboard. If it's not set in the configuration, reject all dashboard API requests, or generate a random token on startup and log it to the console (like Jupyter Notebook does).

## MEDIUM

### 1. Custom HTTP Parsers and Zero-Dependency Maintenance Overhead
- **Path**: `src/server.js`, `src/dashboard/api.js`
- **Impact**: The project has a strict "zero npm deps" policy and handles all HTTP routing, JSON body parsing, query string parsing, SSE, and multipart forms using the raw Node `http` module. While this satisfies the zero-dependency requirement, it increases the risk of subtle bugs, edge cases in parsing, and significantly raises the maintenance burden. For instance, route matching using string manipulation (`subpath.match(/^\/accounts\/([^/]+)\/rate-limit$/)`) is error-prone.
- **Fix**: Document this as an explicit architectural trade-off in the developer docs. Consider using minimal framework-agnostic routing utilities if bugs frequently arise in path/body parsing.

### 2. Unconstrained Body Size During Parsing
- **Path**: `src/server.js` -> `readBody(req)`
- **Impact**: The `readBody` function correctly tracks the incoming size and destroys the request if it exceeds `MAX_BODY_SIZE` (10MB). However, `req.on('data')` buffers all chunks indiscriminately until the size check fails. The limit of 10MB is very large for typical JSON chat completions, and while the server drops the request after 10MB, a malicious client could still flood it with exactly 10MB payloads repeatedly to consume memory and CPU (as Node handles concatenation and encoding).
- **Fix**: Reduce `MAX_BODY_SIZE` to a smaller value (e.g., 2MB) for standard API endpoints, or apply the limit selectively. Additionally, use the standard approach for raw stream size limits by tracking `size` and immediately pausing/destroying if the content-length header is present and oversized.

## LOW

### 1. Lack of Automated Test Coverage for Error Cases
- **Path**: `test/` directory
- **Impact**: While the project has a very impressive test suite (`npm run test`), coverage around edge cases like malformed protobuf messages, simulated network drops, and memory exhaustion under load is limited. High-risk untested paths include `src/client.js` where the interaction with the external binary occurs.
- **Fix**: Introduce tests specifically targeting stream interruptions and binary process crashes to ensure the application cleans up sockets and processes correctly.
