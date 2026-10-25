# WindsurfAPI Code Review

This document summarizes the findings from a thorough code review of the WindsurfAPI repository. The findings are categorized by severity.

## HIGH

### 1. Unauthenticated Server Self-Update (RCE / DoS)
- **Path**: `src/dashboard/api.js` -> `/self-update`
- **Impact**: The `/self-update` and `/self-update/check` endpoints can be triggered without authentication when the dashboard fail-open default is active (i.e. `dashboardPassword` and `apiKey` are not set). Since this triggers a `git reset --hard` and a process restart (`process.exit(0)`), any unauthenticated user can cause a Denial of Service or potentially alter the server state.
- **Fix**: explicitly check that `config.dashboardPassword` or `config.apiKey` is set before processing these routes, effectively requiring auth configuration to use the self-update feature.

## MEDIUM

### 1. Information Leakage via Unmasked API Keys in Dashboard
- **Path**: `src/auth.js` -> `getAccountList()` (Line 788)
- **Impact**: The `getAccountList()` function includes the full `apiKey` of all configured accounts in its returned objects. This data is serialized and exposed via the dashboard API (`GET /dashboard/api/accounts`), allowing anyone with access to the dashboard to retrieve the raw tokens.
- **Fix**: (Accepted Risk/Design Constraint). Stripping the `apiKey` completely breaks the dashboard's `copyKey` functionality and API rate-limiting endpoints. This endpoint remains behind authentication when the dashboard is properly configured, making it an intended design choice rather than a strictly actionable vulnerability.

### 2. Defense-in-Depth: Shell Injection via Template Literals
- **Path**: `src/index.js` (Lines 50, 71)
- **Impact**: The application passes template literals directly to `child_process.execSync`. In line 50, `scriptPath` is executed inside a `bash` command. In line 71, `process.env.HOSTNAME` is used to build `wsBase`, which is then passed unescaped to `execSync`. While these variables are not directly attacker-controlled (hence limited immediate RCE potential), it violates defense-in-depth principles.
- **Fix**: Avoid using `execSync` with shell invocation.
  - For line 50: Use `child_process.execFileSync("bash", [scriptPath], { ... })`.
  - For line 71: Replace the shell command entirely with Node.js built-in `fs.mkdirSync` and `fs.rmSync` using the `{ recursive: true }` option.

### 3. Password Leak via Query Parameter Logging (`?pwd=`)
- **Path**: `src/dashboard/api.js` -> `checkAuth(req)`
- **Impact**: The `checkAuth` function accepts passwords via the `?pwd=` query parameter as a fallback. While the application's internal logger does not log query strings for dashboard requests, upstream reverse proxies (e.g., Nginx) typically log full request URIs, potentially leaking passwords into access logs.
- **Fix**: Sanitize `req.url` immediately after extracting the parameter within `checkAuth` to ensure any downstream logging component records a redacted URL.

### 4. Cross-Origin Resource Sharing (CORS) Excessively Permissive
- **Path**: `src/server.js`, `src/dashboard/api.js`
- **Impact**: Responses frequently set `Access-Control-Allow-Origin: *`. For an API that handles sensitive keys and chats, a wildcard CORS policy could expose users to CSRF-like attacks if browsers start allowing requests with credentials, or it generally violates the principle of least privilege.
- **Fix**: Restrict CORS headers to mirror the `req.headers.origin` instead of using a wildcard.

## LOW

### 1. Broken Refresh Token Logic in Dashboard API
- **Path**: `src/dashboard/api.js` -> `POST /accounts/:id/refresh-token`
- **Impact**: The refresh token endpoint attempts to read the `refreshToken` property from an account object retrieved via `getAccountList()`. However, `getAccountList()` strips this property before returning the DTO. As a result, the check `if (!acct.refreshToken)` always fails, returning a 400 error even for accounts that have a refresh token.
- **Fix**: Retrieve the actual account object from the internal pool (e.g., via a new `getAccountById` function in `src/auth.js`) instead of using `getAccountList()`.
