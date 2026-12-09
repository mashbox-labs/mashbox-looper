---
name: mashbox-looper
description: Optional workflow guide for the 7-tool mashbox-looper MCP server (HTTP/S + HTTP/2, WebSocket & SSE proxy, persistent byte-exact cookie jars, multi-step chains & flows, response projection/body-to-file, browser proxy bridge, FTS5 + header search, raw-byte replay, auth-matrix diffing, and cURL/HAR/Burp export). Load only when you want compact recipes on top of the self-describing MCP schema.
---

# mashbox-looper Agent Workflow

The 7-tool MCP schema is self-describing (`ml_proxy`, `ml_history`, `ml_inspect`, `ml_replay`, `ml_diff`, `ml_analyze`, `ml_project`). This optional skill captures the highest-leverage recipes.

## Core Loop

1. **Start proxy, scope & politeness** (loopback `127.0.0.1:8080` by default):
   ```json
   ml_proxy({"action": "start", "listen": "127.0.0.1:8080"})
   ml_proxy({"action": "set_scope", "include": ["api.example.com"], "exclude": ["cdn.example.com"]})
   ml_proxy({"action": "set_rate_limit", "host": "api.example.com", "min_interval_ms": 200, "max_concurrency": 2})
   ```
   **Browser Bridge (auto-capture real browser traffic through Looper):**
   Start `ml_proxy(action="start")`, then use any isolated/persistent browser session — `browser` MCP automatically detects `127.0.0.1:8080` and routes traffic through Looper (with CA SPKI pin + QUIC disabled). You can also pass `proxy: "looper"` explicitly (or `proxy: "none"` to bypass):
   ```json
   browser_session({"action": "open", "session": "capture", "proxy": "looper", "url": "https://app.example.com"})
   ```
2. **Search & inspect** (FTS5, header values, projection, preview modes, body-to-file):
   ```json
   ml_history({"host": "api.example.com", "header_name": "Set-Cookie", "in_scope_only": true, "limit": 25})
   ml_inspect({"id": 42, "select_json": ["$.user.id", "$.roles"], "select_headers": ["set-cookie", "location"]})
   ml_inspect({"id": 43, "preview_mode": "text", "preview_bytes": 1500})
   ```
   Responses larger than `32768` bytes automatically spill to disk (`res_body_file` + `res_body_sha256` + preview); pass `body_to_file: true` or `body_to_file_bytes: 0` to override.
3. **Persistent Sessions & Multi-Step Chains (ON by default):**
   Passing `profile` on `ml_replay` automatically sends stored byte-exact cookies/headers and saves any `Set-Cookie` changes (including across `follow_redirects: true` hops) back into the profile:
   ```json
   ml_replay({
     "profile": "alice",
     "follow_redirects": true,
     "steps": [
       {"name": "csrf", "url": "https://api.example.com/auth/csrf", "extract": {"nonce": "json:$.nonce"}},
       {"name": "login", "url": "https://api.example.com/auth/login", "method": "POST", "json": {"user": "alice", "nonce": "{{nonce}}"}},
       {"name": "me", "url": "https://api.example.com/v1/me", "select_json": "$.account"}
     ],
     "tags": ["login-flow"],
     "record": true
   })
   ```
   Inspect cookie jar + expiry/JWT `exp`, import from browser cookies, or save a dynamic chain as a reusable flow:
   ```json
   ml_project({"action": "cookies_list", "name": "alice"})
   ml_project({"action": "profile_import", "name": "alice", "cookies": [...]})
   ml_project({"action": "profile_export", "name": "alice", "path": "/tmp/alice-session.json"})
   ml_project({"action": "profile_from_exchange", "id": 42, "name": "alice"})
   ml_project({"action": "flow_save", "name": "login", "steps": [
     {"name": "csrf", "url": "https://api.example.com/auth/csrf", "extract": {"nonce": "json:$.nonce"}},
     {"name": "login", "url": "https://api.example.com/auth/login", "method": "POST", "json": {"user": "alice", "nonce": "{{nonce}}"}}
   ]})
   ml_replay({"flow": "login", "profile": "alice"})
   ```
   (Use `steps` in `flow_save` whenever nonces/tokens rotate or redirects happen; `exchange_ids` replays static captured requests.)
4. **Transport & Raw Control:**
   - Form / multipart / gzip / raw binary: `form: {...}`, `multipart: [{"name":"file","filename":"a.txt","value":"hi"}]`, `gzip_body: true`, `body_base64: "..."`.
   - Slow hosts & flaky endpoints: `timeout_ms: 120000`, `retries: 2`, `retry_backoff_ms: 500`.
   - Separate `Host` header vs TLS `sni` vs TCP `connect_host`, plus `http2: true`.
   - Keep history clean: `record: false` (default on replay unless set) or attach `tags: ["probe"]` when `record: true`.

## High-Leverage Recipes

### 1. Multi-Role Auth-Matrix Diffing (Req + Res Headers & Body)
```json
ml_project({"action": "profile_set", "name": "admin", "headers": {"Authorization": "Bearer <admin_token>"}})
ml_project({"action": "profile_set", "name": "member", "headers": {"Authorization": "Bearer <member_token>"}})
ml_project({"action": "profile_set", "name": "unauth", "strip_headers": ["Authorization", "Cookie"]})
ml_diff({"id": 108, "profiles": ["admin", "member", "unauth"], "ignore_headers": ["date", "x-request-id"]})
```

### 2. Export Reproducible PoCs (including Cookies)
```json
ml_project({"action": "export_curl", "id": 108})
ml_project({"action": "export_curl", "id": 108, "profile": "alice"})
ml_project({"action": "export_markdown", "id": 108})
ml_project({"action": "export_raw_http", "id": 108})
ml_project({"action": "export_burp_xml", "path": "/tmp/session.xml"})
ml_project({"action": "export_har", "path": "/tmp/session.har"})
```

### 3. Live Self-Discovering API Tree & Mutation Matrix
```json
ml_analyze({"action": "tree", "host": "api.example.com", "limit": 25})
ml_analyze({"action": "expand", "host": "api.example.com", "profile": "member", "method": "GET", "max_requests": 10})
ml_replay({"id": 42, "mutate_ids": ["101", "102", "999"], "profiles": ["admin", "member", "unauth"], "record": true})
ml_analyze({"action": "trace", "id": 42, "value": "eyJhbGciOi..."})
```

## Token-Efficiency Tips

- Filter with `ml_history` (`host`, `status`, `path_prefix`, `header_name`/`header_value`, `tag`, `in_scope_only: true`, `limit`) before calling `ml_inspect`.
- Use `select_json`, `select_headers`, and `preview_mode` (`head_tail` | `text` | `headers_only`) on both `ml_inspect` and `ml_replay` so large pages come back tiny.
- Use `steps` or saved `flow` to run multi-step login/CSRF chains in a single tool call.
