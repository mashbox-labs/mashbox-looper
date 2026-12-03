---
name: mashbox-looper
description: Optional workflow guide for the 7-tool mashbox-looper MCP server (HTTP/S + HTTP/2 ALPN, WebSocket & SSE proxy, SQLite FTS5 search, raw-byte HTTP/1.1 repeater, multi-role auth-matrix diffing, passive analysis, data-flow tracing, and cURL/Markdown/HAR/Burp export). Load only when you want compact recipes on top of the self-describing MCP schema.
---

# mashbox-looper Agent Workflow

The 7-tool MCP schema is self-describing (`ml_proxy`, `ml_history`, `ml_inspect`, `ml_replay`, `ml_diff`, `ml_analyze`, `ml_project`). This optional skill captures the highest-leverage recipes.

## Core 4-Step Loop

1. **Start proxy & scope** (loopback `127.0.0.1:8080` by default):
   ```json
   ml_proxy({"action": "start", "listen": "127.0.0.1:8080"})
   ml_proxy({"action": "set_scope", "include": ["api.example.com"], "exclude": ["cdn.example.com"]})
   ```
2. **Search & inspect** with FTS5 or structured filters:
   ```json
   ml_history({"host": "api.example.com", "in_scope_only": true, "limit": 25})
   ml_inspect({"id": 42, "decode_jwt": true, "decode_graphql": true, "include_ws": true})
   ```
3. **Replay & diff across roles** (structured `url`, captured `id`, or `raw` HTTP/1.1):
   ```json
   ml_replay({"url": "https://api.example.com/v1/me", "method": "GET", "headers": {"Accept": "application/json"}, "record": true})
   ml_replay({"id": 42, "headers": {"X-Debug": "1"}, "record": true})
   ml_diff({"id_a": 42, "id_b": 43})
   ```
4. **Analyze, record findings & export repros**:
   ```json
   ml_analyze({"action": "passive", "host": "api.example.com"})
   ml_project({"action": "finding_add", "id": 42, "name": "Missing object-level auth check", "severity": "high", "value": "Unauthenticated replay returned admin invoice payload."})
   ```

## Recipes

### 1. Multi-Role Auth-Matrix Diffing (with `strip_headers`)
Create role profiles once—use `strip_headers` for an `unauth` profile so auth headers/cookies from the base exchange are actually removed—then run `ml_diff` in one call:
```json
ml_project({"action": "profile_set", "name": "admin", "headers": {"Authorization": "Bearer <admin_token>"}})
ml_project({"action": "profile_set", "name": "member", "headers": {"Authorization": "Bearer <member_token>"}})
ml_project({"action": "profile_set", "name": "unauth", "strip_headers": ["Authorization", "Cookie"]})
ml_diff({"id": 108, "profiles": ["admin", "member", "unauth"], "ignore_headers": ["date", "x-request-id"]})
```
If `member` or `unauth` matches `admin`, log a finding with `finding_add` and export a reproducible PoC below.

### 2. Export Reproducible PoCs (`export_curl`, `export_markdown`, `export_raw_http`, `export_burp_xml`, `export_har`)
Turn any captured or replayed exchange ID directly into a cURL command or Markdown report snippet:
```json
ml_project({"action": "export_curl", "id": 108})
ml_project({"action": "export_markdown", "id": 108})
ml_project({"action": "export_raw_http", "id": 108})
ml_project({"action": "export_burp_xml", "path": "/tmp/session.xml"})
ml_project({"action": "export_har", "path": "/tmp/session.har"})
```

### 3. Live Self-Discovering API Tree, Guarded Expand & Surface Mapping
```json
ml_analyze({"action": "tree", "host": "api.example.com", "limit": 25})
ml_analyze({"action": "expand", "host": "api.example.com", "profile": "member", "method": "GET", "max_requests": 10})
ml_history({"path_prefix": "/graphql", "limit": 20})
ml_inspect({"id": 73, "decode_jwt": true, "decode_graphql": true})
ml_analyze({"action": "sitemap", "host": "api.example.com"})
ml_analyze({"action": "js_endpoints", "host": "api.example.com"})
ml_analyze({"action": "openapi", "host": "api.example.com"})
```
`tree` is strictly passive/read-only and updates automatically on every proxy capture and `ml_replay` (mining JSON hrefs, `Location`/`Link` headers, HTML/JS endpoints, and OpenAPI specs into an in-scope `unvisited_frontier`). `expand` is strictly opt-in, fail-closed on configured scope, and restricted to `GET`/`HEAD`/`OPTIONS` with rate/request caps.

### 4. Path-ID Mutation Matrix, Breakpoints, Raw-Byte Replay & Provenance Tracing
```json
ml_replay({"id": 42, "mutate_ids": ["101", "102", "999"], "profiles": ["admin", "member", "unauth"], "record": true})
ml_proxy({"action": "breakpoints", "breakpoints": [{"host": "api.example.com", "path_prefix": "/v1/checkout", "phase": "request"}]})
ml_proxy({"action": "resolve_breakpoint", "id": 1, "decision": "continue", "override": {"headers": {"X-Test": "1"}}})
ml_replay({"raw": "GET /api/v1/me HTTP/1.1\r\nHost: api.example.com\r\nConnection: close\r\n\r\n", "record": true})
ml_analyze({"action": "trace", "id": 42, "value": "eyJhbGciOi..."})
```

### 5. CLI Extras
```sh
mashbox-looper launch --project ./session.mbxlooper.db https://app.example.com
mashbox-looper ui --project ./session.mbxlooper.db
mashbox-looper replay --raw req.http --profile member --save
mashbox-looper replay --project ./session.mbxlooper.db 42 --mutate-ids 101,102,999 --profiles admin,unauth --save
mashbox-looper analyze --project ./session.mbxlooper.db tree
mashbox-looper trace --project ./session.mbxlooper.db 42
mashbox-looper export --project ./session.mbxlooper.db curl 3
mashbox-looper test ./repro.json
```

## Token-Efficiency Tips

- Filter with `ml_history` (`host`, `status`, `path_prefix`, `in_scope_only: true`, `limit`) before calling `ml_inspect`.
- Pass `max_body_bytes` on `ml_inspect` for large HTML or JS bundles.
- Use `ml_diff` with `profiles` instead of separate `ml_replay` calls per role, and pass `ignore_headers` to suppress noisy headers.
