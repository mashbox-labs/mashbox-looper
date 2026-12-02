# Contributing to mashbox-looper

Thanks for pitching in! `mashbox-looper` is a clean-room, pure-Rust HTTP/S, WebSocket, and SSE intercepting proxy and web inspection workbench built for both humans and AI agents. We keep the codebase lean, readable, and fast to compile.

## Workspace architecture

The repository is a 6-crate Cargo workspace:

| Crate | Responsibility |
| --- | --- |
| `crates/looper-core` | Shared domain types (`Exchange`, `WsFrame`, `SseEvent`, `Breakpoint`, `SessionProfile`, `Finding`, `ScopeConfig`, `RewriteRule`), error types, and wire helpers. |
| `crates/looper-store` | SQLite WAL + FTS5 project database (`.mbxlooper.db`), migrations, full-text and structured search, profiles, tags/notes/findings, and HAR 1.2 / Burp XML import & export. |
| `crates/looper-proxy` | Local root CA generation (`rcgen`), TLS MITM (`rustls`) with HTTP/1.1 + HTTP/2 ALPN, live WebSocket + SSE capture, scope filtering, match-and-replace rules, and conditional breakpoints. |
| `crates/looper-replay` | Structured and exact raw-byte HTTP/1.1 repeater, automatic token chaining, semantic two-exchange diffing, multi-role auth-matrix diffing, and repro-as-code test runner. |
| `crates/looper-analyze` | Passive security checks, sitemap builder, JS endpoint extractor, inline protocol decoders (JWT, GraphQL, gzip/brotli/deflate), OpenAPI 3.0 inference, and data-flow provenance tracing (`trace`). |
| `crates/looper-cli` | The `mashbox-looper` binary: CLI subcommands (`proxy`, `launch`, `ui`, `history`, `inspect`, `replay`, `diff`, `analyze`, `test`, `project`) and the resident newline-delimited JSON `serve` daemon. |

Outside `crates/`, `extras/mashbox-looper-mcp/server.py` is a zero-dependency Python 3 stdio MCP server (7 tools, `tools/list` kept under 4,400 bytes / 1,100 tokens).

## Code rules

- **`#![forbid(unsafe_code)]`** is enforced across all workspace crates. Please don't introduce `unsafe` blocks or FFI wrappers when a safe Rust crate exists.
- **Loopback-only by default:** Network listeners should default to `127.0.0.1` and never phone home or emit telemetry.
- **Keep MCP compact:** If you touch `extras/mashbox-looper-mcp/server.py`, keep it at 7 tools and keep `tools/list` under 4,400 bytes (~1,100 tokens) with zero third-party Python dependencies.

## Adding a new passive check

Passive checks live in `crates/looper-analyze`:

1. Locate the passive check module in `crates/looper-analyze/src/` (e.g. `passive.rs`).
2. Add a pure function that inspects a captured `Exchange` (request/response headers, cookies, status, body) and returns zero or more findings with a clear title, severity (`info`..`critical`), and short evidence snippet.
3. Register your check in the passive runner so it executes for both `mashbox-looper analyze passive` and `ml_analyze({"action": "passive"})`.
4. Add unit tests covering both positive (triggers finding) and negative (clean exchange) cases.

## Adding a new protocol decoder

Protocol decoders also live in `crates/looper-analyze`:

1. Add a decoder module or function in `crates/looper-analyze/src/` that takes raw bytes or headers/body and returns a structured, serializable representation (keep it defensive against malformed or truncated payloads).
2. Wire it into the inspect pipeline so `mashbox-looper inspect` and `ml_inspect` surface the decoded output alongside the raw payload.
3. Add unit tests with both valid and malformed inputs.

## Local checks before opening a PR

Run the same checks that CI runs:

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
python3 -m py_compile extras/mashbox-looper-mcp/server.py
```

Keep PRs focused, include tests for new behavior, and have fun.
