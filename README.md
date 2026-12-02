# mashbox-looper

A fast, clean-room, pure-Rust HTTP/S (HTTP/1.1 + HTTP/2 ALPN), WebSocket, and SSE intercepting proxy and web inspection workbench built from day one for both humans and AI agents. No JVM, sub-second startup, SQLite WAL + FTS5 traffic search, conditional breakpoints, data-flow provenance tracing, automatic token chaining, repro-as-code tests, one-command browser launch, live terminal UI, exact raw-byte HTTP/1.1 replay, multi-role auth-matrix diffing, passive analysis, and a compact 7-tool MCP server.

## Quick start

Requires Rust (stable toolchain).

```sh
git clone https://github.com/mashbox-labs/mashbox-looper.git
cd mashbox-looper
cargo build --release
export PATH="$PWD/target/release:$PATH"
```

Start the local proxy (binds to `127.0.0.1:8080` by default), launch a pre-configured browser, or open the live terminal UI:

```sh
mashbox-looper proxy --listen 127.0.0.1:8080 --project ./session.mbxlooper.db
mashbox-looper launch --project ./session.mbxlooper.db https://app.example.com
mashbox-looper ui --project ./session.mbxlooper.db
```

Inspect, replay, diff, trace, export, and test captured traffic:

```sh
mashbox-looper history --project ./session.mbxlooper.db --query "graphql" --limit 20
mashbox-looper inspect --project ./session.mbxlooper.db 42
mashbox-looper replay --project ./session.mbxlooper.db --id 42 --profile member
mashbox-looper diff --project ./session.mbxlooper.db 1 2
mashbox-looper analyze --project ./session.mbxlooper.db passive --host api.example.com
mashbox-looper trace --project ./session.mbxlooper.db 42
mashbox-looper export --project ./session.mbxlooper.db curl 3   # also: markdown, http, burp-xml, har
mashbox-looper test ./repro.json
```

## Capabilities

- **HTTP/1.1, HTTP/2 ALPN, CONNECT TLS, WebSocket & SSE proxy (`looper-proxy`):** Generates a local root CA (`rcgen`), intercepts HTTPS via `rustls` with HTTP/2 ALPN negotiation, captures live WebSocket frames (`tokio-tungstenite`) and Server-Sent Events (SSE) streams, applies include/exclude scope filters, declarative match-and-replace rules, and conditional breakpoints, and records asynchronously into SQLite.
- **SQLite WAL + FTS5 project store (`looper-store`):** Instant full-text and structured search across captured HTTP exchanges, WebSocket frames, and SSE events, plus saved session/role profiles, tags, notes, findings, and HAR 1.2 / Burp XML import and export.
- **Repeater, token chaining, auth-matrix diff & repro-as-code (`looper-replay`):** Replay structured or exact raw-byte HTTP/1.1 requests with optional session profiles and automatic token chaining (extracting fresh CSRF/bearer/session tokens from prior responses), compare two exchanges semantically (status, headers, JSON structure, text diff, timing), replay one request across multiple roles (`admin`, `member`, `anon`) in one step, and run declarative repro-as-code suites via `mashbox-looper test`.
- **Passive analyzer & data-flow provenance tracing (`looper-analyze`):** Builds a host/path sitemap tree, extracts API routes from JavaScript bundles, runs passive security header/cookie/CORS checks, decodes JWTs/GraphQL/gzip/brotli/deflate inline, infers an OpenAPI 3.0 schema, and traces where tokens, IDs, or sensitive values originated and flowed across exchanges (`trace`).
- **CLI, one-command browser launch, live TUI & resident JSON daemon (`looper-cli`):** Launch a proxied browser with the local CA pre-wired (`launch`), watch and filter live traffic in the terminal (`ui`), or drive every capability from the CLI and the newline-delimited JSON `serve --project <path>` daemon.

## Security posture

- `#![forbid(unsafe_code)]` across all workspace crates.
- Loopback-only bind (`127.0.0.1`) by default.
- Local CA private key written with `0600` permissions.
- Zero external Python/Node dependencies for the MCP server (Python 3 stdlib only).
- Zero telemetry, analytics, or phone-home.

## 7-tool MCP server for agents

`extras/mashbox-looper-mcp/server.py` is a zero-dependency Python 3 stdio MCP server (protocol revisions `2024-11-05` through `2026-07-28`) that manages a resident `mashbox-looper serve --project <path>` subprocess with automatic restart. The complete `tools/list` schema is 3,888 bytes (about 972 tokens) across 7 tools:

| Tool | Role |
| --- | --- |
| `ml_proxy` | Control the local HTTP/S (HTTP/2 ALPN), WS & SSE proxy: `start`, `stop`, `status`, `set_scope`, `set_rules`, `breakpoints`, `resolve_breakpoint`. |
| `ml_history` | FTS5 full-text and structured search (`host`, `method`, `status`, `path_prefix`, `tag`, `in_scope_only`). |
| `ml_inspect` | Inspect full raw + decoded request/response, JWTs, GraphQL payloads, WebSocket frames, and SSE events. |
| `ml_replay` | Structured or exact raw-byte HTTP/1.1 repeater with optional saved session profile and automatic token chaining. |
| `ml_diff` | Semantic two-exchange diff (`id_a` + `id_b`) or multi-role auth-matrix replay & diff (`id` + `profiles`). |
| `ml_analyze` | Passive security checks, sitemap tree, JS endpoint extractor, OpenAPI 3.0 inference, or data-flow provenance `trace`. |
| `ml_project` | Project stats, tags, notes, session profiles (`headers`, `cookies`, `strip_headers`), findings, and HAR 1.2 / Burp XML / cURL / Markdown / raw HTTP import & export. |

### Install the MCP server

Run one of the commands below from the cloned `mashbox-looper` directory after `cargo build --release` (optional: set `MASHBOX_LOOPER_PROJECT` to override the default `~/.local/share/mashbox-looper/default.db`):

**Claude Code**

```sh
claude mcp add --scope user mashbox-looper \
  -e MASHBOX_LOOPER_BIN="$PWD/target/release/mashbox-looper" \
  -- "$PWD/extras/mashbox-looper-mcp/run.sh"
```

**OpenAI Codex**

```sh
codex mcp add mashbox-looper \
  --env MASHBOX_LOOPER_BIN="$PWD/target/release/mashbox-looper" \
  -- "$PWD/extras/mashbox-looper-mcp/run.sh"
```

**Antigravity** (adds `mashbox-looper` to `~/.gemini/config/mcp_config.json` without overwriting existing servers)

```sh
python3 -c '
import json, os, pathlib
p = pathlib.Path.home() / ".gemini/config/mcp_config.json"
p.parent.mkdir(parents=True, exist_ok=True)
cfg = json.loads(p.read_text()) if p.exists() else {}
cfg.setdefault("mcpServers", {})["mashbox-looper"] = {
    "command": os.path.abspath("extras/mashbox-looper-mcp/run.sh"),
    "env": {"MASHBOX_LOOPER_BIN": os.path.abspath("target/release/mashbox-looper")},
}
p.write_text(json.dumps(cfg, indent=2) + "\n")
'
```

**Other stdio MCP clients** (Cursor, Windsurf, etc.):

```json
{
  "mcpServers": {
    "mashbox-looper": {
      "command": "/path/to/mashbox-looper/extras/mashbox-looper-mcp/run.sh",
      "env": {
        "MASHBOX_LOOPER_BIN": "/path/to/mashbox-looper/target/release/mashbox-looper"
      }
    }
  }
}
```

An agent skill with workflow recipes for web app inspection, multi-role auth-matrix diffing, GraphQL/JWT debugging, and passive analysis is included in [`extras/skill/SKILL.md`](extras/skill/SKILL.md).

## License

Licensed under the [MIT License](LICENSE).
