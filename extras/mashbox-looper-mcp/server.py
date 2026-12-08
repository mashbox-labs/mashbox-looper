#!/usr/bin/env python3
"""Compact 7-tool stdio MCP server for mashbox-looper (Python 3 stdlib only).

Manages a resident `mashbox-looper serve --project <path>` subprocess with
auto-restart and supports MCP protocol revisions 2024-11-05 through 2026-07-28.
"""

from __future__ import annotations

import atexit
import ctypes
import json
import os
import shutil
import signal
import subprocess
import sys
from pathlib import Path
from typing import Any

SERVER_NAME = "mashbox-looper-mcp"
SERVER_VERSION = "0.4.0"
MODERN_PROTOCOL = "2026-07-28"
LEGACY_PROTOCOLS = ("2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05")
ALL_PROTOCOLS = (MODERN_PROTOCOL, *LEGACY_PROTOCOLS)
VERSION_KEY = "io.modelcontextprotocol/protocolVersion"
CAPABILITIES_KEY = "io.modelcontextprotocol/clientCapabilities"
SERVER_INFO_KEY = "io.modelcontextprotocol/serverInfo"

PR_SET_PDEATHSIG = 1
DEFAULT_PROJECT_REL = ".local/share/mashbox-looper/default.db"

INSTRUCTIONS = (
    "mashbox-looper: 7-tool HTTP/S (HTTP/1.1 & HTTP/2), WebSocket & SSE proxy, persistent cookie-jar replay & inspection MCP. "
    "Workflow: ml_proxy(action='start'|'status'|'set_scope'|'set_rules'|'set_rate_limit'|'breakpoints'|'resolve_breakpoint'; "
    "for browser capture pass proxy='looper' to browser_session) -> "
    "ml_history(query/host/method/status/path_prefix/header_name/header_value/header/in_scope_only) -> "
    "ml_inspect(id, optional select_json/select_headers/preview_mode/body_to_file) -> "
    "ml_replay(url/id/raw OR steps chain OR named flow; profile auto-persists Set-Cookie byte-exact across calls & redirects; "
    "supports {{var}} templates+extract, form/multipart/gzip/raw, sni/connect_host/http2, timeout_ms/retries, tags, output projection) -> "
    "ml_diff(id_a+id_b or id+profiles; diffs req+res headers & body) -> "
    "ml_analyze(action='tree'|'expand'|'passive'|'sitemap'|'js_endpoints'|'openapi'|'trace') -> "
    "ml_project(action='stats'|'tag'|'note'|'profile_set'|'profile_inspect'|'cookies_list'|'profile_import'|'profile_export'|'profile_from_exchange'|'flow_save'|'flow_list'|'flow_delete'|'finding_add'|'finding_list'|'export_curl'|'export_har'|'import_har'|'import_burp')."
)

# Compact 7-tool schema with accurate parameter names and concrete 1-line examples.
TOOLS: list[dict[str, Any]] = [
    {
        "name": "ml_proxy",
        "description": (
            "Control local HTTP/S, WS & SSE proxy: start, stop, status, set_scope, set_rules, set_rate_limit, "
            "breakpoints, resolve_breakpoint. "
            "Simplest set_scope: {\"action\":\"set_scope\",\"include\":[\"api.example.com\"],\"exclude\":[\"*.sentry.io\"]}. "
            "Per-host politeness: {\"action\":\"set_rate_limit\",\"host\":\"api.example.com\",\"min_interval_ms\":250,\"max_concurrency\":2}. "
            "Browser bridge: start proxy, then call browser_session(action='open', proxy='looper')."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {
                    "type": "string",
                    "enum": [
                        "start",
                        "stop",
                        "status",
                        "set_scope",
                        "set_rules",
                        "set_rate_limit",
                        "breakpoints",
                        "resolve_breakpoint",
                    ],
                },
                "listen": {"type": "string", "description": "Bind addr (default 127.0.0.1:8080)."},
                "host": {"type": "string", "description": "Host pattern for set_rate_limit (e.g. 'api.example.com' or '*')."},
                "min_interval_ms": {"type": "integer", "description": "Minimum ms between requests to host (0 disables)."},
                "max_concurrency": {"type": "integer", "description": "Max concurrent in-flight requests to host (0 disables)."},
                "include": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Hosts/patterns to include (for set_scope).",
                },
                "exclude": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Hosts/patterns to exclude (for set_scope).",
                },
                "rules": {
                    "type": "array",
                    "items": {"type": "object"},
                    "description": "Scope rules ({action:'include'|'exclude' or include:bool, pattern/host_pattern}) or match/replace rules.",
                },
                "breakpoints": {"type": "array", "items": {"type": "object"}},
                "id": {"type": "integer"},
                "decision": {"type": "string", "description": "forward|continue|drop|modify."},
                "override": {"type": "object"},
            },
            "required": ["action"],
        },
        "annotations": {"readOnlyHint": False},
    },
    {
        "name": "ml_history",
        "description": "FTS5, header-value, and structured search over captured HTTP traffic.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {"type": "string", "description": "FTS5 full-text query."},
                "host": {"type": "string"},
                "method": {"type": "string"},
                "status": {"type": "integer"},
                "path_prefix": {"type": "string"},
                "tag": {"type": "string"},
                "header_name": {"type": "string", "description": "Match exchanges with this request/response header name (case-insensitive, e.g. 'Set-Cookie', 'Location', 'Authorization')."},
                "header_value": {"type": "string", "description": "Match exchanges whose header value contains this substring (pair with header_name or standalone)."},
                "header": {"type": "string", "description": "Shorthand 'Name: substring' or header substring filter."},
                "in_scope_only": {"type": "boolean"},
                "limit": {"type": "integer"},
                "offset": {"type": "integer"},
            },
        },
        "annotations": {"readOnlyHint": True},
    },
    {
        "name": "ml_inspect",
        "description": "Inspect full raw + decoded request/response, JWTs, GraphQL, WS messages, with optional JSONPath/header projection, preview modes, and body-to-file spill.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "id": {"type": "integer", "description": "Exchange ID."},
                "include_ws": {"type": "boolean"},
                "decode_jwt": {"type": "boolean"},
                "decode_graphql": {"type": "boolean"},
                "max_body_bytes": {"type": "integer"},
                "select_json": {"description": "JSONPath/jq-style selector string or array (e.g. '$.user.id' or ['$.items[*].name']) to project JSON response body."},
                "select_headers": {"type": "array", "items": {"type": "string"}, "description": "Header allow-list (case-insensitive) for response headers."},
                "preview_mode": {"type": "string", "enum": ["full", "head_tail", "text", "headers_only"], "description": "Compact response mode: full, head_tail (first+last N bytes), text (HTML-to-text), or headers_only."},
                "preview_bytes": {"type": "integer", "description": "Byte budget for head_tail / text / body_to_file previews (default 1024)."},
                "body_to_file": {"type": "boolean", "description": "Force spilling response body to disk and returning path + sha256 + short preview."},
                "body_to_file_bytes": {"type": "integer", "description": "Auto-spill response bodies larger than N bytes to disk (0 disables; default 32768)."},
            },
            "required": ["id"],
        },
        "annotations": {"readOnlyHint": True},
    },
    {
        "name": "ml_replay",
        "description": (
            "Replay an HTTP request, run a multi-step chain (`steps`) or saved `flow`, or run a `mutate_ids` x `profiles` matrix. "
            "Persistent sessions are ON by default: passing `profile` automatically sends stored byte-exact cookies/headers and persists any `Set-Cookie` (including across redirects) back to the profile. "
            "Supports `{{var}}` templating + `extract`, `form`/`multipart`/`gzip_body`/`body_base64`/`raw`, `sni`/`connect_host`/`http2`, `timeout_ms` (up to 300s)/`retries`, `tags`, `record`, and output projection (`select_json`, `select_headers`, `preview_mode`, `body_to_file`)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "id": {"type": "integer", "description": "Captured exchange ID to replay (optional)."},
                "url": {"type": "string", "description": "Full http(s):// URL for structured replay (supports {{var}})."},
                "path": {"type": "string", "description": "Optional path override (supports {{var}})."},
                "method": {"type": "string", "description": "HTTP method (default GET)."},
                "headers": {"description": "Header map {Name: Value} or array of 'Name: Value' strings (supports {{var}})."},
                "body": {"type": "string", "description": "UTF-8 request body (supports {{var}})."},
                "json": {"description": "JSON request body (auto-serializes + sets Content-Type: application/json; supports {{var}})."},
                "form": {"description": "Object or [[k,v]] pairs encoded as application/x-www-form-urlencoded."},
                "multipart": {"type": "array", "items": {"type": "object"}, "description": "Array of {name, value|data_base64, filename?, content_type?} encoded as multipart/form-data."},
                "gzip_body": {"type": "boolean", "description": "Gzip-compress request body and set Content-Encoding: gzip."},
                "body_base64": {"type": "string", "description": "Raw base64-encoded request body bytes."},
                "raw": {
                    "description": "Raw HTTP/1.1 string (CRLF or LF, Host auto-detected) or {host,port,use_tls,raw} object/JSON string.",
                },
                "raw_http1": {
                    "description": "Alias for raw (HTTP/1.1 string or {host,port,use_tls,raw} object/JSON string).",
                },
                "steps": {
                    "type": "array",
                    "items": {"type": "object"},
                    "description": "Sequential request chain (up to 30 steps) sharing one live cookie jar and {{var}} map. Each step supports url/id/raw, method, headers, body/json/form/multipart, extract, tags, output options.",
                },
                "flow": {"type": "string", "description": "Saved flow name (created via ml_project action='flow_save') to execute."},
                "vars": {"type": "object", "description": "Initial template variables for {{var}} substitution."},
                "extract": {"type": "object", "description": "Extract vars from response: {var: 'json:$.tok' | 'regex:...' | 'header:X-Tok' | 'cookie:sid' | 'status'}."},
                "stop_on_error": {"type": "boolean", "description": "Stop chain on first transport error (default true)."},
                "host": {"type": "string", "description": "Optional target host override."},
                "port": {"type": "integer", "description": "Optional target port override (default 443/80)."},
                "use_tls": {"type": "boolean", "description": "Optional TLS override (default true unless http:// or port 80)."},
                "sni": {"type": "string", "description": "Optional TLS SNI hostname distinct from the HTTP Host header."},
                "connect_host": {"type": "string", "description": "Optional TCP dial host/IP distinct from Host header and SNI."},
                "http2": {"type": "boolean", "description": "Negotiate HTTP/2 over TLS ALPN h2 (default false = HTTP/1.1)."},
                "timeout_ms": {"type": "integer", "description": "Per-request timeout in ms (500..300000, default 30000)."},
                "retries": {"type": "integer", "description": "Retry count on transport error or 429/502/503/504 (0..5, default 0)."},
                "retry_backoff_ms": {"type": "integer", "description": "Base exponential backoff in ms for retries (default 500)."},
                "profile": {"type": "string", "description": "Named session profile (auto-loads cookies+headers and auto-persists Set-Cookie updates by default)."},
                "persist_session": {"type": "boolean", "description": "Persist Set-Cookie updates back to `profile` (default true)."},
                "profiles": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Session profiles for mutation-matrix sweep alongside mutate_ids.",
                },
                "mutate_ids": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Path ID/placeholder values to sweep (auto-replaces {id}/{uuid}/{hex} or last ID segment; hard cap 50 requests).",
                },
                "mutate_target": {"type": "string", "description": "Optional exact substring in path to swap during mutate_ids."},
                "max_requests": {"type": "integer", "description": "Max mutation-matrix requests (default 25, hard cap 50)."},
                "rate_limit_ms": {"type": "integer", "description": "Delay between matrix requests in ms (default 50, min 25)."},
                "follow_redirects": {"type": "boolean", "description": "Follow 3xx redirects while carrying & persisting Set-Cookie across hops (default false)."},
                "record": {"type": "boolean", "description": "Save replayed exchange(s) to history store (alias: save; set false to keep history clean)."},
                "save": {"type": "boolean", "description": "Alias for record."},
                "tags": {"type": "array", "items": {"type": "string"}, "description": "Tags/labels to attach to recorded exchange(s)."},
                "accept_invalid_certs": {"type": "boolean"},
                "select_json": {"description": "JSONPath/jq-style selector(s) to project JSON response body."},
                "select_headers": {"type": "array", "items": {"type": "string"}, "description": "Response header allow-list."},
                "preview_mode": {"type": "string", "enum": ["full", "head_tail", "text", "headers_only"], "description": "Compact response preview mode."},
                "preview_bytes": {"type": "integer", "description": "Preview byte budget (default 1024)."},
                "body_to_file": {"type": "boolean", "description": "Force spilling response body to file + sha256 + short preview."},
                "body_to_file_bytes": {"type": "integer", "description": "Auto-spill response bodies larger than N bytes (0 disables; default 32768)."},
            },
        },
        "annotations": {"readOnlyHint": False},
    },
    {
        "name": "ml_diff",
        "description": "Semantic two-exchange diff (request headers, response headers, and JSON/text/binary body) OR multi-role auth-matrix replay & diff.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "id_a": {"type": "integer"},
                "id_b": {"type": "integer"},
                "id": {"type": "integer", "description": "Base exchange ID for auth-matrix replay."},
                "profiles": {"type": "array", "items": {"type": "string"}},
                "ignore_headers": {"type": "array", "items": {"type": "string"}},
            },
        },
        "annotations": {"readOnlyHint": False},
    },
    {
        "name": "ml_analyze",
        "description": (
            "Live self-discovering API tree (action='tree', passive/read-only, auto-updated from proxy+replay "
            "with ranked IDOR/auth_boundary/unvisited_frontier targets + ready-to-paste ml_replay calls), "
            "guarded frontier probe (action='expand', fail-closed on scope, GET/HEAD/OPTIONS only, rate-capped), "
            "passive checks, sitemap, JS endpoints, OpenAPI 3.0 inference, or data-flow trace."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {
                    "type": "string",
                    "enum": ["tree", "expand", "passive", "sitemap", "js_endpoints", "openapi", "trace"],
                },
                "host": {"type": "string"},
                "id": {"type": "integer"},
                "value": {"type": "string", "description": "Optional value for trace."},
                "limit": {"type": "integer"},
                "active": {"type": "boolean", "description": "For tree: default false (strictly passive)."},
                "profile": {"type": "string", "description": "Optional session profile for expand or replay suggestions."},
                "method": {"type": "string", "enum": ["GET", "HEAD", "OPTIONS"], "description": "Safe read-only method for expand (default GET)."},
                "max_requests": {"type": "integer", "description": "Max probes for expand (default 10, hard cap 50)."},
                "rate_limit_ms": {"type": "integer", "description": "Pacing delay in ms for expand (default 100, min 50)."},
                "record": {"type": "boolean", "description": "Persist expand probe responses to store (default true)."},
                "accept_invalid_certs": {"type": "boolean"},
            },
            "required": ["action"],
        },
        "annotations": {"readOnlyHint": False},
    },
    {
        "name": "ml_project",
        "description": (
            "Project stats, tags, notes, persistent session profiles & cookie jars "
            "(profile_set, profile_list, profile_inspect/cookies_list, profile_import, profile_export, profile_from_exchange, profile_delete), "
            "named flows (flow_save, flow_list, flow_delete), findings, and HAR/Burp/cURL/Markdown import/export."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {
                    "type": "string",
                    "enum": [
                        "stats",
                        "tag",
                        "note",
                        "profile_set",
                        "profile_list",
                        "profile_inspect",
                        "cookies_list",
                        "profile_import",
                        "profile_export",
                        "profile_from_exchange",
                        "profile_delete",
                        "flow_save",
                        "flow_list",
                        "flow_inspect",
                        "flow_delete",
                        "finding_add",
                        "finding_list",
                        "export_har",
                        "export_curl",
                        "export_markdown",
                        "export_raw_http",
                        "export_burp_xml",
                        "import_har",
                        "import_burp",
                    ],
                },
                "id": {"type": "integer"},
                "name": {"type": "string"},
                "description": {"type": "string"},
                "value": {"description": "Tag/note/finding text, or raw cookies/Cookie header/Netscape cookies.txt for profile_import."},
                "headers": {"type": "object"},
                "cookies": {"description": "Cookie map {k:v} for profile_set, or Playwright/Chrome cookie JSON array / Looper profile JSON for profile_import."},
                "json": {"description": "JSON payload for profile_import or import_har."},
                "merge": {"type": "boolean", "description": "Merge into existing profile instead of replacing (for profile_set, profile_import, profile_from_exchange)."},
                "strip_headers": {"type": "array", "items": {"type": "string"}},
                "profile": {"type": "string", "description": "Optional profile name to apply during export_curl."},
                "steps": {"type": "array", "items": {"type": "object"}, "description": "Step array for flow_save."},
                "exchange_ids": {"type": "array", "items": {"type": "integer"}, "description": "Recorded exchange IDs to build a flow for flow_save."},
                "severity": {"type": "string", "enum": ["info", "low", "medium", "high", "critical"]},
                "path": {"type": "string"},
                "host": {"type": "string"},
            },
            "required": ["action"],
        },
        "annotations": {"readOnlyHint": False},
    },
]

PROXY_ACTION_MAP = {
    "start": "proxy_start",
    "stop": "proxy_stop",
    "status": "proxy_status",
    "set_scope": "proxy_set_scope",
    "set_rules": "proxy_set_rules",
    "set_rate_limit": "proxy_set_rate_limit",
    "breakpoints": "proxy_breakpoints",
    "resolve_breakpoint": "proxy_resolve_breakpoint",
}


def _set_pdeathsig() -> None:
    """Ensure the Linux kernel kills the child daemon if this MCP process exits."""
    if sys.platform != "linux":
        return
    try:
        libc = ctypes.CDLL("libc.so.6")
        libc.prctl(PR_SET_PDEATHSIG, signal.SIGKILL)
    except Exception:
        pass


def _find_binary() -> str:
    env_bin = os.environ.get("MASHBOX_LOOPER_BIN", "").strip()
    here = Path(__file__).resolve().parent
    candidates = [
        env_bin,
        str(here / "mashbox-looper"),
        str(here.parent.parent / "target" / "release" / "mashbox-looper"),
        str(Path.home() / ".local" / "bin" / "mashbox-looper"),
        shutil.which("mashbox-looper") or "",
    ]
    for cand in candidates:
        if cand and os.path.isfile(cand) and os.access(cand, os.X_OK):
            return cand
    raise RuntimeError(
        "mashbox-looper binary not found; set MASHBOX_LOOPER_BIN or add mashbox-looper to PATH"
    )


def _resolve_project_path() -> str:
    raw = os.environ.get("MASHBOX_LOOPER_PROJECT", "").strip()
    if raw:
        p = Path(os.path.expanduser(raw))
    else:
        p = Path.home() / DEFAULT_PROJECT_REL
    p.parent.mkdir(parents=True, exist_ok=True)
    return str(p)


class DaemonOpError(RuntimeError):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"[{code}] {message}")
        self.code = code
        self.message = message


class LooperDaemon:
    """Resident `mashbox-looper serve --project <path>` subprocess with auto-restart."""

    def __init__(self) -> None:
        self.project_path = _resolve_project_path()
        self.proc: subprocess.Popen[str] | None = None
        self.req_id = 0
        self._bin_path: str | None = None
        self._bin_sig: tuple[int, int, int] | None = None
        self._proxy_running = False

    def alive(self) -> bool:
        return self.proc is not None and self.proc.poll() is None

    @staticmethod
    def _stat_sig(path: str) -> tuple[int, int, int] | None:
        try:
            st = os.stat(path)
            return (st.st_dev, st.st_ino, st.st_mtime_ns)
        except OSError:
            return None

    def _binary_changed_on_disk(self) -> bool:
        if not self._bin_path or self._bin_sig is None:
            return False
        cur = self._stat_sig(self._bin_path)
        return cur is not None and cur != self._bin_sig

    def _start(self) -> None:
        self.close()
        bin_path = _find_binary()
        self._bin_path = bin_path
        self._bin_sig = self._stat_sig(bin_path)
        self._proxy_running = False
        cmd = [bin_path, "serve", "--project", self.project_path]
        self.proc = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            bufsize=1,
            preexec_fn=_set_pdeathsig,
        )

    def _ensure_started(self) -> None:
        if not self.alive():
            self._start()
        elif not self._proxy_running and self._binary_changed_on_disk():
            # Gracefully recycle idle daemon when binary was atomically updated on disk
            self._start()

    def close(self) -> None:
        proc = self.proc
        self.proc = None
        if proc is None:
            return
        try:
            if proc.stdin and not proc.stdin.closed:
                proc.stdin.close()
        except Exception:
            pass
        try:
            proc.wait(timeout=2.0)
        except subprocess.TimeoutExpired:
            try:
                proc.terminate()
                proc.wait(timeout=1.5)
            except Exception:
                try:
                    proc.kill()
                    proc.wait(timeout=1.0)
                except Exception:
                    pass
        except Exception:
            pass
        for stream in (proc.stdout, proc.stderr):
            try:
                if stream and not stream.closed:
                    stream.close()
            except Exception:
                pass

    def _drain_stderr(self) -> str:
        if self.proc is None or self.proc.stderr is None:
            return ""
        try:
            self.proc.wait(timeout=0.5)
        except Exception:
            pass
        try:
            return self.proc.stderr.read(4096).strip()
        except Exception:
            return ""

    def call(self, op: str, params: dict[str, Any] | None = None) -> Any:
        last_err: Exception | None = None
        for attempt in range(2):
            self._ensure_started()
            assert self.proc is not None and self.proc.stdin is not None and self.proc.stdout is not None
            self.req_id += 1
            req: dict[str, Any] = {"id": self.req_id, "op": op, "params": params or {}}
            try:
                self.proc.stdin.write(json.dumps(req, separators=(",", ":")) + "\n")
                self.proc.stdin.flush()
                line = self.proc.stdout.readline()
            except BrokenPipeError as exc:
                tail = self._drain_stderr()
                self.close()
                last_err = RuntimeError(f"daemon exited unexpectedly: {tail or exc}")
                if attempt == 0:
                    continue
                raise last_err from exc
            if not line:
                tail = self._drain_stderr()
                rc = self.proc.poll() if self.proc else None
                self.close()
                last_err = RuntimeError(f"daemon closed (exit={rc}): {tail or 'no output'}")
                if attempt == 0:
                    continue
                raise last_err
            resp = json.loads(line)
            if not resp.get("ok"):
                err = resp.get("error")
                if isinstance(err, dict):
                    code = str(err.get("code") or "error")
                    msg = str(err.get("message") or json.dumps(err))
                else:
                    code = "error"
                    msg = str(err or "unknown daemon error")
                raise DaemonOpError(code, msg)
            result = resp.get("result")
            if op == "proxy_start" and isinstance(result, dict):
                self._proxy_running = bool(result.get("running"))
            elif op == "proxy_stop":
                self._proxy_running = False
            elif op == "proxy_status" and isinstance(result, dict) and "running" in result:
                self._proxy_running = bool(result.get("running"))
            return result
        raise last_err or RuntimeError("daemon call failed")


def _handle_tool(daemon: LooperDaemon, name: str, args: dict[str, Any]) -> str:
    if name == "ml_proxy":
        action = args.get("action")
        if not isinstance(action, str) or action not in PROXY_ACTION_MAP:
            raise ValueError(f"ml_proxy requires action in {sorted(PROXY_ACTION_MAP)}")
        op = PROXY_ACTION_MAP[action]
        params = {k: v for k, v in args.items() if k != "action" and v is not None}
        res = daemon.call(op, params)
        return json.dumps(res, indent=2)

    if name == "ml_history":
        params = {k: v for k, v in args.items() if v is not None}
        res = daemon.call("history", params)
        return json.dumps(res, indent=2)

    if name == "ml_inspect":
        if "id" not in args or not isinstance(args["id"], int):
            raise ValueError("ml_inspect requires integer `id`")
        params = {k: v for k, v in args.items() if v is not None}
        res = daemon.call("inspect", params)
        return json.dumps(res, indent=2)

    if name == "ml_replay":
        params = {k: v for k, v in args.items() if v is not None}
        if not any(
            k in params
            for k in ("id", "url", "raw", "raw_http1", "raw_request", "request", "steps", "flow")
        ):
            raise ValueError(
                'ml_replay requires one of `url`, `id`, `raw`/`raw_http1`, `steps`, or `flow`. '
                'Simplest call: {"url":"https://api.example.com/v1/me","method":"GET","record":true}'
            )
        res = daemon.call("replay", params)
        return json.dumps(res, indent=2)

    if name == "ml_diff":
        params = {k: v for k, v in args.items() if v is not None}
        has_pair = "id_a" in params and "id_b" in params
        has_matrix = "id" in params and isinstance(params.get("profiles"), list) and len(params["profiles"]) > 0
        if not (has_pair or has_matrix):
            raise ValueError("ml_diff requires either (`id_a` and `id_b`) or (`id` and non-empty `profiles`)")
        res = daemon.call("diff", params)
        return json.dumps(res, indent=2)

    if name == "ml_analyze":
        action = args.get("action")
        if action not in ("tree", "explore", "expand", "passive", "sitemap", "js_endpoints", "openapi", "trace"):
            raise ValueError(
                "ml_analyze requires action in ('tree', 'expand', 'passive', 'sitemap', 'js_endpoints', 'openapi', 'trace')"
            )
        params = {k: v for k, v in args.items() if v is not None}
        res = daemon.call("analyze", params)
        return json.dumps(res, indent=2)

    if name == "ml_project":
        action = args.get("action")
        if not isinstance(action, str) or not action.strip():
            raise ValueError("ml_project requires string `action`")
        params = {k: v for k, v in args.items() if v is not None}
        res = daemon.call("project", params)
        return json.dumps(res, indent=2)

    raise KeyError(
        f"unknown tool `{name}`; available tools: " + ", ".join(t["name"] for t in TOOLS)
    )


def _write_msg(obj: dict[str, Any]) -> None:
    sys.stdout.write(json.dumps(obj, separators=(",", ":")) + "\n")
    sys.stdout.flush()


def _rpc_error(msg_id: Any, code: int, message: str, data: Any = None) -> dict[str, Any]:
    err: dict[str, Any] = {"code": code, "message": message}
    if data is not None:
        err["data"] = data
    return {"jsonrpc": "2.0", "id": msg_id, "error": err}


def _wrap_modern(result: dict[str, Any], modern: bool) -> dict[str, Any]:
    if not modern:
        return result
    wrapped = {
        "resultType": "complete",
        "_meta": {SERVER_INFO_KEY: {"name": SERVER_NAME, "version": SERVER_VERSION}},
    }
    wrapped.update(result)
    return wrapped


def main() -> int:
    daemon = LooperDaemon()
    atexit.register(daemon.close)

    def _on_signal(_signum: int, _frame: Any) -> None:
        daemon.close()
        raise SystemExit(0)

    for sig in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
        try:
            signal.signal(sig, _on_signal)
        except Exception:
            pass

    try:
        for raw_line in sys.stdin:
            line = raw_line.strip()
            if not line:
                continue
            try:
                req = json.loads(line)
            except json.JSONDecodeError as exc:
                _write_msg(_rpc_error(None, -32700, f"parse error: {exc}"))
                continue
            if not isinstance(req, dict):
                _write_msg(_rpc_error(None, -32600, "request must be a JSON object"))
                continue

            msg_id = req.get("id")
            method = req.get("method")
            params = req.get("params") if isinstance(req.get("params"), dict) else {}

            if msg_id is None:
                continue

            if not isinstance(method, str):
                _write_msg(_rpc_error(msg_id, -32600, "invalid request: missing method"))
                continue

            meta = params.get("_meta") if isinstance(params.get("_meta"), dict) else None
            modern = False
            if meta is not None and VERSION_KEY in meta:
                requested = meta.get(VERSION_KEY)
                if requested not in ALL_PROTOCOLS:
                    _write_msg(
                        _rpc_error(
                            msg_id,
                            -32022,
                            "Unsupported protocol version",
                            {"supported": list(ALL_PROTOCOLS), "requested": requested},
                        )
                    )
                    continue
                if requested == MODERN_PROTOCOL and CAPABILITIES_KEY not in meta:
                    _write_msg(_rpc_error(msg_id, -32602, f"Invalid params: _meta needs {CAPABILITIES_KEY}"))
                    continue
                modern = requested == MODERN_PROTOCOL

            if method == "initialize":
                req_ver = params.get("protocolVersion")
                proto = req_ver if req_ver in ALL_PROTOCOLS else LEGACY_PROTOCOLS[0]
                _write_msg({
                    "jsonrpc": "2.0",
                    "id": msg_id,
                    "result": _wrap_modern(
                        {
                            "protocolVersion": proto,
                            "capabilities": {"tools": {"listChanged": False}},
                            "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
                            "instructions": INSTRUCTIONS,
                        },
                        modern,
                    ),
                })
                continue

            if method == "server/discover":
                res: dict[str, Any] = {
                    "resultType": "complete",
                    "supportedVersions": list(ALL_PROTOCOLS),
                    "capabilities": {"tools": {"listChanged": False}},
                    "instructions": INSTRUCTIONS,
                    "ttlMs": 3600000,
                    "cacheScope": "public",
                }
                _write_msg({"jsonrpc": "2.0", "id": msg_id, "result": res})
                continue

            if method == "ping":
                _write_msg({"jsonrpc": "2.0", "id": msg_id, "result": _wrap_modern({}, modern)})
                continue

            if method == "tools/list":
                _write_msg({"jsonrpc": "2.0", "id": msg_id, "result": _wrap_modern({"tools": TOOLS}, modern)})
                continue

            if method == "resources/list":
                _write_msg({"jsonrpc": "2.0", "id": msg_id, "result": _wrap_modern({"resources": []}, modern)})
                continue

            if method == "prompts/list":
                _write_msg({"jsonrpc": "2.0", "id": msg_id, "result": _wrap_modern({"prompts": []}, modern)})
                continue

            if method == "tools/call":
                tname = params.get("name")
                if not isinstance(tname, str):
                    _write_msg(_rpc_error(msg_id, -32602, "tools/call requires params.name"))
                    continue
                targs = params.get("arguments")
                if targs is None:
                    targs = {}
                if not isinstance(targs, dict):
                    _write_msg(_rpc_error(msg_id, -32602, "tools/call arguments must be an object"))
                    continue
                try:
                    text = _handle_tool(daemon, tname, targs)
                    _write_msg({
                        "jsonrpc": "2.0",
                        "id": msg_id,
                        "result": _wrap_modern(
                            {"content": [{"type": "text", "text": text}], "isError": False},
                            modern,
                        ),
                    })
                except KeyError as exc:
                    _write_msg(_rpc_error(msg_id, -32602, str(exc)))
                except Exception as exc:
                    _write_msg({
                        "jsonrpc": "2.0",
                        "id": msg_id,
                        "result": _wrap_modern(
                            {"content": [{"type": "text", "text": f"error: {exc}"}], "isError": True},
                            modern,
                        ),
                    })
                continue

            _write_msg(_rpc_error(msg_id, -32601, f"method not found: {method}"))
    finally:
        daemon.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
