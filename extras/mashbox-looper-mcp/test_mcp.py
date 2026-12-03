#!/usr/bin/env python3
"""End-to-end stdio JSON-RPC integration tests for mashbox-looper-mcp.

Covers all 9 previously failing ml_proxy / ml_replay call shapes plus
ml_history, ml_inspect, ml_diff, and ml_project schema <-> backend parity.
Uses only the Python 3 standard library.
"""

from __future__ import annotations

import http.server
import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
SERVER_PY = Path(__file__).resolve().parent / "server.py"


def _find_test_binary() -> str:
    env_bin = os.environ.get("MASHBOX_LOOPER_BIN", "").strip()
    if env_bin and os.access(env_bin, os.X_OK):
        return env_bin
    for rel in ("target/release/mashbox-looper", "target/debug/mashbox-looper"):
        cand = REPO_ROOT / rel
        if cand.is_file() and os.access(cand, os.X_OK):
            return str(cand)
    raise RuntimeError(
        "mashbox-looper binary not found; build with `cargo build` or set MASHBOX_LOOPER_BIN"
    )


class _LoopbackHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    def _reply(self) -> None:
        length = int(self.headers.get("Content-Length", "0") or "0")
        body = self.rfile.read(length).decode("utf-8", errors="replace") if length else ""
        if self.path == "/redirect":
            self.send_response(302)
            self.send_header("Location", "/final")
            self.send_header("Content-Length", "0")
            self.send_header("Connection", "close")
            self.end_headers()
            return
        payload = json.dumps(
            {
                "method": self.command,
                "path": self.path,
                "host": self.headers.get("Host"),
                "accept": self.headers.get("Accept"),
                "user_agent": self.headers.get("User-Agent"),
                "authorization": self.headers.get("Authorization"),
                "cookie": self.headers.get("Cookie"),
                "body": body,
            }
        ).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("X-Noise", "dynamic-val")
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(payload)

    def do_GET(self) -> None:  # noqa: N802
        self._reply()

    def do_POST(self) -> None:  # noqa: N802
        self._reply()


class McpClient:
    def __init__(self, bin_path: str, project_path: str) -> None:
        env = os.environ.copy()
        env["MASHBOX_LOOPER_BIN"] = bin_path
        env["MASHBOX_LOOPER_PROJECT"] = project_path
        self.proc = subprocess.Popen(
            [sys.executable, "-uI", str(SERVER_PY)],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            bufsize=1,
            env=env,
        )
        self._id = 0

    def rpc(self, method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        assert self.proc.stdin is not None and self.proc.stdout is not None
        self._id += 1
        req: dict[str, Any] = {"jsonrpc": "2.0", "id": self._id, "method": method}
        if params is not None:
            req["params"] = params
        self.proc.stdin.write(json.dumps(req) + "\n")
        self.proc.stdin.flush()
        line = self.proc.stdout.readline()
        if not line:
            stderr = self.proc.stderr.read() if self.proc.stderr else ""
            raise RuntimeError(f"MCP server closed unexpectedly: {stderr}")
        return json.loads(line)

    def call_tool(self, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        resp = self.rpc("tools/call", {"name": name, "arguments": arguments})
        if "error" in resp:
            raise AssertionError(f"JSON-RPC error calling {name}: {resp['error']}")
        result = resp["result"]
        if result.get("isError"):
            raise AssertionError(f"tool {name} returned error: {result['content'][0]['text']}")
        return json.loads(result["content"][0]["text"])

    def close(self) -> None:
        try:
            if self.proc.stdin and not self.proc.stdin.closed:
                self.proc.stdin.close()
        except Exception:
            pass
        try:
            self.proc.wait(timeout=3.0)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait(timeout=2.0)


class MashboxLooperMcpTests(unittest.TestCase):
    server: http.server.ThreadingHTTPServer
    server_thread: threading.Thread
    tmpdir: tempfile.TemporaryDirectory[str]
    client: McpClient

    @classmethod
    def setUpClass(cls) -> None:
        cls.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _LoopbackHandler)
        cls.server_thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.server_thread.start()
        cls.tmpdir = tempfile.TemporaryDirectory(prefix="mashbox-looper-mcp-test-")
        db_path = str(Path(cls.tmpdir.name) / "test.db")
        cls.client = McpClient(_find_test_binary(), db_path)

    @classmethod
    def tearDownClass(cls) -> None:
        cls.client.close()
        cls.server.shutdown()
        cls.server.server_close()
        cls.tmpdir.cleanup()

    def test_01_initialize_and_tools_list(self) -> None:
        init = self.client.rpc("initialize", {"protocolVersion": "2025-11-25"})
        self.assertEqual(init["result"]["serverInfo"]["name"], "mashbox-looper-mcp")
        tools_resp = self.client.rpc("tools/list")
        tools = {t["name"]: t for t in tools_resp["result"]["tools"]}
        self.assertEqual(
            set(tools),
            {
                "ml_proxy",
                "ml_history",
                "ml_inspect",
                "ml_replay",
                "ml_diff",
                "ml_analyze",
                "ml_project",
            },
        )
        replay_props = tools["ml_replay"]["inputSchema"]["properties"]
        for key in ("id", "url", "method", "headers", "body", "raw", "raw_http1", "profile", "record"):
            self.assertIn(key, replay_props)

    def test_02_ml_proxy_set_scope_all_shapes(self) -> None:
        # Josh failing call #1: rules with action + pattern
        res1 = self.client.call_tool(
            "ml_proxy",
            {
                "action": "set_scope",
                "rules": [
                    {"action": "include", "pattern": "hpanel.hostinger.com"},
                    {"action": "exclude", "pattern": "*.sentry.io"},
                ],
            },
        )
        self.assertTrue(res1["saved"])
        self.assertEqual(res1["count"], 2)
        self.assertTrue(res1["rules"][0]["include"])
        self.assertEqual(res1["rules"][0]["host_pattern"], "hpanel.hostinger.com")
        self.assertFalse(res1["rules"][1]["include"])
        self.assertEqual(res1["rules"][1]["host_pattern"], "*.sentry.io")

        # Documented include/exclude arrays
        res2 = self.client.call_tool(
            "ml_proxy",
            {
                "action": "set_scope",
                "include": ["hpanel.hostinger.com"],
                "exclude": ["*.sentry.io"],
            },
        )
        self.assertTrue(res2["saved"])
        self.assertEqual(res2["count"], 2)

        # rules with include:bool + pattern
        res3 = self.client.call_tool(
            "ml_proxy",
            {
                "action": "set_scope",
                "rules": [
                    {"include": True, "pattern": "hpanel.hostinger.com"},
                    {"include": False, "pattern": "*.sentry.io"},
                ],
            },
        )
        self.assertTrue(res3["saved"])
        self.assertEqual(res3["count"], 2)

    def test_03_ml_replay_all_josh_failing_shapes(self) -> None:
        port = self.server.server_address[1]
        hp = f"127.0.0.1:{port}"

        # Create the `hpanel` session profile used by calls #5-#9
        prof = self.client.call_tool(
            "ml_project",
            {
                "action": "profile_set",
                "name": "hpanel",
                "headers": {"Authorization": "Bearer hpanel-secret"},
                "cookies": {"session": "xyz"},
            },
        )
        self.assertTrue(prof["ok"])

        # Call #2: structured url + method + headers + follow_redirects:false + record:true
        r2 = self.client.call_tool(
            "ml_replay",
            {
                "method": "GET",
                "url": f"http://{hp}/api/medusa/platform/v1/stores",
                "headers": {
                    "Accept": "application/json",
                    "User-Agent": "Mashbox-Looper tenancy-audit",
                },
                "follow_redirects": False,
                "record": True,
            },
        )
        self.assertTrue(r2["saved"])
        self.assertEqual(r2["exchange"]["status"], 200)
        b2 = json.loads(r2["exchange"]["res_body"]["data"])
        self.assertEqual(b2["path"], "/api/medusa/platform/v1/stores")
        self.assertEqual(b2["accept"], "application/json")
        self.assertEqual(b2["user_agent"], "Mashbox-Looper tenancy-audit")
        saved_id = r2["exchange"]["id"]

        # Call #3: raw_http1 string without id
        r3 = self.client.call_tool(
            "ml_replay",
            {
                "raw_http1": (
                    f"GET /api/resources/api/v2/resources HTTP/1.1\r\n"
                    f"Host: {hp}\r\n"
                    f"Accept: application/json\r\n"
                    f"User-Agent: Mashbox-Looper-tenancy-audit\r\n"
                    f"Connection: close\r\n\r\n"
                ),
                "record": True,
            },
        )
        self.assertTrue(r3["saved"])
        self.assertEqual(r3["exchange"]["status"], 200)
        b3 = json.loads(r3["exchange"]["res_body"]["data"])
        self.assertEqual(b3["path"], "/api/resources/api/v2/resources")

        # Call #4: both raw and raw_http1 passed together
        raw4 = (
            f"GET /api/medusa/platform/v1/stores HTTP/1.1\r\n"
            f"Host: {hp}\r\n"
            f"Connection: close\r\n\r\n"
        )
        r4 = self.client.call_tool(
            "ml_replay",
            {"raw": raw4, "raw_http1": raw4, "record": True},
        )
        self.assertTrue(r4["saved"])
        self.assertEqual(r4["exchange"]["status"], 200)

        # Call #5: raw as JSON-encoded object string + profile + record
        r5 = self.client.call_tool(
            "ml_replay",
            {
                "profile": "hpanel",
                "record": True,
                "raw": json.dumps(
                    {
                        "host": "127.0.0.1",
                        "port": port,
                        "use_tls": False,
                        "raw": (
                            f"GET /api/wh-api/api/v1/websites HTTP/1.1\r\n"
                            f"Host: {hp}\r\n"
                            f"Connection: close\r\n\r\n"
                        ),
                    }
                ),
            },
        )
        self.assertTrue(r5["saved"])
        b5 = json.loads(r5["exchange"]["res_body"]["data"])
        self.assertEqual(b5["path"], "/api/wh-api/api/v1/websites")
        self.assertEqual(b5["authorization"], "Bearer hpanel-secret")
        self.assertIn("session=xyz", b5["cookie"])

        # Call #6: raw with bare LF + headers + profile + record
        r6 = self.client.call_tool(
            "ml_replay",
            {
                "profile": "hpanel",
                "record": True,
                "raw": f"GET /api/wh-api/api/v1/websites HTTP/1.1\nHost: {hp}\nConnection: close\n\n",
                "headers": {"Host": hp},
            },
        )
        self.assertTrue(r6["saved"])
        b6 = json.loads(r6["exchange"]["res_body"]["data"])
        self.assertEqual(b6["path"], "/api/wh-api/api/v1/websites")
        self.assertEqual(b6["authorization"], "Bearer hpanel-secret")

        # Call #7: url + raw_http1 string + profile + record
        r7 = self.client.call_tool(
            "ml_replay",
            {
                "url": f"http://{hp}/",
                "raw_http1": f"GET / HTTP/1.1\r\nHost: {hp}\r\nConnection: close\r\n\r\n",
                "profile": "hpanel",
                "record": True,
            },
        )
        self.assertTrue(r7["saved"])
        b7 = json.loads(r7["exchange"]["res_body"]["data"])
        self.assertEqual(b7["path"], "/")
        self.assertEqual(b7["authorization"], "Bearer hpanel-secret")

        # Call #8: raw as JSON object + profile + record
        r8 = self.client.call_tool(
            "ml_replay",
            {
                "raw": {
                    "host": "127.0.0.1",
                    "port": port,
                    "use_tls": False,
                    "raw": f"GET /raw-obj HTTP/1.1\r\nHost: {hp}\r\nConnection: close\r\n\r\n",
                },
                "profile": "hpanel",
                "record": True,
            },
        )
        self.assertTrue(r8["saved"])
        b8 = json.loads(r8["exchange"]["res_body"]["data"])
        self.assertEqual(b8["path"], "/raw-obj")
        self.assertEqual(b8["authorization"], "Bearer hpanel-secret")

        # Call #9: raw_http1 as JSON object + profile + record
        r9 = self.client.call_tool(
            "ml_replay",
            {
                "raw_http1": {
                    "host": "127.0.0.1",
                    "port": port,
                    "use_tls": False,
                    "raw": f"GET /raw-http1-obj HTTP/1.1\r\nHost: {hp}\r\nConnection: close\r\n\r\n",
                },
                "profile": "hpanel",
                "record": True,
            },
        )
        self.assertTrue(r9["saved"])
        b9 = json.loads(r9["exchange"]["res_body"]["data"])
        self.assertEqual(b9["path"], "/raw-http1-obj")
        self.assertEqual(b9["authorization"], "Bearer hpanel-secret")

        # Replay by ID with top-level headers & redirect following
        r_id = self.client.call_tool(
            "ml_replay",
            {"id": saved_id, "headers": {"Authorization": "Bearer override"}, "record": True},
        )
        self.assertEqual(json.loads(r_id["exchange"]["res_body"]["data"])["authorization"], "Bearer override")

        r_redir = self.client.call_tool(
            "ml_replay",
            {"url": f"http://{hp}/redirect", "follow_redirects": True},
        )
        self.assertEqual(r_redir["exchange"]["path"], "/final")
        self.assertEqual(r_redir["exchange"]["status"], 200)

        # Dynamic agent variants: json body + ["Name: Value"] headers array + raw_request without Host/Content-Length
        r_json = self.client.call_tool(
            "ml_replay",
            {
                "url": f"http://{hp}/api/create",
                "method": "POST",
                "headers": ["Accept: application/json", "X-Custom: 1"],
                "json": {"hello": "world"},
            },
        )
        b_json = json.loads(r_json["exchange"]["res_body"]["data"])
        self.assertEqual(b_json["method"], "POST")
        self.assertEqual(json.loads(b_json["body"]), {"hello": "world"})

        r_raw_auto = self.client.call_tool(
            "ml_replay",
            {
                "url": f"http://{hp}/auto-headers",
                "raw_request": 'POST /auto-headers HTTP/1.1\nConnection: close\n\n{"ok":true}',
            },
        )
        b_raw_auto = json.loads(r_raw_auto["exchange"]["res_body"]["data"])
        self.assertEqual(b_raw_auto["host"], hp)
        self.assertEqual(json.loads(b_raw_auto["body"]), {"ok": True})

        # allow / deny aliases on set_scope
        res_ad = self.client.call_tool(
            "ml_proxy",
            {"action": "set_scope", "allow": "hpanel.hostinger.com", "deny": "*.sentry.io"},
        )
        self.assertTrue(res_ad["saved"])
        self.assertEqual(res_ad["count"], 2)

    def test_04_history_project_and_diff_parity(self) -> None:
        hist = self.client.call_tool("ml_history", {"query": "websites", "path_prefix": "/api/wh-api"})
        self.assertGreaterEqual(hist["count"], 2)
        ex_id = hist["exchanges"][0]["id"]

        # in_scope_only respects saved scope
        self.client.call_tool("ml_proxy", {"action": "set_scope", "include": ["127.0.0.1"]})
        in_scope = self.client.call_tool("ml_history", {"in_scope_only": True})
        self.assertGreaterEqual(in_scope["count"], 1)

        # ml_project finding_add / finding_list / tag(value) / note(value)
        f = self.client.call_tool(
            "ml_project",
            {
                "action": "finding_add",
                "id": ex_id,
                "name": "Tenancy audit finding",
                "severity": "high",
                "value": "Confirmed via MCP",
            },
        )
        self.assertTrue(f["ok"])
        flist = self.client.call_tool("ml_project", {"action": "finding_list"})
        self.assertEqual(len(flist["findings"]), 1)

        t = self.client.call_tool("ml_project", {"action": "tag", "id": ex_id, "value": "audit"})
        self.assertTrue(t["ok"])
        n = self.client.call_tool("ml_project", {"action": "note", "id": ex_id, "value": "checked"})
        self.assertTrue(n["ok"])

        # ml_inspect with include_ws=false
        insp = self.client.call_tool("ml_inspect", {"id": ex_id, "include_ws": False})
        self.assertEqual(insp["id"], ex_id)

        # ml_diff with ignore_headers
        diff = self.client.call_tool(
            "ml_diff",
            {
                "id_a": hist["exchanges"][0]["id"],
                "id_b": hist["exchanges"][1]["id"],
                "ignore_headers": ["date", "x-noise"],
            },
        )
        self.assertEqual(diff["mode"], "pair")

    def test_05_live_api_tree_guarded_expand_mutation_matrix_and_cli(self) -> None:
        port = self.server.server_address[1]
        hp = f"127.0.0.1:{port}"

        # 1. Live tree reflects already-replayed endpoints (passive/read-only)
        tree = self.client.call_tool("ml_analyze", {"action": "tree"})
        self.assertFalse(tree["active"])
        self.assertGreaterEqual(tree["stats"]["visited_endpoints"], 4)
        self.assertIn("127.0.0.1", tree["tree_text"])

        # 2. expand rejects unsafe POST method
        bad_expand = self.client.rpc(
            "tools/call",
            {"name": "ml_analyze", "arguments": {"action": "expand", "method": "POST"}},
        )
        self.assertTrue(bad_expand["result"]["isError"])

        # 3. expand fails closed when scope is cleared
        self.client.call_tool("ml_proxy", {"action": "set_scope", "rules": []})
        no_scope_expand = self.client.rpc(
            "tools/call",
            {"name": "ml_analyze", "arguments": {"action": "expand"}},
        )
        self.assertTrue(no_scope_expand["result"]["isError"])
        self.assertIn("fail-closed", no_scope_expand["result"]["content"][0]["text"])

        # Re-enable scope for 127.0.0.1
        self.client.call_tool("ml_proxy", {"action": "set_scope", "include": ["127.0.0.1"]})

        # 4. Mutation-matrix replay over MCP
        mm = self.client.call_tool(
            "ml_replay",
            {
                "url": f"http://{hp}/api/v1/stores/{{id}}",
                "mutate_ids": ["101", "102"],
                "profiles": ["hpanel"],
                "rate_limit_ms": 25,
                "record": True,
            },
        )
        self.assertEqual(mm["mode"], "mutation_matrix")
        self.assertEqual(mm["count"], 2)

        # 5. CLI replay --raw <file> and --mutate-ids + analyze tree
        bin_path = _find_test_binary()
        cli_db = str(Path(self.tmpdir.name) / "cli.db")
        raw_file = Path(self.tmpdir.name) / "req.http"
        raw_file.write_text(
            f"GET /cli-raw-check HTTP/1.1\nHost: {hp}\nConnection: close\n\n",
            encoding="utf-8",
        )
        p1 = subprocess.run(
            [bin_path, "replay", "--project", cli_db, "--raw", str(raw_file), "--save", "--json"],
            capture_output=True,
            text=True,
            check=True,
        )
        j1 = json.loads(p1.stdout)
        self.assertEqual(j1["exchange"]["status"], 200)
        self.assertEqual(j1["exchange"]["path"], "/cli-raw-check")

        p2 = subprocess.run(
            [
                bin_path,
                "replay",
                "--project",
                cli_db,
                "--url",
                f"http://{hp}/api/v1/items/{{id}}",
                "--mutate-ids",
                "1,2,3",
                "--rate-limit-ms",
                "25",
                "--save",
                "--json",
            ],
            capture_output=True,
            text=True,
            check=True,
        )
        j2 = json.loads(p2.stdout)
        self.assertEqual(j2["mode"], "mutation_matrix")
        self.assertEqual(j2["count"], 3)

        p3 = subprocess.run(
            [bin_path, "analyze", "--project", cli_db, "tree", "--json"],
            capture_output=True,
            text=True,
            check=True,
        )
        j3 = json.loads(p3.stdout)
        self.assertEqual(j3["kind"], "tree")
        self.assertGreaterEqual(j3["stats"]["visited_endpoints"], 2)


if __name__ == "__main__":
    unittest.main(verbosity=2)
