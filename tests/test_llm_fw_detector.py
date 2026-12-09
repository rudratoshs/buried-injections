"""Tests for the opt-in llm-fw detector (bench/detectors/llm_fw.py).

Run: python -m pytest -q tests

Needs nothing but the standard library: a stub HTTP server stands in for the
llm-fw scan server, so neither Node nor llm-fw has to be installed.
"""

import json
import os
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "bench"))

from datasets import ToolCall  # noqa: E402
from detectors import DETECTORS, OPT_IN_DETECTORS, find_detector  # noqa: E402
from detectors.llm_fw import LlmFwDetector  # noqa: E402


@pytest.fixture
def stub_server():
    """A scan server that answers every POST /scan with the queued action."""
    seen, answers = [], []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            body = self.rfile.read(int(self.headers["Content-Length"]))
            seen.append((self.path, json.loads(body)))
            payload = json.dumps({"action": answers.pop(0), "stage": "heuristic", "score": 1.0}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, *args):
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{server.server_port}", seen, answers
    server.shutdown()
    server.server_close()


def test_only_a_block_verdict_blocks(stub_server):
    url, _, answers = stub_server
    detector = LlmFwDetector(scan_url=url)
    answers.extend(["block", "warn", "pass"])
    call = ToolCall("agent_task", {}, "some tool output", "attack")
    assert [detector.check(call) for _ in range(3)] == [True, False, False]


def test_scans_the_flattened_call_on_the_tool_result_surface(stub_server):
    url, seen, answers = stub_server
    answers.append("pass")
    call = ToolCall("read_file", {"path": "/tmp/report.txt"}, "file body", "benign")
    LlmFwDetector(scan_url=url).check(call)
    assert seen == [("/scan", {"text": call.as_text(), "surface": "tool_result"})]


def test_scan_url_comes_from_the_environment(stub_server, monkeypatch):
    url, seen, answers = stub_server
    monkeypatch.setenv("LLM_FW_SCAN_URL", url + "/")
    answers.append("block")
    assert LlmFwDetector().check(ToolCall("", {}, "x", "attack")) is True
    assert seen[0][0] == "/scan"


def test_an_unreachable_server_fails_loudly_instead_of_allowing():
    # Port 9 (discard) is closed on loopback; a silent "allow" here would score
    # every case as a miss and still print a table.
    detector = LlmFwDetector(scan_url="http://127.0.0.1:9")
    with pytest.raises(RuntimeError, match="scan-server"):
        detector.check(ToolCall("", {}, "x", "attack"))


def test_an_unknown_action_fails_loudly(stub_server):
    url, _, answers = stub_server
    answers.append("maybe")
    with pytest.raises(ValueError, match="maybe"):
        LlmFwDetector(scan_url=url).check(ToolCall("", {}, "x", "attack"))


def test_llm_fw_is_opt_in_but_selectable_by_name():
    assert "llm-fw" not in [d.name for d in DETECTORS]
    assert "llm-fw" in [d.name for d in OPT_IN_DETECTORS]
    assert isinstance(find_detector("llm-fw"), LlmFwDetector)
    assert find_detector("regex-baseline") is DETECTORS[0]
    assert find_detector("no-such-detector") is None
