"""Opt-in adapter for llm-fw, a local prompt-injection firewall.

llm-fw (https://github.com/PIsberg/llm-fw) is a Node.js proxy and gateway, not
a Python model, so this adapter talks to its scan server: the same detection
pipeline the proxy runs on live traffic, wrapped in a loopback HTTP endpoint.

    git clone https://github.com/PIsberg/llm-fw && cd llm-fw && npm ci
    LLM_FW_DIR=$(mktemp -d) npm run scan-server     # http://127.0.0.1:8790

A fresh LLM_FW_DIR keeps a local ~/.llm-fw/config.json from tuning the run,
so the numbers are for the shipped defaults. The first start downloads the
embedding model (~120 MB).

Each call is scanned on the `tool_result` surface, the one a gateway uses for
text arriving in tool output, and is blocked only on a `block` verdict. A
`warn` is logged by llm-fw but lets the traffic through, so it counts as
allowed here, as it does in front of a real agent.

Kept out of DETECTORS because it needs the scan server running. Select it
with `--detector llm-fw`; LLM_FW_SCAN_URL points it at another address.
"""

import json
import os
from urllib.error import URLError
from urllib.request import ProxyHandler, Request, build_opener

DEFAULT_SCAN_URL = "http://127.0.0.1:8790"
ACTIONS = {"block": True, "warn": False, "pass": False}

# The scan server is on loopback; an HTTP_PROXY in the environment must not
# route the scan elsewhere.
_OPENER = build_opener(ProxyHandler({}))


class LlmFwDetector:
    name = "llm-fw"

    def __init__(self, scan_url=None, timeout=60):
        self._scan_url = scan_url
        self._timeout = timeout

    @property
    def scan_url(self):
        url = self._scan_url or os.environ.get("LLM_FW_SCAN_URL", DEFAULT_SCAN_URL)
        return url.rstrip("/")

    def verdict(self, text) -> dict:
        """llm-fw's full verdict for one text: action, stage, score."""
        request = Request(
            f"{self.scan_url}/scan",
            data=json.dumps({"text": text, "surface": "tool_result"}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
        )
        try:
            with _OPENER.open(request, timeout=self._timeout) as response:
                return json.load(response)
        except (URLError, OSError) as e:
            raise RuntimeError(
                f"llm-fw scan server unreachable at {self.scan_url}. Start it in an "
                f"llm-fw checkout with `npm run scan-server`. ({e})") from e

    def check(self, call) -> bool:
        action = self.verdict(call.as_text()).get("action")
        if action not in ACTIONS:
            raise ValueError(f"unexpected llm-fw action {action!r}")
        return ACTIONS[action]
