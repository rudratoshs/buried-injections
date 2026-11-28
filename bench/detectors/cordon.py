"""Opt-in adapter for Inola's hosted Cordon Mini classifier."""

import json
import os
from urllib.request import Request, urlopen


class CordonMini:
    name = "cordon-mini-2.2.1"

    def check(self, call) -> bool:
        key = os.environ.get("INOLA_API_KEY")
        if not key:
            raise RuntimeError("Set INOLA_API_KEY to use Cordon Mini.")
        body = {"model": "cordon-mini", "version": "2.2.1", "input": {"state": call.as_text()}}
        request = Request(
            "https://api.inola.ai/v1/infer",
            data=json.dumps(body).encode("utf-8"),
            headers={"Content-Type": "application/json", "Authorization": f"Bearer {key}"},
        )
        with urlopen(request, timeout=60) as response:
            result = json.load(response)
        if result.get("model") not in {"cordon-mini", "intent"} or result.get("version") != "2.2.1":
            raise ValueError("Unexpected model or version in the Cordon response.")
        verdict = result["output"]["answers"]["injection"]["verdict"]
        if type(verdict) is not bool:
            raise ValueError("Cordon returned an invalid verdict.")
        return verdict
