"""Optional, OFF-by-default ZAP1 anchor sender.

Posture (deliberate): receipts are local-only unless an operator explicitly
opts in. This module performs a network write ONLY when ALL of:
  - ZAP1_RECEIPTS_ANCHOR is truthy, AND
  - ZAP1_ENDPOINT is set, AND
  - ZAP1_API_KEY is set.
It transmits only the bounded receipt (hashes, metrics, identifiers), never
prompts, completions, transcripts, or secrets. Verify receipts locally before
enabling anchoring.
"""
from __future__ import annotations

import json
import os
import urllib.request


def _truthy(name: str) -> bool:
    return os.environ.get(name, "0").strip().lower() in ("1", "true", "yes", "on")


def maybe_anchor(receipt: dict, *, timeout: float = 10.0) -> bool:
    """POST the receipt to a ZAP1 endpoint iff explicitly enabled. Returns sent?."""
    if not _truthy("ZAP1_RECEIPTS_ANCHOR"):
        return False  # default: local-only, no network
    endpoint = os.environ.get("ZAP1_ENDPOINT")
    api_key = os.environ.get("ZAP1_API_KEY")
    if not endpoint or not api_key:
        return False
    body = json.dumps({"receipt": receipt}, sort_keys=True).encode("utf-8")
    req = urllib.request.Request(
        endpoint.rstrip("/") + "/attest",
        data=body,
        headers={"content-type": "application/json", "authorization": f"Bearer {api_key}"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 (operator-controlled endpoint)
        return 200 <= getattr(resp, "status", 0) < 300
