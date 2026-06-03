"""Inspect AI hook: emit a ZAP1 attestation receipt when each eval task ends.

Registered via the ``inspect_ai`` entry-point group (see pyproject.toml ->
_registry.py). Receipt emission NEVER breaks an eval: any failure is logged and
swallowed. Default behavior is LOCAL-ONLY (write a JSON receipt next to the run);
network anchoring is opt-in and off by default (see anchor.py).
"""
from __future__ import annotations

import json
import logging
import os
from pathlib import Path

from inspect_ai.hooks import Hooks, TaskEnd, hooks

from .anchor import maybe_anchor
from .receipt import build_receipt

_log = logging.getLogger("inspect_receipts")


def _inspect_version() -> str | None:
    try:
        import inspect_ai

        return getattr(inspect_ai, "__version__", None)
    except Exception:
        return None


def _truthy(name: str, default: str) -> bool:
    return os.environ.get(name, default).strip().lower() not in ("0", "false", "no", "off", "")


@hooks(name="zap1_receipts", description="Emit ZAP1 verifiable attestation receipts from eval results")
class ZAP1ReceiptHooks(Hooks):
    def enabled(self) -> bool:
        # On by default; opt out with INSPECT_RECEIPTS=0.
        return _truthy("INSPECT_RECEIPTS", "1")

    async def on_task_end(self, data: TaskEnd) -> None:
        try:
            # TaskEnd carries the completed EvalLog; tolerate naming drift.
            log = getattr(data, "log", None) or getattr(data, "eval_log", None) or data
            receipt = build_receipt(
                log,
                issuer=os.environ.get("ZAP1_RECEIPT_ISSUER", "inspect-receipts"),
                inspect_version=_inspect_version(),
            )
            out_dir = Path(os.environ.get("ZAP1_RECEIPT_DIR", "./zap1-receipts"))
            out_dir.mkdir(parents=True, exist_ok=True)
            task_id = receipt.get("subject", {}).get("task_id") or "eval"
            path = out_dir / f"receipt-{task_id}.json"
            path.write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n", encoding="utf-8")
            _log.info("ZAP1 receipt written: %s", path)
            if maybe_anchor(receipt):
                _log.info("ZAP1 receipt anchored for task_id=%s", task_id)
        except Exception as exc:  # never break an eval over receipt emission
            _log.warning("ZAP1 receipt emission skipped: %s", exc)
