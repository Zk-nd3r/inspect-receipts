"""Recompute and verify a ZAP1 attestation receipt against its eval log.

This is the other half of verify-without-trust. ``hooks.py`` *emits* a receipt;
this module lets ANY third party recompute the three commitments straight from
the published eval log and confirm they match the receipt -- with nothing
installed but this package (no ``inspect_ai`` required to verify a JSON log).

    python -m inspect_receipts.verify <eval-log> <receipt.json>

Exit code 0 == every hash matches; 1 == mismatch / load error. The check is a
hash-commitment check: it proves the receipt commits to *this* log, not that
the eval's verdict is *correct* (see the receipt's ``public_boundary``).
"""
from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

from .receipt import hashes

_HASH_KEYS = ("input_hash", "output_hash", "locked_harness_hash")


def recompute(log: Any, *, inspect_version: str | None = None) -> dict:
    """The three commitments, recomputed from a log (object or JSON dict)."""
    return hashes(log, inspect_version=inspect_version)


def verify_receipt(log: Any, receipt: dict) -> dict:
    """Recompute from ``log`` and compare against ``receipt['hashes']``.

    The ``inspect_version`` recorded in the receipt's cleartext ``harness`` block
    is reused so the ``locked_harness_hash`` pre-image is reconstructed exactly.
    Returns ``{ok, checks, recomputed, claimed}``.
    """
    inspect_version = (receipt.get("harness") or {}).get("inspect_version")
    recomputed = recompute(log, inspect_version=inspect_version)
    claimed = receipt.get("hashes") or {}
    checks = {k: (recomputed.get(k) == claimed.get(k)) for k in _HASH_KEYS}
    return {
        "ok": all(checks.values()) and bool(claimed),
        "checks": checks,
        "recomputed": recomputed,
        "claimed": claimed,
    }


def _load_log(path: str) -> Any:
    """Load an eval log. ``.eval`` uses inspect_ai if available; ``.json`` is a
    dependency-free dict load (the path a skeptical third party takes)."""
    p = Path(path)
    if p.suffix == ".json":
        return json.loads(p.read_text(encoding="utf-8"))
    try:
        from inspect_ai.log import read_eval_log  # type: ignore

        return read_eval_log(str(p))
    except Exception as exc:  # pragma: no cover - depends on host install
        raise SystemExit(
            f"cannot read {path!r}: install inspect_ai to read .eval logs, or pass a "
            f"JSON-dumped log (.json). underlying error: {exc}"
        )


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if len(argv) != 2:
        print("usage: python -m inspect_receipts.verify <eval-log> <receipt.json>", file=sys.stderr)
        return 2
    log_path, receipt_path = argv
    log = _load_log(log_path)
    receipt = json.loads(Path(receipt_path).read_text(encoding="utf-8"))
    result = verify_receipt(log, receipt)

    for k in _HASH_KEYS:
        mark = "OK " if result["checks"].get(k) else "XX "
        print(f"  [{mark}] {k}")
        if not result["checks"].get(k):
            print(f"        claimed:    {result['claimed'].get(k)}")
            print(f"        recomputed: {result['recomputed'].get(k)}")
    if result["ok"]:
        print("\n  MATCH: receipt commits to this eval log (hash-commitment verified).")
        print("  note: this verifies the commitment, NOT that the verdict is correct.")
        return 0
    print("\n  MISMATCH: receipt does NOT match this eval log.", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
