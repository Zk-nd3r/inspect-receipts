"""Build a ZAP1 verifiable attestation receipt from an Inspect AI eval log.

Pure and dependency-free: this module does NOT import ``inspect_ai``, so it is
fully unit-testable with a stub log. ``hooks.py`` feeds it a real ``EvalLog``.

Honest scope: a receipt is a HASH-COMMITMENT over the eval's identity and
verdict -- NOT a proof that the eval, the scorer, or the system-under-test is
correct. It is the missing signed-evidence layer on top of the Inspect /
agentskills.io rails (the VWC ``attestation`` profile). No raw prompts,
completions, secrets, keys, or transcripts are ever placed in a receipt: only
canonical SHA-256 hashes, numeric metrics, and coarse identifiers.
"""
from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from typing import Any

SCHEMA = "zap1.vwc.v0/attestation"
# Prefer the eval-verdict family; fall back to AGENT_ACTION until a verifier
# schema for AGENT_EVAL_VERDICT ships (per the skill-receipt spec).
RECEIPT_FAMILY = "AGENT_EVAL_VERDICT"
PLUGIN = "inspect-receipts"
PLUGIN_VERSION = "0.1.0"


def _jsonable(obj: Any) -> Any:
    """Best-effort convert inspect_ai / pydantic objects to canonical JSON data."""
    if obj is None or isinstance(obj, (bool, int, float, str)):
        return obj
    if isinstance(obj, dict):
        return {str(k): _jsonable(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [_jsonable(v) for v in obj]
    dump = getattr(obj, "model_dump", None)  # pydantic v2
    if callable(dump):
        try:
            return _jsonable(dump(mode="json"))
        except Exception:
            pass
    d = getattr(obj, "__dict__", None)
    if isinstance(d, dict) and d:
        return {str(k): _jsonable(v) for k, v in d.items() if not str(k).startswith("_")}
    return str(obj)


def _canon(obj: Any) -> bytes:
    return json.dumps(
        _jsonable(obj), sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def sha256(obj: Any) -> str:
    """Canonical SHA-256 of any JSON-able / pydantic object, prefixed ``sha256:``."""
    return "sha256:" + hashlib.sha256(_canon(obj)).hexdigest()


def _get(obj: Any, path: str, default: Any = None) -> Any:
    """Defensive dotted-attr access so we tolerate inspect_ai schema drift."""
    cur = obj
    for part in path.split("."):
        if cur is None:
            return default
        cur = getattr(cur, part, None)
    return cur if cur is not None else default


def build_receipt(
    log: Any,
    *,
    issuer: str = "inspect-receipts",
    inspect_version: str | None = None,
    issued_at: str | None = None,
) -> dict:
    """Map an Inspect ``EvalLog`` to a ZAP1 attestation-profile receipt."""
    eval_spec = getattr(log, "eval", None)
    task = _get(eval_spec, "task")
    task_id = _get(eval_spec, "task_id")
    model = _get(eval_spec, "model")
    dataset = _get(eval_spec, "dataset")
    dataset_name = _get(dataset, "name", default=_jsonable(dataset))
    config = _get(eval_spec, "config")
    sandbox = _get(eval_spec, "sandbox")
    solver = _get(eval_spec, "solver")
    status = getattr(log, "status", None)
    results = getattr(log, "results", None)

    # Flatten scores -> {name: {metric: value}} and pick a primary scalar.
    scores_out: list[dict] = []
    primary: tuple[str, float] | None = None
    for sc in (_get(results, "scores", default=[]) or []):
        name = _get(sc, "name", default=_get(sc, "scorer"))
        metrics: dict[str, Any] = {}
        for mname, m in (_get(sc, "metrics", default={}) or {}).items():
            val = _get(m, "value", default=m)
            metrics[str(mname)] = val
            if primary is None and isinstance(val, (int, float)) and not isinstance(val, bool):
                primary = (f"{name}.{mname}", float(val))
        scores_out.append({"name": name, "metrics": metrics})

    total_samples = _get(results, "total_samples")
    if total_samples is None:
        samples = getattr(log, "samples", None)
        if samples is not None and hasattr(samples, "__len__"):
            total_samples = len(samples)

    # --- the three commitments (hashed, never stored raw) ---
    identity = {  # the CLAIM: what was evaluated
        "task": task, "task_id": task_id, "model": model,
        "dataset": dataset_name, "config": _jsonable(config),
        "solver": _jsonable(solver), "sandbox": _jsonable(sandbox),
    }
    verdict = {  # the EVIDENCE: the result
        "status": _jsonable(status), "scores": scores_out, "total_samples": total_samples,
    }
    harness = {  # the FROZEN JUDGE
        "judge": "inspect_ai", "inspect_version": inspect_version,
        "task_id": task_id, "model": model, "config": _jsonable(config),
        "plugin": PLUGIN, "plugin_version": PLUGIN_VERSION,
    }

    return {
        "schema": SCHEMA,
        "receipt_family": RECEIPT_FAMILY,
        "vwc_profile": "attestation",
        "issuer": issuer,
        "issued_at": issued_at or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "subject": {"kind": "inspect_eval", "task": task, "task_id": task_id, "model": model},
        "hashes": {
            "input_hash": sha256(identity),          # claim: what was evaluated
            "output_hash": sha256(verdict),          # evidence: the verdict
            "locked_harness_hash": sha256(harness),  # the frozen judge
        },
        "score": {
            "kind": "scalar",
            "direction": "maximize",
            "name": primary[0] if primary else None,
            "value": primary[1] if primary else None,
        },
        "metrics": [f"{s['name']}.{k}={v}" for s in scores_out for k, v in s["metrics"].items()],
        "sandbox": {"network": "inspect-managed", "filesystem": "inspect-managed", "secrets": "none-in-receipt"},
        "status": str(status) if status is not None else "unknown",
        "public_boundary": (
            "hashes + numeric metrics + coarse identifiers only; no prompts, completions, "
            "transcripts, or secrets; this is a hash-commitment, NOT a proof of correctness"
        ),
    }
