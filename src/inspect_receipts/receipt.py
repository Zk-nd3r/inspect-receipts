"""Build a ZAP1 verifiable attestation receipt from an Inspect AI eval log.

Pure and dependency-free: this module does NOT import ``inspect_ai``, so it is
fully unit-testable with a stub log. ``hooks.py`` feeds it a real ``EvalLog``.

It also accepts a *serialized* log (a plain ``dict`` from a JSON-dumped eval
log), so an independent third party can recompute the receipt from a published
log with nothing installed but this package. That is what makes the receipt
verify-without-trust: see ``verify.py``.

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
PLUGIN_VERSION = "0.2.0"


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
    """Defensive dotted access. Tolerates inspect_ai schema drift AND works on a
    serialized ``dict`` log (so a third party can recompute from a JSON log)."""
    cur = obj
    for part in path.split("."):
        if cur is None:
            return default
        if isinstance(cur, dict):
            cur = cur.get(part)
        else:
            cur = getattr(cur, part, None)
    return cur if cur is not None else default


def _is_number(v: Any) -> bool:
    return isinstance(v, (int, float)) and not isinstance(v, bool)


def components(log: Any, *, inspect_version: str | None = None) -> dict:
    """The three hashed pre-images plus the cleartext envelope facts.

    This is the single source of truth shared by ``build_receipt`` (emit) and
    ``verify.recompute`` (check). Identical input -> identical pre-images ->
    identical hashes, on a live ``EvalLog`` object or a JSON-deserialized dict.
    """
    eval_spec = _get(log, "eval")
    task = _get(eval_spec, "task")
    task_id = _get(eval_spec, "task_id")
    model = _get(eval_spec, "model")
    dataset = _get(eval_spec, "dataset")
    dataset_name = _get(dataset, "name", default=_jsonable(dataset))
    config = _get(eval_spec, "config")
    sandbox = _get(eval_spec, "sandbox")
    solver = _get(eval_spec, "solver")
    status = _get(log, "status")
    results = _get(log, "results")

    # Flatten scores -> [{name, metrics}] and pick a primary scalar.
    scores_out: list[dict] = []
    primary: tuple[str, float] | None = None
    for sc in (_get(results, "scores", default=[]) or []):
        name = _get(sc, "name", default=_get(sc, "scorer"))
        metrics: dict[str, Any] = {}
        for mname, m in (_get(sc, "metrics", default={}) or {}).items():
            val = _get(m, "value", default=m)
            metrics[str(mname)] = val
            if primary is None and _is_number(val):
                primary = (f"{name}.{mname}", float(val))
        scores_out.append({"name": name, "metrics": metrics})

    total_samples = _get(results, "total_samples")
    if total_samples is None:
        samples = _get(log, "samples")
        if samples is not None and hasattr(samples, "__len__"):
            total_samples = len(samples)

    identity = {  # the CLAIM: what was evaluated
        "task": task, "task_id": task_id, "model": model,
        "dataset": dataset_name, "config": _jsonable(config),
        "solver": _jsonable(solver), "sandbox": _jsonable(sandbox),
    }
    verdict = {  # the EVIDENCE: the result
        "status": _jsonable(status), "scores": scores_out, "total_samples": total_samples,
    }
    harness = {  # the FROZEN JUDGE (note: hashed; config is NEVER echoed cleartext)
        "judge": "inspect_ai", "inspect_version": inspect_version,
        "task_id": task_id, "model": model, "config": _jsonable(config),
        "plugin": PLUGIN, "plugin_version": PLUGIN_VERSION,
    }

    # cleartext, non-secret metric strings only (numeric values, per public boundary)
    metric_strs = [
        f"{s['name']}.{k}={v}"
        for s in scores_out for k, v in s["metrics"].items() if _is_number(v)
    ]

    return {
        "identity": identity,
        "verdict": verdict,
        "harness": harness,
        "subject": {"kind": "inspect_eval", "task": task, "task_id": task_id, "model": model},
        "primary": primary,
        "metric_strs": metric_strs,
        "status": status,
        "inspect_version": inspect_version,
    }


def hashes(log: Any, *, inspect_version: str | None = None) -> dict:
    """The three bound commitments. Used by both emit and verify."""
    c = components(log, inspect_version=inspect_version)
    return {
        "input_hash": sha256(c["identity"]),          # claim: what was evaluated
        "output_hash": sha256(c["verdict"]),          # evidence: the verdict
        "locked_harness_hash": sha256(c["harness"]),  # the frozen judge
    }


def build_receipt(
    log: Any,
    *,
    issuer: str = "inspect-receipts",
    inspect_version: str | None = None,
    issued_at: str | None = None,
) -> dict:
    """Map an Inspect ``EvalLog`` to a ZAP1 attestation-profile receipt."""
    c = components(log, inspect_version=inspect_version)
    primary = c["primary"]
    status = c["status"]

    return {
        "schema": SCHEMA,
        "receipt_family": RECEIPT_FAMILY,
        "vwc_profile": "attestation",
        "issuer": issuer,
        "issued_at": issued_at or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "subject": c["subject"],
        "hashes": {
            "input_hash": sha256(c["identity"]),
            "output_hash": sha256(c["verdict"]),
            "locked_harness_hash": sha256(c["harness"]),
        },
        "score": {
            "kind": "scalar",
            "direction": "maximize",
            "name": primary[0] if primary else None,
            "value": primary[1] if primary else None,
        },
        "metrics": c["metric_strs"],
        # cleartext, non-secret judge identity so a third party can reconstruct
        # the locked_harness_hash pre-image WITHOUT trusting the runner.
        "harness": {
            "judge": "inspect_ai",
            "inspect_version": inspect_version,
            "plugin": PLUGIN,
            "plugin_version": PLUGIN_VERSION,
        },
        "sandbox": {"network": "inspect-managed", "filesystem": "inspect-managed", "secrets": "none-in-receipt"},
        "status": str(status) if status is not None else "unknown",
        "public_boundary": (
            "hashes + numeric metrics + coarse identifiers only; no prompts, completions, "
            "transcripts, or secrets; this is a hash-commitment, NOT a proof of correctness"
        ),
    }
