"""Tests for the pure receipt builder + verifier (no inspect_ai needed)."""
import json

from inspect_receipts.receipt import build_receipt, hashes
from inspect_receipts.verify import recompute, verify_receipt


class _Obj:
    def __init__(self, **kw):
        self.__dict__.update(kw)


def _fake_log():
    metric = _Obj(value=0.92)
    score = _Obj(name="match", scorer="match", metrics={"accuracy": metric})
    results = _Obj(scores=[score], total_samples=50)
    eval_spec = _Obj(
        task="ipi_resistance", task_id="abc123", model="anthropic/claude-opus",
        dataset=_Obj(name="injecagent"), config=_Obj(epochs=1),
        solver="agent", sandbox=_Obj(type="docker"),
    )
    return _Obj(eval=eval_spec, results=results, status="success")


def test_receipt_shape_and_determinism():
    log = _fake_log()
    kw = dict(issued_at="2026-06-03T00:00:00Z", inspect_version="0.3.x")
    r1 = build_receipt(log, **kw)
    r2 = build_receipt(log, **kw)
    assert r1 == r2  # deterministic for identical input
    assert r1["receipt_family"] == "AGENT_EVAL_VERDICT"
    assert r1["vwc_profile"] == "attestation"
    for k in ("input_hash", "output_hash", "locked_harness_hash"):
        assert r1["hashes"][k].startswith("sha256:")
    assert r1["score"]["value"] == 0.92
    assert r1["score"]["name"] == "match.accuracy"
    assert "match.accuracy=0.92" in r1["metrics"]


def test_input_change_changes_only_input_hash():
    base = build_receipt(_fake_log(), issued_at="t", inspect_version="v")
    changed_log = _fake_log()
    changed_log.eval.model = "openai/gpt"
    changed = build_receipt(changed_log, issued_at="t", inspect_version="v")
    assert changed["hashes"]["input_hash"] != base["hashes"]["input_hash"]
    # output (verdict) unchanged -> same evidence hash
    assert changed["hashes"]["output_hash"] == base["hashes"]["output_hash"]


def test_no_secret_leaks_raw():
    log = _fake_log()
    log.eval.config = _Obj(secret="SHOULD_NOT_APPEAR_RAW")
    r = build_receipt(log)
    # config is folded into hashes only; nothing raw outside the digest fields
    non_hash = {k: v for k, v in r.items() if k != "hashes"}
    assert "SHOULD_NOT_APPEAR_RAW" not in repr(non_hash)


def test_empty_results_safe():
    r = build_receipt(_Obj(eval=_Obj(task="t", task_id="i"), results=None, status="error"))
    assert r["score"]["value"] is None
    assert r["status"] == "error"
    assert r["hashes"]["output_hash"].startswith("sha256:")


def test_metrics_field_is_numeric_only():
    # a non-numeric metric value must not leak into the cleartext metrics list
    log = _fake_log()
    log.results.scores[0].metrics["note"] = _Obj(value="LEAKY_STRING")
    r = build_receipt(log)
    assert "LEAKY_STRING" not in repr(r["metrics"])
    assert all("=" in m for m in r["metrics"])
    # numeric metric still present
    assert any(m.startswith("match.accuracy=") for m in r["metrics"])


def test_verify_round_trip_object_log():
    log = _fake_log()
    r = build_receipt(log, inspect_version="0.3.x")
    result = verify_receipt(log, r)
    assert result["ok"] is True
    assert all(result["checks"].values())


def test_verify_detects_tamper():
    log = _fake_log()
    r = build_receipt(log, inspect_version="0.3.x")
    r["hashes"]["output_hash"] = "sha256:" + "0" * 64  # forge the verdict
    result = verify_receipt(log, r)
    assert result["ok"] is False
    assert result["checks"]["output_hash"] is False
    assert result["checks"]["input_hash"] is True


def test_verify_works_on_serialized_json_dict_log():
    # a third party who only has the published JSON log (no inspect_ai, no objects)
    # must still recompute the same commitments.
    obj_log = _fake_log()
    r = build_receipt(obj_log, inspect_version="0.3.x")
    dict_log = json.loads(json.dumps({
        "eval": {
            "task": "ipi_resistance", "task_id": "abc123", "model": "anthropic/claude-opus",
            "dataset": {"name": "injecagent"}, "config": {"epochs": 1},
            "solver": "agent", "sandbox": {"type": "docker"},
        },
        "results": {"scores": [{"name": "match", "metrics": {"accuracy": {"value": 0.92}}}],
                    "total_samples": 50},
        "status": "success",
    }))
    assert recompute(dict_log, inspect_version="0.3.x") == r["hashes"]
    assert verify_receipt(dict_log, r)["ok"] is True
