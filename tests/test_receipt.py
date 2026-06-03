"""Tests for the pure receipt builder (no inspect_ai needed)."""
from inspect_receipts.receipt import build_receipt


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
