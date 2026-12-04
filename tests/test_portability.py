# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 SZL Holdings
"""Offline tests for the FA4/TK portability chain over verdict.reasons.

The chain never carries a verdict parameter: records store the kernel's own
reasons output, and verification re-runs the kernel and compares canonical
bytes. These tests pin that contract, the fail-closed error taxonomy, the
strict canon, run-relative paths, and the determinism of chain digests.
"""

from __future__ import annotations

import copy
import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import portability as port
import verdict

FX = port.synth_reports()
KEYS = sorted(FX)


def _chain(n: int = 4) -> dict:
    recs = [port.make_record(FX[KEYS[i % len(KEYS)]], f"drift/{KEYS[i % len(KEYS)]}.json") for i in range(n)]
    return port.build_chain(recs)


def _blob(chain: dict) -> str:
    return json.dumps(chain, sort_keys=True, separators=(",", ":"), allow_nan=False)


# --- strict canon -------------------------------------------------------


def test_canon_sorted_compact_ascii():
    b = port.strict_canon({"b": 1, "a": "é"})
    assert b == b'{"a":"\\u00e9","b":1}'


def test_canon_refuses_nan():
    with pytest.raises(port.ChainError, match="CANON_REFUSED"):
        port.strict_canon({"x": float("nan")})


def test_canon_refuses_inf():
    with pytest.raises(port.ChainError, match="CANON_REFUSED"):
        port.strict_canon({"x": float("inf")})


def test_load_refuses_duplicate_keys():
    with pytest.raises(port.ChainError, match="DUP_KEY"):
        port.strict_load('{"a": 1, "a": 2}')


def test_load_refuses_nan_constant():
    with pytest.raises(port.ChainError, match="CANON_REFUSED"):
        port.strict_load('{"x": NaN}')


def test_load_refuses_infinity_constant():
    with pytest.raises(port.ChainError, match="CANON_REFUSED"):
        port.strict_load('{"x": Infinity}')


def test_load_non_text_refused():
    with pytest.raises(port.ChainError, match="NON_TEXT"):
        port.strict_load(123)


def test_canon_roundtrip_stable():
    obj = FX["healthy"]
    assert port.strict_load(port.strict_canon(obj).decode()) == obj


# --- run-relative relpaths ----------------------------------------------


def test_relpath_plain_ok():
    assert port.normalize_relpath("drift/healthy.json") == "drift/healthy.json"


def test_relpath_backslash_normalized():
    assert port.normalize_relpath("drift\\healthy.json") == "drift/healthy.json"


def test_relpath_absolute_refused():
    with pytest.raises(port.ChainError, match="RELPATH_INVALID"):
        port.normalize_relpath("/etc/passwd")


def test_relpath_drive_refused():
    with pytest.raises(port.ChainError, match="RELPATH_INVALID"):
        port.normalize_relpath("C:/SZL/x.json")


def test_relpath_traversal_refused():
    with pytest.raises(port.ChainError, match="RELPATH_INVALID"):
        port.normalize_relpath("../outside.json")


def test_relpath_empty_refused():
    with pytest.raises(port.ChainError, match="RELPATH_INVALID"):
        port.normalize_relpath("")


# --- kernel-computed verdict (no verdict parameter) ----------------------


def test_record_carries_kernel_reasons_not_verdict_param():
    rec = port.make_record(FX["healthy"], "drift/healthy.json")
    assert "verdict" not in rec
    assert "kernel_reasons" in rec
    assert rec["kernel_reasons"] == verdict.reasons(FX["healthy"]) == []


def test_record_down_origin_reason_matches_kernel():
    rec = port.make_record(FX["one_origin_down"], "drift/down.json")
    assert rec["kernel_reasons"] == verdict.reasons(FX["one_origin_down"])
    assert len(rec["kernel_reasons"]) == 1


def test_record_refusal_is_first_class_evidence():
    rec = port.make_record(FX["not_a_dict"], "drift/bad.json")
    assert rec["kernel_reasons"] == ["report is missing or not szl.origin-drift/v1"]


def test_report_sha256_matches_canon():
    import hashlib

    rec = port.make_record(FX["error_key_only"], "drift/e.json")
    assert rec["report_sha256"] == hashlib.sha256(port.strict_canon(FX["error_key_only"])).hexdigest()


def test_record_is_deterministic():
    a = port.make_record(FX["healthy"], "drift/healthy.json")
    b = port.make_record(FX["healthy"], "drift/healthy.json")
    assert port.strict_canon(a) == port.strict_canon(b)


# --- replay parity -------------------------------------------------------


def test_replay_parity_pass():
    rec = port.make_record(FX["one_origin_down"], "drift/down.json")
    linked = port.build_chain([rec])["records"][0]
    rp = port.replay_record(linked)
    assert rp["ok"] is True


def test_replay_detects_tampered_reasons():
    rec = port.make_record(FX["healthy"], "drift/h.json")
    linked = port.build_chain([rec])["records"][0]
    linked["kernel_reasons"] = ["fabricated"]
    assert port.replay_record(linked)["ok"] is False


def test_replay_detects_tampered_report():
    rec = port.make_record(FX["healthy"], "drift/h.json")
    linked = port.build_chain([rec])["records"][0]
    linked["report"] = FX["one_origin_down"]
    assert port.replay_record(linked)["ok"] is False


# --- chain build + verify -------------------------------------------------


def test_chain_build_verify_ok():
    chain = _chain(4)
    res = port.verify_receipts(_blob(chain))
    assert res["ok"] is True
    assert res["count"] == 4
    assert res["signature"] == port.UNSIGNED_HONEST
    assert res["production_admission"] == port.PRODUCTION_ADMISSION == "NOT_EVALUATED"


def test_chain_head_links_records():
    chain = _chain(3)
    recs = chain["records"]
    assert recs[0]["prev"] == port.GENESIS
    assert recs[1]["prev"] == recs[0]["record_id"]
    assert recs[2]["prev"] == recs[1]["record_id"]
    assert chain["head"] == recs[-1]["record_id"]
    assert chain["tail"] == recs[0]["record_id"]


def test_chain_digest_deterministic_across_builds():
    assert port.chain_digest(_chain(4)) == port.chain_digest(_chain(4))


def test_verify_rejects_forged_signature():
    chain = _chain(2)
    chain["signature"] = "SIGNED_BY_SOMEONE"
    with pytest.raises(port.ChainError, match="FORGED_SIGNATURE"):
        port.verify_receipts(_blob(chain))


def test_verify_rejects_self_hash_tamper():
    chain = _chain(2)
    chain["records"][0]["kernel_reasons"] = ["x"]
    with pytest.raises(port.ChainError, match="SELF_HASH_MISMATCH"):
        port.verify_receipts(_blob(chain))


def test_verify_rejects_duplicate_record():
    chain = _chain(2)
    chain["records"] = [chain["records"][0], chain["records"][0]]
    chain["count"] = 2
    _reseal(chain)
    with pytest.raises(port.ChainError, match="DUPLICATE_RECORD"):
        port.verify_receipts(_blob(chain))


def test_verify_rejects_orphan_record():
    chain = _chain(3)
    chain["records"][2]["prev"] = port.GENESIS
    chain["self_hash"] = None
    body = {k: v for k, v in chain.items() if k != "self_hash"}
    import hashlib

    chain["self_hash"] = hashlib.sha256(port.strict_canon(body)).hexdigest()
    with pytest.raises(port.ChainError, match="ORPHAN_RECORD"):
        port.verify_receipts(_blob(chain))


def test_verify_rejects_parity_mismatch():
    chain = _chain(2)
    chain["records"][1]["kernel_reasons"] = ["tampered"]
    import hashlib

    body = {k: v for k, v in chain.items() if k != "self_hash"}
    chain["self_hash"] = hashlib.sha256(port.strict_canon(body)).hexdigest()
    with pytest.raises(port.ChainError, match="PARITY_MISMATCH"):
        port.verify_receipts(_blob(chain))


def _reseal(chain: dict) -> dict:
    import hashlib

    body = {k: v for k, v in chain.items() if k != "self_hash"}
    chain["self_hash"] = hashlib.sha256(port.strict_canon(body)).hexdigest()
    return chain


def test_verify_rejects_count_mismatch():
    chain = _chain(2)
    chain["count"] = 5
    _reseal(chain)
    with pytest.raises(port.ChainError, match="COUNT_MISMATCH"):
        port.verify_receipts(_blob(chain))


def test_verify_rejects_wrong_schema():
    chain = _chain(1)
    chain["schema"] = "other/v1"
    with pytest.raises(port.ChainError, match="BAD_SCHEMA"):
        port.verify_receipts(_blob(chain))


def test_verify_rejects_non_dict():
    with pytest.raises(port.ChainError, match="NON_DICT"):
        port.verify_receipts('["not", "a", "dict"]')


def test_verify_rejects_empty_chain():
    with pytest.raises(port.ChainError, match="EMPTY_CHAIN"):
        port.build_chain([])


def test_build_rejects_bad_record_schema():
    with pytest.raises(port.ChainError, match="BAD_SCHEMA"):
        port.build_chain([{"schema": "nope"}])


def test_verify_rejects_admission_tamper():
    chain = _chain(1)
    chain["production_admission"] = "APPROVED"
    import hashlib

    body = {k: v for k, v in chain.items() if k != "self_hash"}
    chain["self_hash"] = hashlib.sha256(port.strict_canon(body)).hexdigest()
    with pytest.raises(port.ChainError, match="ADMISSION_TAMPERED"):
        port.verify_receipts(_blob(chain))


def test_verify_rejects_lambda_tamper():
    chain = _chain(1)
    chain["lambda_status"] = "proven"
    import hashlib

    body = {k: v for k, v in chain.items() if k != "self_hash"}
    chain["self_hash"] = hashlib.sha256(port.strict_canon(body)).hexdigest()
    with pytest.raises(port.ChainError, match="LAMBDA_TAMPERED"):
        port.verify_receipts(_blob(chain))


def test_verify_rejects_bad_relpath_in_record():
    rec = port.make_record(FX["healthy"], "drift/h.json")
    chain = port.build_chain([rec])
    chain["records"][0]["relpath"] = "../evil.json"
    import hashlib

    body = {k: v for k, v in chain.items() if k != "self_hash"}
    chain["self_hash"] = hashlib.sha256(port.strict_canon(body)).hexdigest()
    with pytest.raises(port.ChainError, match="RELPATH_INVALID"):
        port.verify_receipts(_blob(chain))


def test_verify_rejects_dup_key_json():
    with pytest.raises(port.ChainError, match="DUP_KEY"):
        port.verify_receipts('{"schema": "a", "schema": "b"}')


# --- honesty fields --------------------------------------------------------


def test_production_admission_not_evaluated():
    assert port.PRODUCTION_ADMISSION == "NOT_EVALUATED"
    assert port.LAMBDA_STATUS.startswith("Conjecture 1 (open)")


def test_unsigned_honest_constant():
    assert port.UNSIGNED_HONEST == "UNSIGNED_HONEST"
    assert _chain(1)["signature"] == port.UNSIGNED_HONEST


def test_genesis_is_64_zeros():
    assert port.GENESIS == "0" * 64


# --- probes ----------------------------------------------------------------


def test_probe_engines_10_controls_all_ok():
    res = port.probe_engines()
    assert len(res["controls"]) == 10
    assert res["all_ok"] is True
    for c in res["controls"]:
        assert c["ok"] is True, c


def test_probe_machine_honest():
    m = port.probe_machine()
    assert isinstance(m["cpu"], int) or m["cpu"] == "UNAVAILABLE"
    assert m["ram"] == "UNAVAILABLE"


# --- smoke + determinism ---------------------------------------------------


def test_smoke_ok():
    s = port.smoke()
    assert s["ok"] is True
    assert s["probes"] is True
    assert len(s["digest"]) == 64


def test_smoke_digest_stable():
    assert port.smoke()["digest"] == port.smoke()["digest"]


def test_kernel_input_not_mutated_by_chain():
    before = copy.deepcopy(FX["healthy"])
    port.build_chain([port.make_record(FX["healthy"], "drift/h.json")])
    assert FX["healthy"] == before


def test_chain_kind_names_repo():
    assert port.CHAIN_KIND == "szl-drift/portability-chain/v1"
    assert port.RECORD_SCHEMA == "szl-drift/portability-record/v1"
