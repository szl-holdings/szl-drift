# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 SZL Holdings
"""Portability chain over recorded verdict.reasons kernel outputs (FA4/TK lane).

Doctrine:
- FAIL-CLOSED. Every structural doubt is a typed ChainError with a stable
  code; nothing is waived.
- PARITY IS COMPUTED, NEVER ASSERTED. A record carries no verdict parameter:
  the recorded verdict (the kernel's reasons list) is produced by running the
  kernel itself (verdict.reasons), and every verification re-runs the kernel
  and compares canonical bytes. Any honest verdict the kernel emits is valid
  recorded evidence; reproducing the same verdict is a parity PASS. No fake
  green.
- PROBE-FREE VERIFICATION. verify_receipts re-runs the kernel in-package. No
  network, no clock, no environment probes gate the verdict. The chain is
  sealed with an honest UNSIGNED_HONEST signature: this module never signs
  anything, and signature material other than UNSIGNED_HONEST fails closed.
- RUN-RELATIVE PATHS. Artifact paths are run-relative POSIX paths. Windows
  backslashes are normalized to "/", drive prefixes and absolute paths are
  refused, traversal components are refused. No Windows path ever enters
  canonical bytes.
- DETERMINISM. Records and chains contain no timestamps and no wall-clock
  fields; wall_ms is returned by helpers for reporting only and never enters
  canonical bytes. Fresh processes produce identical chain digests.
- HONESTY BOUNDARY (inherited from the kernel): the verdict is a scheduled
  availability alert, not a production certificate; a parity-PASS receipt is
  NOT proof of trust, admission, or promotion, so production_admission stays
  NOT_EVALUATED by construction and lambda_status keeps Conjecture 1 open and
  untouched.
- Pure stdlib.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import time

import verdict  # the repo kernel; same directory

__all__ = [
    "CHAIN_KIND",
    "GENESIS",
    "LAMBDA_STATUS",
    "PRODUCTION_ADMISSION",
    "RECORD_SCHEMA",
    "UNSIGNED_HONEST",
    "ChainError",
    "build_chain",
    "chain_digest",
    "kernel_reasons",
    "make_record",
    "normalize_relpath",
    "probe_engines",
    "probe_machine",
    "record_id",
    "replay_record",
    "smoke",
    "strict_canon",
    "strict_load",
    "synth_reports",
    "verify_receipts",
]

CHAIN_KIND = "szl-drift/portability-chain/v1"
RECORD_SCHEMA = "szl-drift/portability-record/v1"
GENESIS = "0" * 64
UNSIGNED_HONEST = "UNSIGNED_HONEST"
PRODUCTION_ADMISSION = "NOT_EVALUATED"
LAMBDA_STATUS = "Conjecture 1 (open) - advisory only, NOT proven trust"

_DRIVE_RE = re.compile(r"^[A-Za-z]:")
_ERR = "report is missing or not szl.origin-drift/v1"


class ChainError(Exception):
    """Typed fail-closed error; .code is stable across processes."""

    def __init__(self, code: str, detail: str = "") -> None:
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code = code
        self.detail = detail


def _no_dupes(pairs: list[tuple[str, object]]) -> dict:
    out: dict = {}
    for k, v in pairs:
        if k in out:
            raise ChainError("DUP_KEY", k)
        out[k] = v
    return out


def _no_constants(tok: str) -> object:
    raise ChainError("CANON_REFUSED", f"non-finite JSON constant {tok!r}")


def strict_load(text: str) -> object:
    """Parse JSON refusing duplicate keys and NaN/Infinity constants."""
    if not isinstance(text, (str, bytes)):
        raise ChainError("NON_TEXT", type(text).__name__)
    try:
        return json.loads(
            text,
            object_pairs_hook=_no_dupes,
            parse_constant=_no_constants,
        )
    except ChainError:
        raise
    except ValueError as exc:
        raise ChainError("CANON_REFUSED", str(exc)) from exc


def strict_canon(obj: object) -> bytes:
    """Canonical bytes: sorted keys, compact separators, ASCII, no NaN/Inf."""
    try:
        return json.dumps(
            obj, sort_keys=True, separators=(",", ":"), allow_nan=False, ensure_ascii=True
        ).encode("utf-8")
    except ValueError as exc:
        raise ChainError("CANON_REFUSED", str(exc)) from exc


def normalize_relpath(path: str) -> str:
    """Run-relative POSIX path; refuse absolute, drive, and traversal."""
    if not isinstance(path, str) or not path:
        raise ChainError("RELPATH_INVALID", repr(path))
    p = path.replace("\\", "/")
    if p.startswith("/") or _DRIVE_RE.match(p):
        raise ChainError("RELPATH_INVALID", f"absolute/drive path refused: {path!r}")
    parts = p.split("/")
    if any(part in ("", ".", "..") for part in parts):
        raise ChainError("RELPATH_INVALID", f"empty/dot/traversal component: {path!r}")
    return p


def kernel_reasons(report: object) -> list[str]:
    """Run the repo kernel. The verdict is computed here, never passed in."""
    return list(verdict.reasons(report))


def make_record(report: object, relpath: str) -> dict:
    """Build one record by RUNNING the kernel on the report (no verdict param)."""
    rel = normalize_relpath(relpath)
    reasons = kernel_reasons(report)
    return {
        "schema": RECORD_SCHEMA,
        "relpath": rel,
        "report": report,
        "report_sha256": hashlib.sha256(strict_canon(report)).hexdigest(),
        "kernel_reasons": reasons,
    }


def record_id(rec: dict) -> str:
    body = {k: v for k, v in rec.items() if k != "record_id"}
    return hashlib.sha256(strict_canon(body)).hexdigest()


def replay_record(rec: dict) -> dict:
    """Re-run the kernel and recompute parity by canonical bytes."""
    report = rec.get("report")
    reasons = kernel_reasons(report)
    canon = strict_canon({k: v for k, v in rec.items() if k != "record_id"})
    ok = reasons == rec.get("kernel_reasons") and hashlib.sha256(canon).hexdigest() == rec.get("record_id")
    return {
        "ok": ok,
        "kernel_reasons": reasons,
        "recorded_reasons": rec.get("kernel_reasons"),
        "record_id_recomputed": hashlib.sha256(canon).hexdigest(),
        "record_id_stored": rec.get("record_id"),
    }


def build_chain(records: list[dict]) -> dict:
    """Seal a fail-closed UNSIGNED_HONEST linked chain over records."""
    if not isinstance(records, list) or not records:
        raise ChainError("EMPTY_CHAIN", "records must be a non-empty list")
    prev = GENESIS
    linked: list[dict] = []
    for rec in records:
        if not isinstance(rec, dict) or rec.get("schema") != RECORD_SCHEMA:
            raise ChainError("BAD_SCHEMA", "record schema mismatch")
        body = {k: v for k, v in rec.items() if k not in ("record_id", "prev")}
        body["prev"] = prev
        rid = hashlib.sha256(strict_canon(body)).hexdigest()
        new = dict(body)
        new["record_id"] = rid
        linked.append(new)
        prev = rid
    chain = {
        "schema": CHAIN_KIND,
        "kind": CHAIN_KIND,
        "records": linked,
        "count": len(records),
        "head": prev,
        "tail": linked[0]["record_id"],
        "signature": UNSIGNED_HONEST,
        "production_admission": PRODUCTION_ADMISSION,
        "lambda_status": LAMBDA_STATUS,
    }
    chain["self_hash"] = hashlib.sha256(
        strict_canon({k: v for k, v in chain.items() if k != "self_hash"})
    ).hexdigest()
    return chain


def chain_digest(chain: dict) -> str:
    return chain.get("self_hash", "")


def verify_receipts(chain_json: str) -> dict:
    """Fail-closed, probe-free verification: re-render + re-run the kernel."""
    chain = strict_load(chain_json)
    if not isinstance(chain, dict):
        raise ChainError("NON_DICT", "chain is not an object")
    if chain.get("schema") != CHAIN_KIND or chain.get("kind") != CHAIN_KIND:
        raise ChainError("BAD_SCHEMA", "chain schema/kind mismatch")
    if chain.get("signature") != UNSIGNED_HONEST:
        raise ChainError("FORGED_SIGNATURE", repr(chain.get("signature")))
    if chain.get("production_admission") != PRODUCTION_ADMISSION:
        raise ChainError("ADMISSION_TAMPERED", repr(chain.get("production_admission")))
    if chain.get("lambda_status") != LAMBDA_STATUS:
        raise ChainError("LAMBDA_TAMPERED", repr(chain.get("lambda_status")))
    body = {k: v for k, v in chain.items() if k != "self_hash"}
    if hashlib.sha256(strict_canon(body)).hexdigest() != chain.get("self_hash"):
        raise ChainError("SELF_HASH_MISMATCH", "self_hash does not cover canonical body")
    records = chain.get("records")
    if not isinstance(records, list) or not records:
        raise ChainError("EMPTY_CHAIN", "no records")
    if chain.get("count") != len(records):
        raise ChainError("COUNT_MISMATCH", f"{chain.get('count')} != {len(records)}")
    prev = GENESIS
    seen: set[str] = set()
    replays = []
    for rec in records:
        if not isinstance(rec, dict) or rec.get("schema") != RECORD_SCHEMA:
            raise ChainError("BAD_SCHEMA", "record schema mismatch")
        normalize_relpath(rec.get("relpath", ""))
        rid = rec.get("record_id")
        if rid in seen:
            raise ChainError("DUPLICATE_RECORD", rid)
        seen.add(rid)
        if rec.get("prev") != prev:
            raise ChainError("ORPHAN_RECORD", f"prev {rec.get('prev')!r} != {prev!r}")
        rp = replay_record(rec)
        if not rp["ok"]:
            raise ChainError(
                "PARITY_MISMATCH",
                f"record {rid[:12]} kernel re-run disagrees with recorded bytes",
            )
        replays.append(rp)
        prev = rid
    if chain.get("head") != prev or chain.get("tail") != records[0].get("record_id"):
        raise ChainError("HEAD_MISMATCH", "head/tail inconsistent with record linkage")
    return {
        "ok": True,
        "count": len(records),
        "head": prev,
        "self_hash": chain.get("self_hash"),
        "signature": chain.get("signature"),
        "production_admission": chain.get("production_admission"),
        "replays": replays,
    }


def synth_reports() -> dict[str, object]:
    """Deterministic fixture reports for tests and probes."""
    healthy = {
        "schema": "szl.origin-drift/v1",
        "certified_production_ready": False,
        "product_honest": {"status": 200},
        "product_readyz": {"status": 200},
        "proof_health": {"status": 200},
        "errors": {"honest": None, "readyz": None, "health": None},
    }
    down = {
        "schema": "szl.origin-drift/v1",
        "certified_production_ready": False,
        "product_honest": {"status": 503},
        "product_readyz": {"status": 200},
        "proof_health": {"status": 200},
        "errors": {"honest": None, "readyz": None, "health": None},
    }
    errkey = {
        "schema": "szl.origin-drift/v1",
        "certified_production_ready": False,
        "product_honest": {"status": 200},
        "product_readyz": {"status": 200},
        "proof_health": {"status": 200},
        "errors": {"honest": None, "readyz": "tls mismatch", "health": None},
    }
    wrong = {"schema": "other/v9", "product_honest": {"status": 200}}
    return {
        "healthy": healthy,
        "one_origin_down": down,
        "error_key_only": errkey,
        "wrong_schema": wrong,
        "not_a_dict": ["not", "a", "dict"],
    }


def probe_engines() -> dict:
    """Measure 10 kernel controls. Returns measured results; never gates."""
    fx = synth_reports()
    c: list[dict] = []

    def add(cid: str, name: str, ok: bool, detail: str = "") -> None:
        c.append({"id": cid, "name": name, "ok": bool(ok), "detail": detail})

    add(
        "c1",
        "non-dict report refused with the kernel's own message",
        kernel_reasons(fx["not_a_dict"]) == [_ERR],
    )
    add("c2", "wrong schema refused", kernel_reasons(fx["wrong_schema"]) == [_ERR])
    r = kernel_reasons(fx["one_origin_down"])
    add("c3", "non-200 origin flagged", len(r) == 1 and "product_honest" in r[0] and "503" in r[0], str(r))
    r = kernel_reasons(fx["error_key_only"])
    add(
        "c4",
        "error key flagged even at status 200",
        len(r) == 1 and "product_readyz" in r[0] and "tls mismatch" in r[0],
        str(r),
    )
    add("c5", "healthy report yields empty reasons", kernel_reasons(fx["healthy"]) == [])
    add(
        "c6",
        "kernel deterministic across calls",
        kernel_reasons(fx["one_origin_down"]) == kernel_reasons(fx["one_origin_down"]),
    )
    add("c7", "canonical bytes stable", strict_canon(fx["healthy"]) == strict_canon(fx["healthy"]))
    try:
        strict_canon({"x": float("nan")})
        add("c8", "NaN refused at the canon boundary", False)
    except ChainError:
        add("c8", "NaN refused at the canon boundary", True)
    try:
        strict_load('{"a": 1, "a": 2}')
        add("c9", "duplicate keys refused on load", False)
    except ChainError:
        add("c9", "duplicate keys refused on load", True)
    before = strict_canon(fx["one_origin_down"])
    kernel_reasons(fx["one_origin_down"])
    add("c10", "kernel does not mutate its input", strict_canon(fx["one_origin_down"]) == before)
    return {"controls": c, "all_ok": all(x["ok"] for x in c)}


def probe_machine() -> dict:
    """Honest machine probe: cpu number-or-UNAVAILABLE, ram UNAVAILABLE."""
    cpu = os.cpu_count()
    return {"cpu": cpu if isinstance(cpu, int) and cpu > 0 else "UNAVAILABLE", "ram": "UNAVAILABLE"}


def smoke() -> dict:
    """Build a chain from synthetic reports, verify it, report digest."""
    t0 = time.perf_counter()
    fx = synth_reports()
    records = [make_record(fx[k], f"drift/{k}.json") for k in sorted(fx)]
    chain = build_chain(records)
    blob = json.dumps(chain, sort_keys=True, separators=(",", ":"), allow_nan=False)
    res = verify_receipts(blob)
    return {
        "ok": res["ok"],
        "count": res["count"],
        "digest": res["self_hash"],
        "probes": probe_engines()["all_ok"],
        "wall_ms": round((time.perf_counter() - t0) * 1000.0, 3),
    }
