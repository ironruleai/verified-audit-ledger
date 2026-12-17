#!/usr/bin/env python3
"""
MIT License

Copyright (c) 2026 IronRule AI (https://ironruleai.com)

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT.

Standalone zero-dependency SHA-256 ledger & Rekor witness verifier for
https://github.com/ironruleai/verified-audit-ledger (https://ironruleai.com/audit).
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import sys
import urllib.request
from pathlib import Path
from typing import Any, Dict, List

GENESIS_HASH = "0" * 64
DEFAULT_URL = "https://ironruleai.com/api/public/audit-ledger.json"


def _canon(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def _sha256_hex(raw: str) -> str:
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def verify_ledger_payload(payload: Dict[str, Any]) -> Dict[str, Any]:
    errors: List[str] = []
    chain = payload.get("daily_nav") or []
    prev_hash = GENESIS_HASH
    committed: Dict[str, str] = {}

    for idx, row in enumerate(chain):
        if not isinstance(row, dict):
            errors.append(f"Row {idx} is not a JSON object")
            continue
        if int(row.get("seq") or 0) != idx + 1:
            errors.append(f"Row {idx}: seq mismatch ({row.get('seq')} != {idx + 1})")
        if str(row.get("prev_hash") or "") != prev_hash:
            errors.append(f"Row {idx} ({row.get('date')}): prev_hash mismatch")
        clean = {k: v for k, v in row.items() if k != "entry_hash"}
        expected = _sha256_hex(f"{prev_hash}|{_canon(clean)}")
        if str(row.get("entry_hash") or "") != expected:
            errors.append(f"Row {idx} ({row.get('date')}): entry_hash mismatch")
        prev_hash = str(row.get("entry_hash") or "")
        for nc in row.get("new_commitments") or []:
            if isinstance(nc, dict) and nc.get("trade_id") and nc.get("commitment_hash"):
                committed[str(nc["trade_id"])] = str(nc["commitment_hash"])

    head_hash = prev_hash if chain else GENESIS_HASH
    revealed_ok = 0
    for tr in payload.get("revealed_closed_trades") or []:
        if not isinstance(tr, dict):
            continue
        tid = str(tr.get("trade_id") or "")
        canon_trade = {
            "entry_date": str(tr.get("entry_date") or "")[:10],
            "entry_price": round(float(tr.get("entry_price") or 0.0), 2),
            "exit_date": str(tr.get("exit_date") or "")[:10],
            "exit_price": round(float(tr.get("exit_price") or 0.0), 2),
            "holding_days": int(max(0, int(tr.get("holding_days") or 0))),
            "return_pct": round(float(tr.get("return_pct") or 0.0), 2),
            "salt": str(tr.get("salt") or ""),
            "side": str(tr.get("side") or "LONG").upper(),
            "symbol": str(tr.get("symbol") or "").upper(),
            "trade_id": tid,
        }
        computed = _sha256_hex(_canon(canon_trade))
        declared = str(tr.get("commitment_hash") or "")
        if computed != declared:
            errors.append(f"Trade {tid}: revealed hash mismatch")
            continue
        if tid in committed and committed[tid] != declared:
            errors.append(f"Trade {tid}: commitment differs from Day-0 block")
            continue
        revealed_ok += 1

    witness_ok = None
    witness = payload.get("external_witness")
    if isinstance(witness, dict) and witness.get("rekor_body_b64"):
        try:
            body_raw = base64.b64decode(str(witness["rekor_body_b64"])).decode("utf-8")
            body_json = json.loads(body_raw)
            hash_obj = (((body_json.get("spec") or {}).get("data") or {}).get("hash") or {})
            alg = str(hash_obj.get("algorithm") or "").lower()
            val = str(hash_obj.get("value") or "").lower()
            if alg != "sha256" or val != head_hash.lower():
                errors.append(
                    f"Rekor witness payload mismatch: expected sha256:{head_hash}, got {alg}:{val}"
                )
                witness_ok = False
            else:
                witness_ok = True
        except Exception as exc:
            errors.append(f"Invalid Rekor witness body_b64: {exc}")
            witness_ok = False

    return {
        "ok": len(errors) == 0,
        "blocks": len(chain),
        "head_hash": head_hash,
        "revealed_verified": revealed_ok,
        "pending_commitments": len(payload.get("pending_commitments") or []),
        "witness_verified": witness_ok,
        "errors": errors,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify IronRule AI SHA-256 Audit Ledger")
    parser.add_argument("--file", default="", help="Path to local audit_ledger.json")
    parser.add_argument("--url", default="", help="Remote audit_ledger.json URL")
    args = parser.parse_args()

    local_default = Path(__file__).resolve().parent / "audit" / "audit_ledger.json"
    if args.file:
        data = json.loads(Path(args.file).read_text(encoding="utf-8"))
        src = args.file
    elif args.url:
        req = urllib.request.Request(args.url, headers={"User-Agent": "IronRuleAI-Verify/1.0"})
        with urllib.request.urlopen(req, timeout=20) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        src = args.url
    elif local_default.exists():
        data = json.loads(local_default.read_text(encoding="utf-8"))
        src = str(local_default)
    else:
        req = urllib.request.Request(DEFAULT_URL, headers={"User-Agent": "IronRuleAI-Verify/1.0"})
        with urllib.request.urlopen(req, timeout=20) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        src = DEFAULT_URL

    res = verify_ledger_payload(data)
    if res["ok"]:
        print(
            f"VERIFIED OK ({src}): blocks={res['blocks']}, "
            f"revealed={res['revealed_verified']}, pending={res['pending_commitments']}, "
            f"head={res['head_hash']}, rekor_witness={res['witness_verified']}"
        )
        return 0
    print(f"VERIFICATION FAILED ({src}):", file=sys.stderr)
    for err in res["errors"]:
        print(f"  - {err}", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
